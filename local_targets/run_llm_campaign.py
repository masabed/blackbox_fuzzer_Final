#!/usr/bin/env python3
"""Run the 19 staged merchant targets with the live LLM enabled.

Usage from the repository root:
    python -X utf8 local_targets/run_llm_campaign.py --dry-run
    python -X utf8 local_targets/run_llm_campaign.py --targets webdevmatics-webmall
    python -X utf8 local_targets/run_llm_campaign.py --resume --jobs 2

The existing baseline Compose project names are reused so their seeded test
accounts remain available. Compose volumes are never deleted by this script.
"""
from __future__ import annotations

import argparse
import copy
import concurrent.futures
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from fuzzer.llm.client import build_client  # noqa: E402
from fuzzer.targets import load_profile  # noqa: E402
from run import load_config, load_dotenv  # noqa: E402


@dataclass(frozen=True)
class Target:
    profile: str
    local_dir: str
    project: str


# Project names match the completed baseline campaign: images and seeded DB
# volumes can be reused without deleting or rebuilding them.
TARGETS = (
    Target("webreinvent-vaahstore", "webreinvent-vaahstore", "fz_vaah"),
    Target("PuneethReddyHC-online-shopping-system", "PuneethReddyHC-online-shopping-system", "fz_puneeth"),
    Target("hammadshahir-ecommerce", "hammadshahir", "fz_hammad"),
    Target("mohsinenur-E-Commerce-Website-Using-PHP", "mohsinenur-E-Commerce-Website-Using-PHP", "fz_mohsinenur"),
    Target("nafiesl-grosir-obat", "nafiesl-grosir-obat", "fz_nafiesl"),
    Target("funson86-funshop", "funson86-funshop", "fz_funshop"),
    Target("Loydtafireyi-ZimCart-Laravel-Ecommerce", "Loydtafireyi-ZimCart-Laravel-Ecommerce", "fz_zimcart"),
    Target("yiovo-yoshop", "yiovo-yoshop", "fz_yiovo"),
    Target("thecodeholic-yii2-ecommerce-website", "thecodeholic-yii2-ecommerce-website", "fz_yii2"),
    Target("webdevmatics-webmall", "webdevmatics-webmall", "fz_webmall"),
    Target("D3lph1-L-Shop", "D3lph1-L-Shop", "fz_lshop"),
    Target("liberu-ecommerce-ecommerce-laravel", "liberu", "fz_liberu"),
    Target("GiantVlad-laravel_shop_cart", "GiantVlad-laravel_shop_cart", "fz_giant"),
    Target("mithunjmistry-ecommerce-React-Redux-Laravel", "mithunjmistry-ecommerce-React-Redux-Laravel", "fz_mithun"),
    Target("Shuyun123-AppShopService", "shuyun", "fz_shuyun"),
    Target("samnabi-shopkit", "samnabi-shopkit", "fz_samnabi"),
    Target("tomiwa-ecommerce", "Tomiwa-Ot-e-commerce", "fz_tomiwa"),
    Target("fordiquez-laravel-store", "fordiquez-laravel-store", "fz_ford"),
    Target("tanhongit-new-mvc-shop", "tanhongit-new-mvc-shop", "fz_newmvc"),
)

RUN_ID = re.compile(r"=== run (\d{8}-\d{6}) target=")
LLM_FALLBACK = re.compile(r"LLM.*(?:failed|fallback)|fallback.*LLM", re.I)


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def compose_base(target: Target) -> list[str]:
    docker_dir = ROOT / "local_targets" / target.local_dir / "docker"
    return ["docker", "compose", "-p", target.project,
            "-f", str(docker_dir / "docker-compose.yml"),
            "--env-file", str(docker_dir / ".env")]


def selected_targets(names: list[str] | None) -> list[Target]:
    if not names:
        return list(TARGETS)
    selected = set(names)
    unknown = selected - {t.profile for t in TARGETS}
    if unknown:
        raise ValueError("Unknown target profile(s): " + ", ".join(sorted(unknown)))
    return [t for t in TARGETS if t.profile in selected]


def check_layout(targets: list[Target]) -> None:
    if shutil.which("docker") is None:
        raise RuntimeError("Docker CLI is not on PATH")
    published_ports: dict[str, str] = {}
    for target in targets:
        docker_dir = ROOT / "local_targets" / target.local_dir / "docker"
        for path in (docker_dir / "docker-compose.yml", docker_dir / ".env",
                     ROOT / "targets" / target.profile / "profile.yaml"):
            if not path.is_file():
                raise FileNotFoundError(path)
        env_text = (docker_dir / ".env").read_text(encoding="utf-8")
        port_match = re.search(r"^APP_PORT\s*=\s*(\d+)\s*$", env_text, re.M)
        profile_port = str(urlparse(load_profile(target.profile).base_url).port)
        if not port_match or port_match.group(1) != profile_port:
            raise RuntimeError(f"Port mismatch for {target.profile}: profile "
                               f"uses {profile_port}, Compose .env uses "
                               f"{port_match.group(1) if port_match else 'no APP_PORT'}")
        result = subprocess.run(compose_base(target) + ["config", "--format", "json"],
                                cwd=ROOT, capture_output=True, text=True,
                                encoding="utf-8", errors="replace")
        if result.returncode:
            raise RuntimeError(f"Compose config invalid for {target.profile}:\n"
                               + result.stderr.strip())
        compose_config = json.loads(result.stdout)
        for service in compose_config.get("services", {}).values():
            for port in service.get("ports", []):
                published = str(port.get("published", ""))
                if published and published in published_ports:
                    raise RuntimeError(f"Host port {published} is used by both "
                                       f"{published_ports[published]} and {target.profile}")
                if published:
                    published_ports[published] = target.profile


def ready_urls(target: Target) -> list[str]:
    profile = load_profile(target.profile)
    base = profile.base_url.rstrip("/")
    login = (profile.hints.get("auth") or {}).get("login_path")
    urls = [base + "/"]
    if login:
        urls.append(base + login)
    return list(dict.fromkeys(urls))


def wait_ready(target: Target, timeout_s: int,
               cancel: threading.Event | None = None) -> str:
    urls = ready_urls(target)
    request_timeout_s = 60 if target.profile == "fordiquez-laravel-store" else 8
    deadline = time.monotonic() + timeout_s
    next_notice = 0.0
    last = "no HTTP response"
    while time.monotonic() < deadline:
        if cancel and cancel.is_set():
            raise RuntimeError("Campaign interrupted")
        for url in urls:
            try:
                with urlopen(Request(url, headers={"User-Agent": "llm-campaign-readiness"}),
                             timeout=request_timeout_s) as response:
                    status = response.status
            except HTTPError as exc:
                status = exc.code
            except (URLError, OSError, TimeoutError) as exc:
                last = f"{url}: {exc}"
                continue
            if status < 500:
                return f"{url} ({status})"
            last = f"{url} returned {status}"
        if time.monotonic() >= next_notice:
            print(f"[{target.profile}] waiting for HTTP readiness: {last}", flush=True)
            next_notice = time.monotonic() + 30
        time.sleep(3)
    raise TimeoutError(f"{target.profile} did not become ready in {timeout_s}s: {last}")


def save_manifest(path: Path, manifest: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    write_atomic(path, json.dumps(manifest, indent=2) + "\n")
    lines = [f"# LLM campaign: {manifest['campaign']}", "",
             f"Provider: `{manifest['provider']}`; model: `{manifest['model']}`.", "",
             "| Target | Status | Successful LLM calls | Report |",
             "|---|---|---:|---|"]
    for target in TARGETS:
        entry = manifest["targets"].get(target.profile, {})
        report = entry.get("report")
        link = f"[report](../../{report})" if report else "—"
        lines.append(f"| {target.profile} | {entry.get('status', 'pending')} | "
                     f"{entry.get('llm_calls', 0)} | {link} |")
    write_atomic(path.parent / "summary.md", "\n".join(lines) + "\n")


def write_atomic(path: Path, content: str) -> None:
    """Retry Windows file replacement when OneDrive briefly opens the file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(
        f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    temporary.write_text(content, encoding="utf-8")
    for attempt in range(30):
        try:
            temporary.replace(path)
            return
        except PermissionError:
            if attempt == 29:
                raise
            time.sleep(min(0.1 * (attempt + 1), 1.0))


def restore_entries(campaign_dir: Path, manifest: dict) -> None:
    """Recover completed workers if OneDrive locked the shared manifest."""
    for target in TARGETS:
        path = campaign_dir / "entries" / f"{target.profile}.json"
        if not path.is_file():
            continue
        entry = json.loads(path.read_text(encoding="utf-8"))
        current = manifest["targets"].get(target.profile, {})
        if entry.get("finished_at", "") > current.get("finished_at", ""):
            manifest["targets"][target.profile] = entry


def run_fuzzer(target: Target, config_path: Path, log_path: Path,
               cancel: threading.Event | None = None) -> tuple[int, str | None]:
    cmd = [sys.executable, "-X", "utf8", str(ROOT / "run.py"),
           "--target", target.profile, "--llm", "--config", str(config_path)]
    run_id = None
    environment = dict(os.environ, PYTHONIOENCODING="utf-8")
    with log_path.open("w", encoding="utf-8") as log:
        process = subprocess.Popen(cmd, cwd=ROOT, env=environment,
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   text=True, encoding="utf-8", errors="replace",
                                   bufsize=1)
        if cancel:
            def stop_on_cancel() -> None:
                while process.poll() is None:
                    if cancel.wait(0.5):
                        if process.poll() is None:
                            process.terminate()
                        return
            threading.Thread(target=stop_on_cancel, daemon=True).start()
        try:
            assert process.stdout is not None
            for line in process.stdout:
                log.write(line)
                log.flush()
                print(f"[{target.profile}] {line}", end="", flush=True)
                match = RUN_ID.search(line)
                if match:
                    run_id = match.group(1)
            return process.wait(), run_id
        except BaseException:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
            raise


def inspect_report(target: Target, run_id: str | None, exit_code: int) -> dict:
    result = {"exit_code": exit_code, "run_id": run_id,
              "llm_calls": 0, "llm_warnings": []}
    if not run_id:
        return {**result, "status": "failed", "error": "No run ID in fuzzer output"}
    report_dir = ROOT / "reports" / target.profile / run_id
    report_file = report_dir / "artifacts" / "report.json"
    if exit_code or not report_file.is_file():
        return {**result, "status": "failed",
                "error": f"Fuzzer exited {exit_code}; inspect its campaign log"}
    report = json.loads(report_file.read_text(encoding="utf-8"))
    calls = list((report_dir / "artifacts" / "llm").glob("*.json"))
    log_file = report_dir / "artifacts" / "run.log"
    log_text = log_file.read_text(encoding="utf-8") if log_file.is_file() else ""
    warnings = [line.strip() for line in log_text.splitlines()
                if LLM_FALLBACK.search(line)]
    missing_identities = [name for name in load_profile(target.profile).identities
                          if f"identity '{name}' logged in" not in log_text]
    result.update(report=f"{target.profile}/{run_id}/report.md",
                  llm_calls=len(calls), llm_warnings=warnings,
                  missing_identities=missing_identities,
                  findings=len(report.get("confirmed_findings") or []))
    if not report.get("llm_enabled") or not calls:
        result.update(status="failed", error="No successful LLM calls recorded")
    elif warnings:
        result.update(status="partial", error="Some LLM steps fell back to heuristics")
    elif missing_identities:
        result.update(status="partial", error="Identity login missing: "
                      + ", ".join(missing_identities))
    else:
        result["status"] = "success"
    return result


def run_target(target: Target, config_path: Path, ford_config_path: Path,
               campaign_dir: Path, args: argparse.Namespace, manifest: dict,
               manifest_path: Path, manifest_lock: threading.Lock,
               cancel: threading.Event) -> dict:
    if cancel.is_set():
        return {"status": "cancelled"}
    entry = {"status": "running", "started_at": now()}
    with manifest_lock:
        manifest["targets"][target.profile] = entry
        try:
            save_manifest(manifest_path, manifest)
        except OSError as exc:
            print(f"[{target.profile}] manifest update delayed: {exc}", flush=True)
    compose = compose_base(target)
    try:
        up = compose + ["up", "-d"] + (["--build"] if args.build else [])
        print(f"[{target.profile}] starting Docker Compose...", flush=True)
        subprocess.run(up, cwd=ROOT, check=True, capture_output=True, text=True,
                       encoding="utf-8", errors="replace")
        entry["ready_at"] = wait_ready(target, args.startup_timeout, cancel)
        print(f"[{target.profile}] ready: {entry['ready_at']}", flush=True)
        if cancel.is_set():
            raise RuntimeError("Campaign interrupted")
        selected_config = (ford_config_path if target.profile == "fordiquez-laravel-store"
                           else config_path)
        exit_code, run_id = run_fuzzer(target, selected_config,
                                       campaign_dir / f"{target.profile}.log", cancel)
        entry.update(inspect_report(target, run_id, exit_code))
    except Exception as exc:
        detail = f"{type(exc).__name__}: {exc}"
        if isinstance(exc, subprocess.CalledProcessError) and exc.stderr:
            detail += f"; stderr: {exc.stderr.strip()}"
        if isinstance(exc, TimeoutError):
            diagnostics = subprocess.run(compose + ["logs", "--tail", "80",
                                                    "--no-color"], cwd=ROOT,
                                         capture_output=True, text=True,
                                         encoding="utf-8", errors="replace")
            startup_log = campaign_dir / f"{target.profile}.startup.log"
            startup_log.write_text(diagnostics.stdout + diagnostics.stderr,
                                   encoding="utf-8")
            detail += f"; startup log: {startup_log}"
        entry.update(status="failed", error=detail)
    finally:
        if not args.keep_running:
            print(f"[{target.profile}] stopping containers (volumes retained)...",
                  flush=True)
            try:
                down = subprocess.run(compose + ["down"], cwd=ROOT,
                                      capture_output=True, text=True,
                                      encoding="utf-8", errors="replace")
                if down.returncode:
                    entry["cleanup_error"] = down.stderr.strip()
            except OSError as exc:
                entry["cleanup_error"] = str(exc)
        entry["finished_at"] = now()
        try:
            write_atomic(campaign_dir / "entries" / f"{target.profile}.json",
                         json.dumps(entry, indent=2) + "\n")
        except OSError as exc:
            print(f"[{target.profile}] recovery record could not be saved: {exc}",
                  flush=True)
        with manifest_lock:
            try:
                save_manifest(manifest_path, manifest)
            except OSError as exc:
                print(f"[{target.profile}] manifest update delayed: {exc}",
                      flush=True)
    return entry


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default="config.yaml",
                        help="Fuzzer YAML config (default: config.yaml)")
    parser.add_argument("--campaign", default="llm_19_targets",
                        help="Stable manifest name for --resume")
    parser.add_argument("--targets", nargs="+", metavar="PROFILE",
                        help="Run selected profile names; default: all 19")
    parser.add_argument("--list", action="store_true", help="List profile names")
    parser.add_argument("--dry-run", action="store_true",
                        help="Validate files and print the plan; no containers or API calls")
    parser.add_argument("--resume", action="store_true",
                        help="Skip targets with a prior successful LLM run in this campaign")
    parser.add_argument("--jobs", type=int, default=1,
                        help="Maximum sites to run concurrently (default: 1)")
    parser.add_argument("--build", action="store_true",
                        help="Rebuild Docker images when starting each target")
    parser.add_argument("--keep-running", action="store_true",
                        help="Leave all started target containers running")
    parser.add_argument("--skip-smoke", action="store_true",
                        help="Skip the one-call LLM connectivity check")
    parser.add_argument("--startup-timeout", type=int, default=1200,
                        help="Seconds to wait for each app (default: 1200)")
    args = parser.parse_args(argv)
    if args.jobs < 1:
        parser.error("--jobs must be at least 1")

    if args.list:
        for target in TARGETS:
            print(target.profile)
        return 0
    if not re.fullmatch(r"[A-Za-z0-9_-]+", args.campaign):
        parser.error("--campaign may contain only letters, digits, hyphens, underscores")
    targets = selected_targets(args.targets)
    config_path = (ROOT / args.config).resolve()
    if not config_path.is_file():
        raise FileNotFoundError(config_path)
    config = load_config(str(config_path))
    llm_config = config.get("llm") or {}
    provider = (llm_config.get("provider") or "none").lower()
    if provider == "none":
        raise RuntimeError("Set llm.provider and llm.model in the YAML config")
    check_layout(targets)
    campaign_dir = ROOT / "reports" / "campaigns" / args.campaign
    manifest_path = campaign_dir / "manifest.json"
    if args.dry_run:
        print(f"Provider: {provider}; model: {llm_config.get('model', '(provider default)')}")
        for target in targets:
            print(f"{target.profile}: {target.project} -> {ready_urls(target)[0]}")
        print("Dry run complete: no containers or LLM API calls started.")
        return 0

    if manifest_path.exists():
        if not args.resume:
            raise RuntimeError(f"{manifest_path} exists; use --resume or a new --campaign")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if manifest.get("provider") != provider or manifest.get("model") != llm_config.get("model"):
            raise RuntimeError("Campaign provider/model changed; use a new --campaign name")
    else:
        manifest = {"campaign": args.campaign, "provider": provider,
                    "model": llm_config.get("model"), "created_at": now(), "targets": {}}
    restore_entries(campaign_dir, manifest)

    pending = [t for t in targets if not (
        args.resume
        and manifest["targets"].get(t.profile, {}).get("status") == "success"
        and (ROOT / "reports" / manifest["targets"][t.profile].get("report", "")).is_file()
    )]
    if not pending:
        save_manifest(manifest_path, manifest)
        print(f"All selected targets already have successful LLM runs: {campaign_dir / 'summary.md'}")
        return 0

    # run.py reads .env itself. Load it here too so credential and provider
    # connectivity problems fail before the first Docker target starts.
    subprocess.run(["docker", "info", "--format", "{{.ServerVersion}}"],
                   cwd=ROOT, check=True, capture_output=True)
    load_dotenv()
    client = build_client(llm_config, seed=int(config.get("run", {}).get("seed", 1337)))
    if not client.enabled:
        raise RuntimeError("Configured LLM client is disabled")
    if not args.skip_smoke:
        print(f"Checking {provider} model connectivity with one small LLM call...", flush=True)
        try:
            smoke = client.complete("Reply with a JSON object.", "Return {\"ok\": true}.",
                                    json_schema={"type": "object", "properties": {
                                        "ok": {"type": "boolean"}}, "required": ["ok"]})
        except Exception as exc:
            raise RuntimeError(f"LLM smoke call failed: {type(exc).__name__}: {exc}") from exc
        if not isinstance(smoke, dict) or smoke.get("ok") is not True:
            raise RuntimeError("LLM smoke call did not return {'ok': true}")
    campaign_dir.mkdir(parents=True, exist_ok=True)
    # Fordiquez needed a longer HTTP timeout in the baseline. Preserve the
    # chosen LLM provider/model while overriding only that target's timeout.
    ford_config = copy.deepcopy(config)
    ford_config.setdefault("engine", {})["timeout_s"] = max(
        45, int(ford_config.get("engine", {}).get("timeout_s", 15)))
    ford_config_path = campaign_dir / "fordiquez_config.yaml"
    ford_config_path.write_text(yaml.safe_dump(ford_config, sort_keys=False),
                                encoding="utf-8")
    save_manifest(manifest_path, manifest)

    for target in targets:
        if target not in pending:
            print(f"SKIP {target.profile}: prior successful LLM run", flush=True)
    print(f"Running {len(pending)} site(s), up to {args.jobs} concurrently.", flush=True)
    failures = 0
    cancel = threading.Event()
    manifest_lock = threading.Lock()
    executor = concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs)
    futures = {executor.submit(run_target, target, config_path, ford_config_path,
                               campaign_dir, args, manifest, manifest_path,
                               manifest_lock, cancel): target for target in pending}
    interrupted = False
    try:
        for future in concurrent.futures.as_completed(futures):
            target = futures[future]
            entry = future.result()
            print(f"[{target.profile}] result: {entry['status']}; "
                  f"LLM calls={entry.get('llm_calls', 0)}; "
                  f"report={entry.get('report', 'none')}", flush=True)
            if entry["status"] != "success":
                failures += 1
                print(f"[{target.profile}] attention: "
                      f"{entry.get('error', 'see campaign log')}", flush=True)
    except KeyboardInterrupt:
        interrupted = True
        cancel.set()
        for future in futures:
            future.cancel()
        print("Interrupted; stopping active scans and retaining volumes. "
              "Restart with --resume.", flush=True)
    finally:
        executor.shutdown(wait=True, cancel_futures=True)
    save_manifest(manifest_path, manifest)
    print(f"Campaign summary: {campaign_dir / 'summary.md'}", flush=True)
    return 130 if interrupted else (1 if failures else 0)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, RuntimeError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(2)
