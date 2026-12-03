#!/usr/bin/env python3
"""CLI entry point.

Examples:
  python run.py --target juice-shop --llm           # LLM-assisted run (explicit)
  python run.py --target juice-shop --no-llm        # baseline (no LLM at all)
  python run.py --target juice-shop                 # mode follows config.yaml
  python run.py --target juice-shop --ablation      # baseline vs LLM, N trials
  python run.py --target juice-shop --capture reports/capture.jsonl
  python run.py --ablation --targets juice-shop vampi   # cross-target summary
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import yaml

from fuzzer.orchestrator import run_once, run_trials

# .env lives next to this file; keeping it here (and gitignored) means the user
# just edits the key in .env and runs — no `export` needed.
ENV_FILE = Path(__file__).resolve().parent / ".env"


def load_dotenv(path: Path = ENV_FILE) -> None:
    """Load KEY=VALUE lines from .env into os.environ (no dependency).

    Already-set environment variables win, so an explicit `export FOO=…` still
    overrides the file. Lines that are blank, commented (#), or malformed are
    skipped. Surrounding single/double quotes on the value are stripped.
    """
    try:
        text = path.read_text(encoding="utf-8")
    except (FileNotFoundError, OSError):
        return
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        key = key.strip()
        if key.startswith("export "):
            key = key[len("export "):].strip()
        if not key or key in os.environ:
            continue
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        os.environ[key] = val


def load_config(path: str) -> dict:
    p = Path(path)
    if not p.exists():
        return {}
    return yaml.safe_load(p.read_text(encoding="utf-8")) or {}


def main(argv=None) -> int:
    load_dotenv()  # make ANTHROPIC_API_KEY (etc.) from .env available
    ap = argparse.ArgumentParser(description="LLM-assisted black-box logic fuzzer")
    ap.add_argument("--target", help="target name under targets/")
    ap.add_argument("--targets", nargs="+",
                    help="multiple targets for a cross-target ablation summary")
    ap.add_argument("--base-url", default=None,
                    help="override the profile's base_url (black-box: point at "
                         "any target you control, e.g. http://127.0.0.1:3000)")
    ap.add_argument("--config", default="config.yaml")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--llm", action="store_true",
                      help="force an LLM-assisted run (requires llm.provider in "
                           "config.yaml: anthropic | ollama | venice | kimi | "
                           "openai, plus that provider's API key in .env)")
    mode.add_argument("--no-llm", action="store_true",
                      help="baseline: run the whole pipeline with no LLM calls")
    ap.add_argument("--ablation", action="store_true",
                    help="run baseline vs LLM over N trials and aggregate")
    ap.add_argument("--trials", type=int, default=None)
    ap.add_argument("--verbose", "-v", action="store_true",
                    help="verbose: show per-request/verify/LLM trace, with each "
                         "pipeline phase in its own color")
    ap.add_argument("--capture", default=None,
                    help="HAR or mitm JSONL capture to drive recon Phase 0")
    args = ap.parse_args(argv)

    config = load_config(args.config)
    if args.no_llm:
        config.setdefault("llm", {})["provider"] = "none"
    if args.llm:
        provider = (config.get("llm", {}).get("provider") or "none").lower()
        if provider == "none":
            ap.error("--llm requires llm.provider in config.yaml "
                     "(anthropic | ollama | venice | kimi | openai) plus that "
                     "provider's API key in .env; use --no-llm for the baseline")

    targets = args.targets or ([args.target] if args.target else [])
    if not targets:
        ap.error("provide --target <name> or --targets <a> <b> ...")
    if args.base_url and len(targets) > 1:
        ap.error("--base-url applies to a single target; use one --target")

    if args.ablation:
        summary = {"targets": {}}
        for tgt in targets:
            summary["targets"][tgt] = run_trials(
                tgt, config=config, capture=args.capture, trials=args.trials,
                base_url=args.base_url, verbose=args.verbose)
        _print_ablation(summary)
        out = Path("reports") / "cross_target_summary.json"
        out.parent.mkdir(exist_ok=True)
        out.write_text(json.dumps(summary, indent=2, default=str), encoding="utf-8")
        _write_summary_md(summary)
        cmp_path = _write_comparison_md(summary)
        print(f"\nCross-target summary -> {out}")
        if cmp_path:
            print(f"LLM vs baseline comparison -> {cmp_path}")
        return 0

    # single pass (one target)
    report = run_once(targets[0], llm_enabled=not args.no_llm, config=config,
                      capture=args.capture, base_url=args.base_url,
                      verbose=args.verbose)
    provider = (config.get("llm", {}).get("provider") or "none").lower()
    mode = "baseline (no LLM)" if provider == "none" else f"LLM ({provider})"
    from fuzzer.scoring import report_terminal
    from fuzzer.logging_conf import _supports_color
    print(report_terminal(report, color=_supports_color()))
    loc = f"(full report + evidence in reports/{report.target}/{report.run_id}/report.md)"
    if report.scored:
        print(f"[{mode}] {report.target}: P={report.precision:.2f} "
              f"R={report.recall:.2f} F1={report.f1:.2f} FP-rate={report.fp_rate:.2f}  "
              f"{loc}")
    else:
        n = len([f for f in report.confirmed_findings if f.is_confirmed()])
        print(f"[{mode}] {report.target}: black-box mode, "
              f"{n} finding(s) confirmed  {loc}")
    return 0


def _print_ablation(summary: dict) -> None:
    print("\n=== Ablation summary (mean over trials) ===")
    for tgt, res in summary["targets"].items():
        print(f"\n# {tgt}")
        for mode, agg in res.get("modes", {}).items():
            p, r, f1 = agg["precision"], agg["recall"], agg["f1"]
            print(f"  {mode:8s}  P={p['mean']:.2f}±{p['stdev']:.2f}  "
                  f"R={r['mean']:.2f}±{r['stdev']:.2f}  "
                  f"F1={f1['mean']:.2f}±{f1['stdev']:.2f}  "
                  f"confirmed={agg['confirmed_counts']}")


def _write_summary_md(summary: dict) -> None:
    lines = ["# Cross-target ablation summary", "",
             "| target | mode | precision | recall | F1 | FP-rate |",
             "|---|---|---|---|---|---|"]
    for tgt, res in summary["targets"].items():
        for mode, agg in res.get("modes", {}).items():
            lines.append(
                f"| {tgt} | {mode} | "
                f"{agg['precision']['mean']:.2f}±{agg['precision']['stdev']:.2f} | "
                f"{agg['recall']['mean']:.2f}±{agg['recall']['stdev']:.2f} | "
                f"{agg['f1']['mean']:.2f}±{agg['f1']['stdev']:.2f} | "
                f"{agg['fp_rate']['mean']:.2f}±{agg['fp_rate']['stdev']:.2f} |")
    Path("reports/cross_target_summary.md").write_text("\n".join(lines),
                                                       encoding="utf-8")


def _delta(llm: float, base: float) -> str:
    """Signed delta (LLM − baseline), arrow-annotated for quick scanning."""
    d = llm - base
    arrow = "▲" if d > 0.004 else ("▼" if d < -0.004 else "=")
    return f"{d:+.2f} {arrow}"


def _write_comparison_md(summary: dict):
    """Dedicated LLM-vs-baseline report: the project's headline ablation result.

    One section per target, overall + per-class, with the signed delta so a
    reader sees immediately where the LLM helps (recall of vuln variants) and
    where it costs (precision, from extra flagged candidates). Only targets run
    in both modes are compared; targets missing a mode are noted, not compared.
    """
    sections = ["# LLM vs baseline — ablation comparison", "",
                "Δ is LLM − baseline (mean over trials). ▲ LLM higher, "
                "▼ LLM lower. Precision/Recall/F1 higher is better; "
                "FP-rate lower is better.", ""]
    compared = 0
    for tgt, res in summary.get("targets", {}).items():
        modes = res.get("modes", {})
        base, llm = modes.get("baseline"), modes.get("llm")
        trials = res.get("trials", "?")
        sections.append(f"## {tgt}  (trials/mode: {trials})")
        if not (base and llm):
            have = ", ".join(modes) or "none"
            sections.append(f"\n_Not compared — need both modes, have: {have}._\n")
            continue
        compared += 1
        sections += [
            "", "**Overall (mean ± stdev)**", "",
            "| metric | baseline | LLM | Δ (LLM − base) |",
            "|---|---|---|---|",
        ]
        for label, key, lower_better in [("precision", "precision", False),
                                         ("recall", "recall", False),
                                         ("F1", "f1", False),
                                         ("FP-rate", "fp_rate", True)]:
            b, l = base[key], llm[key]
            note = " _(lower=better)_" if lower_better else ""
            sections.append(
                f"| {label}{note} | {b['mean']:.2f}±{b['stdev']:.2f} | "
                f"{l['mean']:.2f}±{l['stdev']:.2f} | {_delta(l['mean'], b['mean'])} |")
        sections += [
            "", f"Confirmed findings per trial — baseline {base['confirmed_counts']}, "
            f"LLM {llm['confirmed_counts']}.", "",
            "**Per vulnerability class**", "",
            "| class | metric | baseline | LLM | Δ |",
            "|---|---|---|---|---|",
        ]
        classes = sorted(set(base.get("per_class", {})) | set(llm.get("per_class", {})))
        zero = {"precision": {"mean": 0.0, "stdev": 0.0},
                "recall": {"mean": 0.0, "stdev": 0.0},
                "f1": {"mean": 0.0, "stdev": 0.0}}
        for cls in classes:
            bc = base.get("per_class", {}).get(cls, zero)
            lc = llm.get("per_class", {}).get(cls, zero)
            for label, key in [("precision", "precision"), ("recall", "recall"),
                               ("F1", "f1")]:
                sections.append(
                    f"| {cls} | {label} | {bc[key]['mean']:.2f} | "
                    f"{lc[key]['mean']:.2f} | {_delta(lc[key]['mean'], bc[key]['mean'])} |")
        sections.append("")
    if not compared:
        sections.append("\n_No target was run in both modes; "
                        "run without --no-llm/--llm to get the full ablation._")
    path = Path("reports/comparison_llm_vs_baseline.md")
    path.write_text("\n".join(sections), encoding="utf-8")
    return path


if __name__ == "__main__":
    sys.exit(main())
