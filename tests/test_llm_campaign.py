"""An LLM campaign is only complete when a provider call actually succeeded."""
import json
import threading
from pathlib import Path
from types import SimpleNamespace

import local_targets.run_llm_campaign as campaign


def test_report_inspection_requires_real_llm_call_and_all_logins(tmp_path, monkeypatch):
    monkeypatch.setattr(campaign, "ROOT", tmp_path)
    monkeypatch.setattr(campaign, "load_profile", lambda name: SimpleNamespace(
        identities={"attacker": {}, "victim": {}}))
    target = campaign.Target("merchant", "merchant", "fz_merchant")
    artifacts = tmp_path / "reports" / "merchant" / "20261204-120000" / "artifacts"
    artifacts.mkdir(parents=True)
    (artifacts / "report.json").write_text(json.dumps({
        "llm_enabled": True, "confirmed_findings": []}), encoding="utf-8")
    (artifacts / "run.log").write_text(
        "INFO identity 'attacker' logged in\nINFO identity 'victim' logged in\n",
        encoding="utf-8")

    empty = campaign.inspect_report(target, "20261204-120000", 0)
    assert empty["status"] == "failed"
    assert empty["llm_calls"] == 0

    llm_dir = artifacts / "llm"
    llm_dir.mkdir()
    (llm_dir / "001-phase1-modeling.json").write_text("{}", encoding="utf-8")
    assert campaign.inspect_report(target, "20261204-120000", 0)["status"] == "success"

    (artifacts / "run.log").write_text("INFO identity 'attacker' logged in\n",
                                        encoding="utf-8")
    missing_login = campaign.inspect_report(target, "20261204-120000", 0)
    assert missing_login["status"] == "partial"
    assert missing_login["missing_identities"] == ["victim"]

    (artifacts / "run.log").write_text(
        "INFO identity 'attacker' logged in\nINFO identity 'victim' logged in\n"
        "WARNING canonicalize LLM failed (timeout); heuristic only\n",
        encoding="utf-8")
    fallback = campaign.inspect_report(target, "20261204-120000", 0)
    assert fallback["status"] == "partial"
    assert fallback["llm_warnings"]


def test_campaign_can_schedule_two_sites_together(tmp_path, monkeypatch):
    monkeypatch.setattr(campaign, "ROOT", tmp_path)
    monkeypatch.setattr(campaign, "TARGETS", (
        campaign.Target("one", "one", "fz_one"),
        campaign.Target("two", "two", "fz_two")))
    monkeypatch.setattr(campaign, "check_layout", lambda targets: None)
    monkeypatch.setattr(campaign, "load_dotenv", lambda: None)
    monkeypatch.setattr(campaign, "build_client", lambda config, seed: SimpleNamespace(enabled=True))
    monkeypatch.setattr(campaign.subprocess, "run", lambda *args, **kwargs: None)
    (tmp_path / "config.yaml").write_text(
        "llm:\n  provider: anthropic\n  model: test-model\n", encoding="utf-8")
    both_started = threading.Barrier(2, timeout=3)

    def fake_run_target(target, *args):
        both_started.wait()
        return {"status": "success", "llm_calls": 1}

    monkeypatch.setattr(campaign, "run_target", fake_run_target)
    assert campaign.main(["--jobs", "2", "--skip-smoke", "--campaign", "parallel-test"]) == 0


def test_manifest_write_retries_temporary_file_lock(tmp_path, monkeypatch):
    original_replace = Path.replace
    attempts = 0

    def intermittently_locked(path, destination):
        nonlocal attempts
        attempts += 1
        if attempts < 3:
            raise PermissionError("file in use")
        return original_replace(path, destination)

    monkeypatch.setattr(Path, "replace", intermittently_locked)
    path = tmp_path / "manifest.json"
    campaign.write_atomic(path, '{"ok":true}\n')
    assert attempts == 3
    assert json.loads(path.read_text(encoding="utf-8")) == {"ok": True}


def test_ford_readiness_allows_slow_http_response(monkeypatch):
    timeouts = []

    class Response:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

    monkeypatch.setattr(campaign, "ready_urls", lambda target: ["http://localhost:9099/"])
    monkeypatch.setattr(campaign, "urlopen", lambda request, timeout: (
        timeouts.append(timeout) or Response()))
    campaign.wait_ready(campaign.Target("fordiquez-laravel-store", "ford", "fz_ford"), 1200)
    assert timeouts == [60]
