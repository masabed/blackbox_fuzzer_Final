#!/usr/bin/env python3
"""Validate and summarize the 19 paired local campaign reports.

Run from the repository root, pointing --reports-root at the local reports
directory that contains the December 2026 baseline and LLM campaign. Raw
request/response and LLM prompt artifacts are deliberately not copied here.
"""
from __future__ import annotations

import argparse
import json
import re
from collections import Counter
from pathlib import Path


BASELINE_ROW = re.compile(
    r"^\| ([^|]+) \| \[([^]]+)\]\(([^/]+)/([^/]+)/report\.md\) \| (\d+) \|$",
    re.MULTILINE,
)


def summarize(reports_root: Path) -> dict:
    baseline_index = reports_root / "campaign_19_20261203_status.md"
    llm_index = reports_root / "campaigns" / "llm_19_targets" / "manifest.json"
    baseline_rows = BASELINE_ROW.findall(baseline_index.read_text(encoding="utf-8"))
    manifest = json.loads(llm_index.read_text(encoding="utf-8"))
    profiles = {row[2] for row in baseline_rows}
    if len(baseline_rows) != 19 or profiles != set(manifest["targets"]):
        raise ValueError("The baseline and LLM indexes do not cover the same 19 targets")

    targets = []
    baseline_classes: Counter[str] = Counter()
    llm_classes: Counter[str] = Counter()
    for merchant, _, profile, baseline_id, published_count in baseline_rows:
        entry = manifest["targets"][profile]
        if (entry.get("status") != "success" or entry.get("llm_calls", 0) < 1
                or entry.get("llm_warnings") or entry.get("missing_identities")):
            raise ValueError(f"Incomplete LLM run: {profile}: {entry.get('status')}")

        llm_id = entry["run_id"]
        baseline_dir = reports_root / profile / baseline_id
        llm_dir = reports_root / profile / llm_id
        for run_dir in (baseline_dir, llm_dir):
            if not (run_dir / "report.md").is_file():
                raise FileNotFoundError(run_dir / "report.md")
        baseline = json.loads((baseline_dir / "artifacts" / "report.json").read_text(encoding="utf-8"))
        llm = json.loads((llm_dir / "artifacts" / "report.json").read_text(encoding="utf-8"))
        call_files = list((llm_dir / "artifacts" / "llm").glob("*.json"))
        if baseline["llm_enabled"] or not llm["llm_enabled"]:
            raise ValueError(f"Run modes do not match the indexes: {profile}")
        if len(call_files) != entry["llm_calls"]:
            raise ValueError(f"LLM call count does not match captured calls: {profile}")

        baseline_findings = baseline["confirmed_findings"]
        llm_findings = llm["confirmed_findings"]
        if len(baseline_findings) != int(published_count) or len(llm_findings) != entry["findings"]:
            raise ValueError(f"Confirmed finding count does not match the indexes: {profile}")
        b_classes = Counter(f["vuln_class"] for f in baseline_findings)
        l_classes = Counter(f["vuln_class"] for f in llm_findings)
        baseline_classes.update(b_classes)
        llm_classes.update(l_classes)
        targets.append({
            "merchant": merchant,
            "profile": profile,
            "baseline_run_id": baseline_id,
            "llm_run_id": llm_id,
            "baseline_confirmations": len(baseline_findings),
            "llm_confirmations": len(llm_findings),
            "difference": len(llm_findings) - len(baseline_findings),
            "llm_calls": entry["llm_calls"],
            "baseline_by_class": dict(sorted(b_classes.items())),
            "llm_by_class": dict(sorted(l_classes.items())),
        })

    return {
        "campaign": manifest["campaign"],
        "provider": manifest["provider"],
        "model": manifest["model"],
        "target_count": len(targets),
        "baseline_confirmations": sum(baseline_classes.values()),
        "llm_confirmations": sum(llm_classes.values()),
        "baseline_by_class": dict(sorted(baseline_classes.items())),
        "llm_by_class": dict(sorted(llm_classes.items())),
        "targets_with_more": sum(t["difference"] > 0 for t in targets),
        "targets_with_equal": sum(t["difference"] == 0 for t in targets),
        "targets_with_fewer": sum(t["difference"] < 0 for t in targets),
        "successful_llm_calls": sum(t["llm_calls"] for t in targets),
        "targets": targets,
    }


def render_markdown(data: dict) -> str:
    lines = [
        "# Paired 19-site baseline and LLM campaign",
        "",
        f"All **{data['target_count']} baseline** reports were present with LLM disabled. "
        f"All **{data['target_count']} LLM** reports were present with LLM enabled, "
        "successful status, no recorded fallback or missing identity, and call "
        "counts matching their captured files.",
        "",
        f"Oracle confirmations: **{data['baseline_confirmations']} baseline** and "
        f"**{data['llm_confirmations']} LLM** (difference "
        f"{data['llm_confirmations'] - data['baseline_confirmations']:+d}). "
        f"The LLM runs recorded **{data['successful_llm_calls']} successful provider calls** "
        f"using `{data['provider']}` / `{data['model']}`.",
        "",
        f"Across targets: {data['targets_with_more']} had more confirmations with the LLM, "
        f"{data['targets_with_equal']} were equal, and {data['targets_with_fewer']} had fewer.",
        "",
        "| Class | Baseline | LLM | Difference |",
        "|---|---:|---:|---:|",
    ]
    for name in sorted(set(data["baseline_by_class"]) | set(data["llm_by_class"])):
        before = data["baseline_by_class"].get(name, 0)
        after = data["llm_by_class"].get(name, 0)
        lines.append(f"| {name} | {before} | {after} | {after-before:+d} |")
    lines.extend(["", "| Merchant | Baseline | LLM | Difference | LLM calls |",
                  "|---|---:|---:|---:|---:|"])
    for target in data["targets"]:
        lines.append(f"| {target['merchant']} | {target['baseline_confirmations']} | "
                     f"{target['llm_confirmations']} | {target['difference']:+d} | "
                     f"{target['llm_calls']} |")
    lines.extend([
        "",
        "## Interpretation",
        "",
        "These are oracle-confirmed hypotheses, not counts of independent vulnerabilities. "
        "Several parameter values can confirm the same underlying flaw. Some invariant "
        "checks establish accepted requests and a completed flow without proving persisted "
        "state. The report JSON and replay evidence should be reviewed for each claim.",
        "",
        "The LLM scans reused the local seeded databases after the baseline scans. "
        "Because the initial database states and scan times were not identical, this "
        "difference is descriptive and does not isolate the LLM's causal effect. "
        "These counts are not precision or recall against an independent ground truth.",
        "",
        "`paired_19_20261205.json` records the exact run IDs and class counts. "
        "The raw reports, HTTP bodies, cookies, and LLM prompt captures remain in the "
        "local campaign folder and are not included in this branch.",
        "",
    ])
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reports-root", type=Path, default=Path("reports"))
    parser.add_argument("--output-prefix", type=Path,
                        default=Path("reports/paired_19_20261205"))
    args = parser.parse_args()
    data = summarize(args.reports_root)
    args.output_prefix.parent.mkdir(parents=True, exist_ok=True)
    args.output_prefix.with_suffix(".json").write_text(
        json.dumps(data, indent=2) + "\n", encoding="utf-8")
    args.output_prefix.with_suffix(".md").write_text(
        render_markdown(data), encoding="utf-8")
    print(f"Validated {data['target_count']} pairs: "
          f"{data['baseline_confirmations']} baseline, "
          f"{data['llm_confirmations']} LLM confirmations")


if __name__ == "__main__":
    main()
