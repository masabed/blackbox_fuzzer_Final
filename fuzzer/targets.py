"""Load a target profile (§6 targets.load).

A target is defined entirely by its `targets/<name>/profile.yaml` (base_url,
identities, hints). The engine, detectors and oracles are target-agnostic; adding
a target means adding a profile folder, never editing the core. The tool runs
fully black-box — there is no ground-truth provider.
"""
from __future__ import annotations

from pathlib import Path

import yaml

from .models import TargetProfile

TARGETS_DIR = Path(__file__).resolve().parent.parent / "targets"


def load_profile(target: str, targets_dir: Path | None = None,
                 base_url: str | None = None) -> TargetProfile:
    base = targets_dir or TARGETS_DIR
    pfile = base / target / "profile.yaml"
    if not pfile.exists():
        raise FileNotFoundError(f"No profile for target {target!r}: {pfile}")
    raw = yaml.safe_load(pfile.read_text(encoding="utf-8")) or {}
    # Black-box use: a CLI --base-url (or caller override) points the whole
    # pipeline at any target URL without editing the profile on disk.
    resolved_url = (base_url or raw["base_url"]).rstrip("/")
    return TargetProfile(
        name=raw.get("name", target),
        base_url=resolved_url,
        identities=raw.get("identities", {}) or {},
        hints=raw.get("hints", {}) or {},
    )


def load_target(target: str, targets_dir: Path | None = None,
                base_url: str | None = None) -> TargetProfile:
    return load_profile(target, targets_dir, base_url=base_url)
