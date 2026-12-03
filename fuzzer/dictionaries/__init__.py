"""Externalized fuzzing dictionaries (the redesign's single source of truth).

The vulnerable-flow catalog and the mass-assignment field list used to be
hardcoded inside the detectors. They now live here as data, so adding a new
flow pattern or privilege field is a YAML edit, not a code change, and both the
canonicalize/flow-match front-end and the detectors read the same tables.
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

_DIR = Path(__file__).resolve().parent


@lru_cache(maxsize=None)
def _load(name: str) -> dict:
    p = _DIR / name
    return yaml.safe_load(p.read_text(encoding="utf-8")) or {}


def flow_patterns() -> list[dict[str, Any]]:
    """The vulnerable-flow pattern catalog (flow_patterns.yaml)."""
    return list(_load("flow_patterns.yaml").get("patterns", []))


def privilege_fields() -> list[dict[str, Any]]:
    """Unsolicited privilege field name/value pairs (privilege_fields.yaml)."""
    return [{"name": f["name"], "value": f["value"]}
            for f in _load("privilege_fields.yaml").get("fields", [])
            if isinstance(f, dict) and f.get("name")]


__all__ = ["flow_patterns", "privilege_fields"]
