"""Structured run logging + prompt/response capture (§7 logging, §4 principle 4).

Every run gets a tidy directory reports/<target>/<run_id>/ with ONE main report
at its root and all supporting files tucked into an `artifacts/` subfolder:

  report.md                    - THE main human report (run root)
  artifacts/
    report.html                - same report, standalone HTML
    report.json                - the Report object as JSON
    run.log                    - human-readable structured log
    events.jsonl               - one JSON event per line (machine trace)
    flow_signatures.json, ...  - per-phase intermediates
    llm/<n>-<tag>.json         - every LLM prompt + raw response, in order
"""
from __future__ import annotations

import json
import logging
import os
import sys
import time
from pathlib import Path
from typing import Any

from .models import to_jsonable

# --------------------------------------------------------------------------- #
# ANSI colors — one hue per pipeline phase so the console is scannable.
# --------------------------------------------------------------------------- #
_RESET = "\033[0m"
_C = {
    "header":  "\033[1;36m",   # bold cyan  — run header
    "target":  "\033[36m",     # cyan       — target/config
    "recon":   "\033[34m",     # blue       — Phase 0 recon
    "identity":"\033[32m",     # green      — identities
    "modeling":"\033[35m",     # magenta    — Phase 1 modeling
    "detector":"\033[33m",     # yellow     — Phase 2 hypotheses
    "engine":  "\033[94m",     # bright blue— Phase 3 execute
    "oracle":  "\033[95m",     # bright mag — Phase 4 oracles
    "confirm": "\033[1;32m",   # bold green — confirmed findings
    "report":  "\033[1;92m",   # bold brightgreen — Phase 5 report
    "warn":    "\033[33m",
    "error":   "\033[31m",
    "debug":   "\033[90m",     # grey       — verbose trace
}

# message prefix -> phase color key (first match wins)
_PHASE_PREFIX = [
    ("===", "header"), ("target ", "target"),
    ("recon", "recon"), ("identity", "identity"),
    ("modeling", "modeling"), ("detector", "detector"),
    ("engine", "engine"), ("oracle", "oracle"),
    ("confirmed", "confirm"), ("report", "report"),
]


def _supports_color() -> bool:
    if os.environ.get("NO_COLOR") is not None:
        return False
    if os.environ.get("FORCE_COLOR") is not None:
        return True
    return sys.stdout.isatty() and os.environ.get("TERM", "") != "dumb"


class _ColorFormatter(logging.Formatter):
    """Colorize console lines by log level, then by pipeline-phase prefix."""

    def __init__(self, use_color: bool):
        super().__init__("%(levelname)s %(message)s")
        self.use_color = use_color

    def format(self, record: logging.LogRecord) -> str:
        base = super().format(record)
        if not self.use_color:
            return base
        if record.levelno >= logging.ERROR:
            key = "error"
        elif record.levelno >= logging.WARNING:
            key = "warn"
        elif record.levelno <= logging.DEBUG:
            key = "debug"
        else:
            key = next((k for p, k in _PHASE_PREFIX
                        if record.getMessage().startswith(p)), None)
        color = _C.get(key)
        return f"{color}{base}{_RESET}" if color else base


class RunLogger:
    def __init__(self, base_dir: str = "reports", run_id: str | None = None,
                 target: str | None = None, verbose: bool = False):
        self.run_id = run_id or time.strftime("%Y%m%d-%H%M%S")
        self.verbose = verbose
        # Each target keeps its own folder so runs from different targets never
        # intermingle: reports/<target>/<run_id>/ (or reports/<run_id>/ if none).
        root = Path(base_dir) / target if target else Path(base_dir)
        self.dir = root / self.run_id
        # One main report (report.md) lives at the run root; everything else —
        # logs, JSON intermediates, the HTML report, LLM captures — goes under
        # artifacts/ so a run folder is not a flat pile of files.
        self.artifacts_dir = self.dir / "artifacts"
        self.llm_dir = self.artifacts_dir / "llm"
        self.llm_dir.mkdir(parents=True, exist_ok=True)
        self._llm_counter = 0

        self.logger = logging.getLogger(f"fuzzer.{self.run_id}")
        self.logger.setLevel(logging.DEBUG)
        self.logger.handlers.clear()
        self.logger.propagate = False

        # File handler: full detail, never colored (ANSI would corrupt the log).
        fh = logging.FileHandler(self.artifacts_dir / "run.log", encoding="utf-8")
        fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
        fh.setLevel(logging.DEBUG)
        self.logger.addHandler(fh)

        # Console handler: colored by phase; DEBUG lines only when --verbose.
        ch = logging.StreamHandler()
        ch.setFormatter(_ColorFormatter(_supports_color()))
        ch.setLevel(logging.DEBUG if verbose else logging.INFO)
        self.logger.addHandler(ch)

        self._events = open(self.artifacts_dir / "events.jsonl", "a",
                            encoding="utf-8")

    # -- human log ---------------------------------------------------------- #
    def info(self, msg: str) -> None:
        self.logger.info(msg)

    def warning(self, msg: str) -> None:
        self.logger.warning(msg)

    def error(self, msg: str) -> None:
        self.logger.error(msg)

    def debug(self, msg: str) -> None:
        self.logger.debug(msg)

    # -- machine trace ------------------------------------------------------ #
    def event(self, kind: str, **payload: Any) -> None:
        rec = {"ts": time.time(), "kind": kind, **to_jsonable(payload)}
        self._events.write(json.dumps(rec, default=str) + "\n")
        self._events.flush()
        # In verbose mode, echo the key events as a grey trace line so each
        # request/verify/LLM call is visible live (not just in events.jsonl).
        if self.verbose:
            if kind == "request":
                self.logger.debug(
                    f"  → {payload.get('method','')} {payload.get('url','')} "
                    f"[{payload.get('status','?')}] {payload.get('size','?')}b "
                    f"({payload.get('hypothesis_id','')})")
            elif kind == "verify":
                self.logger.debug(
                    f"  ✔ verify {payload.get('vuln_class','')}/"
                    f"{payload.get('hypothesis','')}: {payload.get('status','')}"
                    f" — {payload.get('detail','')}")
            elif kind == "llm_call":
                self.logger.debug(
                    f"  ⚡ llm call #{payload.get('call','?')} "
                    f"[{payload.get('tag','')}]")

    # -- LLM capture (§7) --------------------------------------------------- #
    def log_llm(self, tag: str, system: str, user: str, response: Any,
                meta: dict | None = None) -> None:
        self._llm_counter += 1
        path = self.llm_dir / f"{self._llm_counter:03d}-{tag}.json"
        path.write_text(json.dumps({
            "call": self._llm_counter,
            "tag": tag,
            "system": system,
            "user": user,
            "response": response,
            "meta": meta or {},
        }, indent=2, default=str), encoding="utf-8")
        self.event("llm_call", tag=tag, call=self._llm_counter)

    def write_json(self, name: str, obj: Any, *, main: bool = False) -> Path:
        path = (self.dir if main else self.artifacts_dir) / name
        path.write_text(json.dumps(to_jsonable(obj), indent=2, default=str),
                        encoding="utf-8")
        return path

    def write_text(self, name: str, text: str, *, main: bool = False) -> Path:
        # main=True writes the single headline file (report.md) to the run root;
        # everything else lands in artifacts/.
        path = (self.dir if main else self.artifacts_dir) / name
        path.write_text(text, encoding="utf-8")
        return path

    def close(self) -> None:
        try:
            self._events.close()
        except Exception:
            pass
