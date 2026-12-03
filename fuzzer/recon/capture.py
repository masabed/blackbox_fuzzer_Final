"""Capture sources for Phase 0 recon.

Two capture sources, one normalized Flow shape:
  * HAR import  (load_har)            — browser/Burp/ZAP export; always available.
  * mitmproxy   (flows_from_mitm_dump) — reads the JSONL our addon writes.

The standalone addon lives at repo-root `mitm_addon.py` (run with
`mitmdump -s mitm_addon.py`); it emits one JSON object per flow to a file, which
flows_from_mitm_dump() then reads. Keeping the parsing here means the addon has
no dependency on the fuzzer package.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse, parse_qsl


@dataclass
class Flow:
    method: str
    url: str
    status: int = 0
    request_body: Any = None
    response_body: Any = None
    request_headers: dict[str, str] = field(default_factory=dict)
    response_headers: dict[str, str] = field(default_factory=dict)

    @property
    def path(self) -> str:
        return urlparse(self.url).path

    @property
    def query_params(self) -> list[str]:
        return [k for k, _ in parse_qsl(urlparse(self.url).query)]


def _maybe_json(text: Optional[str]) -> Any:
    if not text:
        return None
    try:
        return json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return text


def load_har(path: str | Path) -> list[Flow]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    flows: list[Flow] = []
    for entry in data.get("log", {}).get("entries", []):
        req = entry.get("request", {})
        resp = entry.get("response", {})
        req_body = (req.get("postData") or {}).get("text")
        resp_body = (resp.get("content") or {}).get("text")
        flows.append(Flow(
            method=req.get("method", "GET"),
            url=req.get("url", ""),
            status=resp.get("status", 0),
            request_body=_maybe_json(req_body),
            response_body=_maybe_json(resp_body),
            request_headers={h["name"]: h["value"] for h in req.get("headers", [])},
            response_headers={h["name"]: h["value"] for h in resp.get("headers", [])},
        ))
    return flows


def flows_from_mitm_dump(path: str | Path) -> list[Flow]:
    """Read the JSONL our mitm_addon.py writes (one flow object per line)."""
    flows: list[Flow] = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        obj = json.loads(line)
        flows.append(Flow(
            method=obj.get("method", "GET"),
            url=obj.get("url", ""),
            status=obj.get("status", 0),
            request_body=_maybe_json(obj.get("request_body")),
            response_body=_maybe_json(obj.get("response_body")),
            request_headers=obj.get("request_headers", {}),
            response_headers=obj.get("response_headers", {}),
        ))
    return flows


def load_flows(path: str | Path) -> list[Flow]:
    """Dispatch on extension/content: .har -> HAR, else JSONL mitm dump."""
    p = Path(path)
    if p.suffix.lower() == ".har":
        return load_har(p)
    # Peek: HAR is a single JSON object with "log".
    head = p.read_text(encoding="utf-8").lstrip()[:200]
    if head.startswith("{") and '"log"' in head:
        return load_har(p)
    return flows_from_mitm_dump(p)
