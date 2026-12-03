"""Standalone mitmproxy addon for Phase 0 live capture.

Usage:
    mitmdump -s mitm_addon.py --set capture_out=reports/capture.jsonl \
        --set capture_host=127.0.0.1

Drive the target through this proxy (browser/app configured to use it); it
appends one JSON object per flow to the output file, which the fuzzer reads via
`fuzzer.recon.capture.flows_from_mitm_dump`. The addon has NO dependency on the
fuzzer package on purpose, so it can run in mitmproxy's own environment.

Scope safety (ops brief §0, §10): by default it only records flows whose host
contains `capture_host` (loopback), so you never capture third-party traffic.
"""
from __future__ import annotations

import json

from mitmproxy import http, ctx


class ReconCapture:
    def load(self, loader):
        loader.add_option("capture_out", str, "reports/capture.jsonl",
                          "Path to append captured flows (JSONL)")
        loader.add_option("capture_host", str, "127.0.0.1",
                          "Only capture flows whose host contains this string")

    def response(self, flow: http.HTTPFlow) -> None:
        host = flow.request.pretty_host or ""
        if ctx.options.capture_host and ctx.options.capture_host not in host:
            return
        try:
            req_body = flow.request.get_text(strict=False)
        except Exception:
            req_body = None
        try:
            resp_body = flow.response.get_text(strict=False) if flow.response else None
        except Exception:
            resp_body = None
        rec = {
            "method": flow.request.method,
            "url": flow.request.pretty_url,
            "status": flow.response.status_code if flow.response else 0,
            "request_body": req_body,
            "response_body": resp_body,
            "request_headers": dict(flow.request.headers),
            "response_headers": dict(flow.response.headers) if flow.response else {},
        }
        with open(ctx.options.capture_out, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, default=str) + "\n")


addons = [ReconCapture()]
