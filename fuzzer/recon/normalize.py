"""Normalize raw flows into EndpointInventory + WorkflowGraph (§4 Phase 0).

This is what makes the fuzzer generalize: the attack surface is *discovered* per
target from real traffic, never hardcoded. Path segments that look like object
ids (numeric / UUID / hex) are templated to {id} and the endpoint is flagged
`is_object_ref` — the signal the BOLA detector keys on.
"""
from __future__ import annotations

import re
from typing import Iterable

from ..models import Endpoint, EndpointInventory, WorkflowGraph, WorkflowStep
from .capture import Flow

_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                   r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_NUMERIC = re.compile(r"^\d+$")
_LONGHEX = re.compile(r"^[0-9a-fA-F]{16,}$")


def _is_id_segment(seg: str) -> bool:
    return bool(_NUMERIC.match(seg) or _UUID.match(seg) or _LONGHEX.match(seg))


def templatize(path: str) -> tuple[str, bool]:
    """Return (templated_path, has_object_ref)."""
    parts = path.split("/")
    out, has_ref = [], False
    for seg in parts:
        if seg and _is_id_segment(seg):
            out.append("{id}")
            has_ref = True
        else:
            out.append(seg)
    return "/".join(out), has_ref


def _body_fields(body) -> list[str]:
    if isinstance(body, dict):
        return list(body.keys())
    if isinstance(body, list) and body and isinstance(body[0], dict):
        return list(body[0].keys())
    return []


def normalize(flows: Iterable[Flow], target: str
              ) -> tuple[EndpointInventory, WorkflowGraph]:
    by_key: dict[str, Endpoint] = {}
    ordered_keys: list[str] = []

    for f in flows:
        tpath, has_ref = templatize(f.path)
        # Query param referencing an object id also flags the endpoint.
        ref_param = any(p.lower().endswith("id") for p in f.query_params)
        key = f"{f.method.upper()} {tpath}"

        ep = by_key.get(key)
        if ep is None:
            ep = Endpoint(method=f.method.upper(), path=tpath,
                          is_object_ref=has_ref or ref_param)
            by_key[key] = ep
            ordered_keys.append(key)
        else:
            ep.is_object_ref = ep.is_object_ref or has_ref or ref_param

        for p in f.query_params:
            if p not in ep.params:
                ep.params.append(p)
        for bf in _body_fields(f.request_body):
            if bf not in ep.body_fields:
                ep.body_fields.append(bf)
        if len(ep.examples) < 3:
            ep.examples.append({
                "url": f.url, "status": f.status,
                "request_body": f.request_body,
                "response_body": _trim(f.response_body),
            })

    inventory = EndpointInventory(target=target, endpoints=list(by_key.values()))

    # A lightweight workflow graph: the observed order of distinct endpoints,
    # each step depending on the previous one. Extraction hooks are inferred for
    # auth tokens so stateful sequences can be replayed.
    steps: list[WorkflowStep] = []
    prev_id: str | None = None
    for i, key in enumerate(ordered_keys):
        ep = by_key[key]
        extracts = {}
        if any("token" in str(e.get("response_body")).lower() for e in ep.examples):
            extracts["token"] = "authentication.token"
        step = WorkflowStep(endpoint=ep,
                            depends_on=[prev_id] if prev_id else [],
                            extracts=extracts)
        steps.append(step)
        prev_id = f"step{i}"
    graph = WorkflowGraph(target=target, steps=steps)
    return inventory, graph


def merge_inventories(a: EndpointInventory, b: EndpointInventory
                      ) -> EndpointInventory:
    """Union two inventories by endpoint key; OR `is_object_ref`, union params
    and body_fields. Lets a hint-bootstrapped surface and a probe-discovered one
    be combined without the detectors seeing a difference."""
    by_key: dict[str, Endpoint] = {}
    order: list[str] = []
    for ep in list(a.endpoints) + list(b.endpoints):
        k = ep.key()
        cur = by_key.get(k)
        if cur is None:
            by_key[k] = Endpoint(method=ep.method, path=ep.path,
                                 params=list(ep.params),
                                 body_fields=list(ep.body_fields),
                                 is_object_ref=ep.is_object_ref,
                                 examples=list(ep.examples))
            order.append(k)
        else:
            cur.is_object_ref = cur.is_object_ref or ep.is_object_ref
            for p in ep.params:
                if p not in cur.params:
                    cur.params.append(p)
            for f in ep.body_fields:
                if f not in cur.body_fields:
                    cur.body_fields.append(f)
            for ex in ep.examples:
                if len(cur.examples) < 3:
                    cur.examples.append(ex)
    return EndpointInventory(target=a.target or b.target,
                             endpoints=[by_key[k] for k in order])


def _trim(body, limit: int = 500):
    s = body if isinstance(body, str) else None
    if s and len(s) > limit:
        return s[:limit] + "…"
    return body
