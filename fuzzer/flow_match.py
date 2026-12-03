"""Phase 0.6 — Flow match (compare canonicalized signatures to the dictionary).

Each FlowSignature from canonicalize.py is tested against every vulnerable-flow
pattern in the externalized catalog (fuzzer/dictionaries/flow_patterns.yaml). A
match means "this observed endpoint has the SHAPE of a known logic vuln" — a
candidate worth testing. The matches are the bridge between the discovered
surface and the detectors: they say *which vuln classes are in play on which
endpoints*, as structured evidence (logged to flow_matches.json), before any
request is mutated.

This step is deterministic — it is pure dictionary lookup over the signatures.
The intelligence lives upstream (how well canonicalize labeled the signatures)
and downstream (the detector mutations and the oracle confirmation).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .dictionaries import flow_patterns
from .models import FlowSignature


@dataclass
class MatchedFlow:
    pattern_id: str
    vuln_class: str
    oracle: str
    endpoint: str                               # "METHOD /templated/path"
    signature: FlowSignature
    why: str = ""
    extra: dict[str, Any] = field(default_factory=dict)


def _matches(sig: FlowSignature, match: dict) -> bool:
    methods = match.get("method")
    if methods and sig.method.upper() not in {m.upper() for m in methods}:
        return False
    if match.get("path_has_object_id") and not sig.has_object_id:
        return False
    if match.get("has_body") and not sig.body_fields:
        return False
    want_returns = match.get("returns")
    if want_returns and sig.returns != want_returns:
        return False
    # has_param_role: the request carries at least one field/param whose
    # canonicalized role is in the requested set (e.g. a quantity/monetary field
    # for a logic_param candidate). Roles come from canonicalize.field_role.
    want_roles = match.get("has_param_role")
    if want_roles:
        want = {r.lower() for r in want_roles}
        if not any(str(role).lower() in want
                   for role in sig.param_roles.values()):
            return False
    return True


def match_flows(signatures: list[FlowSignature],
                patterns: list[dict] | None = None) -> list[MatchedFlow]:
    """Return every (signature, pattern) pair that matches, newest dictionary
    first. One endpoint may match several patterns (e.g. a POST with a body AND
    an object id)."""
    pats = patterns if patterns is not None else flow_patterns()
    out: list[MatchedFlow] = []
    for sig in signatures:
        for pat in pats:
            if _matches(sig, pat.get("match") or {}):
                out.append(MatchedFlow(
                    pattern_id=pat.get("id", "?"),
                    vuln_class=pat.get("vuln_class", "?"),
                    oracle=pat.get("oracle", ""),
                    endpoint=sig.key(),
                    signature=sig,
                    why=(pat.get("description") or "").strip(),
                    extra={"fields_from": pat.get("fields_from")},
                ))
    return out


def classes_in_play(matches: list[MatchedFlow]) -> set[str]:
    """The distinct vuln classes the dictionary says are worth testing."""
    return {m.vuln_class for m in matches}
