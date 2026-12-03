"""Detector 1 — BOLA / IDOR (target-agnostic).

Finds endpoints that address an object by id and proposes a cross-user access:
run as the attacker against an object owned by the victim. Keys purely on the
generic `is_object_ref` signal from recon, so it works on any target.

LLM mechanism (point #2): confirm which object-reference endpoints are the most
promising and phrase the cross-user test. Deterministic fallback: test every
object-ref endpoint.
"""
from __future__ import annotations

from ..llm.client import LLMClient
from ..models import (BehaviorModel, EndpointInventory, Hypothesis,
                      TargetProfile, WorkflowStep, to_jsonable)

_SYSTEM = ("You are an API security tester. Given endpoints that reference an "
           "object by id, you identify which are Broken-Object-Level-"
           "Authorization (BOLA/IDOR) candidates and why.")

_SCHEMA = {
    "type": "object",
    "properties": {
        "candidates": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "endpoint": {"type": "string"},
                    "reason": {"type": "string"},
                },
                "required": ["endpoint"],
            },
        }
    },
    "required": ["candidates"],
}


class BolaDetector:
    vuln_class = "bola"

    def generate(self, model: BehaviorModel, inventory: EndpointInventory,
                 profile: TargetProfile, llm: LLMClient, logger=None
                 ) -> list[Hypothesis]:
        candidates = inventory.object_ref_endpoints()
        # Honor an explicit hint if the recon surface missed the key endpoint.
        hint = (profile.hints.get("flows") or {}).get("object_ref")
        reasons: dict[str, str] = {}

        if getattr(llm, "enabled", False) and candidates:
            try:
                user = ("Object-reference endpoints:\n" + "\n".join(
                    f"- {e.key()}" for e in candidates
                ) + "\n\nWhich are BOLA candidates? Return the endpoint keys.")
                out = llm.complete(_SYSTEM, user, temperature=0.1, json_schema=_SCHEMA)
                if logger:
                    logger.log_llm("phase2-bola", _SYSTEM, user, to_jsonable(out))
                for c in (out or {}).get("candidates", []):
                    if c.get("endpoint"):
                        reasons[c["endpoint"]] = c.get("reason", "")
            except Exception as e:
                if logger:
                    logger.warning(f"bola LLM assist failed ({e}); using all refs")

        hyps: list[Hypothesis] = []
        seen = set()
        for i, ep in enumerate(candidates, 1):
            if ep.method != "GET":        # read-type BOLA first; safest to confirm
                continue
            key = ep.key()
            seen.add(key)
            reason = reasons.get(key, "object addressed by id; owner check may be missing")
            hyps.append(Hypothesis(
                id=f"bola-{i}",
                vuln_class=self.vuln_class,
                description=f"Cross-user access: attacker reads victim's object at {key}. {reason}",
                steps=[WorkflowStep(endpoint=ep)],
                mutation={
                    "type": "cross_user_object_access",
                    "endpoint": key,
                    "method": ep.method,
                    "path": ep.path,
                    "id_source": "victim",      # substitute victim's object id
                    "run_as": "attacker",
                    "owner": "victim",
                },
                identity="attacker",
                source="llm" if reasons else "heuristic",
            ))

        if hint and hint.get("endpoint") not in seen:
            ep_key = hint["endpoint"]
            method, _, path = ep_key.partition(" ")
            hyps.append(Hypothesis(
                id=f"bola-hint",
                vuln_class=self.vuln_class,
                description=f"Cross-user access (profile hint) at {ep_key}",
                steps=[],
                mutation={
                    "type": "cross_user_object_access",
                    "endpoint": ep_key, "method": method, "path": path,
                    "id_source": hint.get("id_source", "victim"),
                    "run_as": "attacker", "owner": hint.get("id_source", "victim"),
                },
                identity="attacker",
                source="heuristic",
            ))
        return hyps
