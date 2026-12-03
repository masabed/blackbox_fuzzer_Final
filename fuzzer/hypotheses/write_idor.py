"""Detector 4 — write-IDOR (cross-user object *modification*), target-agnostic.

BolaDetector covers the read side (attacker *reads* a victim's object). This
detector covers the write side: attacker *mutates* a victim's object via an
unsafe PUT/PATCH whose owner check is missing — e.g. lowering someone else's
order total or editing another seller's product price.

Surface, discovered two ways (both generic, never a hardcoded payload):
  1. derived from the same `is_object_ref` endpoints recon already finds — any
     object addressed by id is a candidate for an unsafe write to that id;
  2. explicit `hints.flows.object_ref_write` entries, for write endpoints whose
     object id is NOT the user id (e.g. a product id) and so can't be derived
     from the GET surface alone. This is also how an endpoint that addresses
     its object through a JSON BODY field instead of a URL path segment is
     declared — set `id_in: body` plus `id_field`/`body_template` (and
     optionally `write_field`/`read_path`/`read_field`, and `body_format: form`
     for form-urlencoded apps with an HTML read-back); the oracle does the
     actual live read-write-read check either way.

LLM mechanism (point #2): pick which object-write endpoints and which field to
abuse. Deterministic fallback: PUT every object-ref path and let the oracle pick
a mutable field from the live object.
"""
from __future__ import annotations

from ..llm.client import LLMClient
from ..models import (BehaviorModel, EndpointInventory, Hypothesis,
                      TargetProfile, WorkflowStep, to_jsonable)

_SYSTEM = ("You are an API security tester. Given endpoints that modify an "
           "object addressed by id (PUT/PATCH), you identify which are "
           "write-IDOR candidates (owner check likely missing) and which body "
           "field an attacker would tamper with to prove impact.")

_SCHEMA = {
    "type": "object",
    "properties": {
        "candidates": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "endpoint": {"type": "string"},
                    "field": {"type": "string"},
                    "reason": {"type": "string"},
                },
                "required": ["endpoint"],
            },
        }
    },
    "required": ["candidates"],
}


class WriteIdorDetector:
    vuln_class = "write_idor"

    def generate(self, model: BehaviorModel, inventory: EndpointInventory,
                 profile: TargetProfile, llm: LLMClient, logger=None
                 ) -> list[Hypothesis]:
        flows = profile.hints.get("flows") or {}
        # 1) derive write candidates from the object-ref (GET) surface
        derived: list[dict] = []
        for ep in inventory.object_ref_endpoints():
            if ep.method != "GET":
                continue
            derived.append({"endpoint": f"PUT {ep.path}", "method": "PUT",
                            "path": ep.path, "id_source": "victim",
                            "object_id": None, "write_field": None})
        # 2) explicit hints (write endpoints whose id isn't the user id)
        for h in (flows.get("object_ref_write") or []):
            ep_key = h.get("endpoint")
            if not ep_key:
                continue
            method, _, path = ep_key.partition(" ")
            derived.append({"endpoint": ep_key, "method": (method or "PUT").upper(),
                            "path": path, "id_source": h.get("id_source", "victim"),
                            "object_id": h.get("object_id"),
                            "write_field": h.get("write_field"),
                            "id_in": h.get("id_in", "path"),
                            "id_field": h.get("id_field"),
                            "body_template": h.get("body_template"),
                            "body_format": h.get("body_format"),
                            "read_path": h.get("read_path"),
                            "read_field": h.get("read_field")})

        # de-dup by (method, path)
        uniq: dict[tuple, dict] = {}
        for c in derived:
            uniq.setdefault((c["method"], c["path"]), c)
        candidates = list(uniq.values())

        reasons: dict[str, str] = {}
        fields: dict[str, str] = {}
        if getattr(llm, "enabled", False) and candidates:
            try:
                user = ("Object-modifying endpoints:\n" + "\n".join(
                    f"- {c['endpoint']}" for c in candidates
                ) + "\n\nWhich are write-IDOR candidates, and which body field "
                    "would an attacker tamper with? Return endpoint keys.")
                out = llm.complete(_SYSTEM, user, temperature=0.1, json_schema=_SCHEMA)
                if logger:
                    logger.log_llm("phase2-write-idor", _SYSTEM, user, to_jsonable(out))
                for c in (out or {}).get("candidates", []):
                    if c.get("endpoint"):
                        reasons[c["endpoint"]] = c.get("reason", "")
                        if c.get("field"):
                            fields[c["endpoint"]] = c["field"]
            except Exception as e:
                if logger:
                    logger.warning(f"write-idor LLM assist failed ({e}); using all")

        hyps: list[Hypothesis] = []
        for i, c in enumerate(candidates, 1):
            key = c["endpoint"]
            reason = reasons.get(key, "object modified by id; owner check may be missing")
            # A profile-declared write_field is operator ground truth for this
            # endpoint; the LLM's suggestion only fills in when none is declared
            # (and must never be the id field itself - that is not a payload).
            llm_field = fields.get(key)
            if llm_field and llm_field == c.get("id_field"):
                llm_field = None
            write_field = c.get("write_field") or llm_field
            hyps.append(Hypothesis(
                id=f"write-idor-{i}",
                vuln_class=self.vuln_class,
                description=(f"Cross-user write: attacker modifies victim's object "
                             f"at {key}. {reason}"),
                steps=[WorkflowStep(endpoint=inventory.find("GET", c["path"]))]
                      if inventory.find("GET", c["path"]) else [],
                mutation={
                    "type": "cross_user_object_write",
                    "endpoint": key,
                    "method": c["method"],
                    "path": c["path"],
                    "id_source": c["id_source"],
                    "run_as": "attacker",
                    "owner": c["id_source"],
                    "object_id": c.get("object_id"),
                    "write_field": write_field,
                    "id_in": c.get("id_in", "path"),
                    "id_field": c.get("id_field"),
                    "body_template": c.get("body_template"),
                    "body_format": c.get("body_format"),
                    "read_path": c.get("read_path"),
                    "read_field": c.get("read_field"),
                },
                identity="attacker",
                source="llm" if reasons else "heuristic",
            ))
        return hyps
