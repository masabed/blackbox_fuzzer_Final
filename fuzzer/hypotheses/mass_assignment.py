"""Detector 3 — mass assignment (target-agnostic).

On object-creation endpoints, proposes *unsolicited* privilege fields the client
should not be able to set (role, isAdmin, ...). Keys on creation endpoints
(POST with a body) and the `immutable_field` rules from Phase 1.

LLM mechanism (point #2): propose the field names + values most likely to be
silently honored (role="admin", isAdmin=true, ...). Deterministic fallback: a
fixed privilege-field list.
"""
from __future__ import annotations

from ..dictionaries import privilege_fields as _dict_privilege_fields
from ..llm.client import LLMClient
from ..models import (BehaviorModel, EndpointInventory, Hypothesis,
                      TargetProfile, to_jsonable)

# Cap on how many privilege fields to try per target endpoint. The dictionary
# is priority-ordered, so this keeps the highest-value escalation shapes while
# bounding live requests (hypotheses = targets x fields) per §12's throttle.
_MAX_FIELDS = 15

_SYSTEM = ("You are an API security tester specializing in mass-assignment. "
           "Given a create-object endpoint, you propose unsolicited fields a "
           "naive mass-assignment would accept to escalate privilege.")

_SCHEMA = {
    "type": "object",
    "properties": {
        "fields": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "name": {"type": "string"},
                    "value": {},
                },
                "required": ["name", "value"],
            },
        }
    },
    "required": ["fields"],
}

def _fallback_fields() -> list[dict]:
    """Privilege-field list, loaded from the externalized dictionary
    (fuzzer/dictionaries/privilege_fields.yaml). Falls back to a minimal inline
    set only if the dictionary is unavailable, so the detector always runs."""
    try:
        fields = _dict_privilege_fields()
        if fields:
            return fields
    except Exception:
        pass
    return [{"name": "role", "value": "admin"},
            {"name": "isAdmin", "value": True}]


class MassAssignmentDetector:
    vuln_class = "mass_assignment"

    def generate(self, model: BehaviorModel, inventory: EndpointInventory,
                 profile: TargetProfile, llm: LLMClient, logger=None
                 ) -> list[Hypothesis]:
        flows = profile.hints.get("flows") or {}
        register = flows.get("register")
        if register:
            targets = [register]
        else:
            # Discover create endpoints from the inventory.
            targets = [{
                "method": ep.method, "path": ep.path,
                "body": {f: "x" for f in ep.body_fields},
                "identity": "attacker", "observe": True,
            } for ep in inventory.endpoints
                if ep.method == "POST" and ep.body_fields]
        if not targets:
            return []

        fields = self._fields(model, llm, logger)[:_MAX_FIELDS]
        hyps: list[Hypothesis] = []
        n = 0
        for tgt in targets:
            for fld in fields:
                n += 1
                plan = [_with_injected_field(tgt, fld)]
                hyps.append(Hypothesis(
                    id=f"massassign-{n}",
                    vuln_class=self.vuln_class,
                    description=f"Create object at {tgt.get('path')} with "
                                f"unsolicited {fld['name']}={fld['value']!r}.",
                    steps=[],
                    mutation={
                        "type": "mass_assignment",
                        "path": tgt.get("path"),
                        "method": tgt.get("method", "POST"),
                        "injected_field": fld,
                        "plan": plan,
                        "privilege_check": (register or {}).get(
                            "privilege_check",
                            {"field": fld["name"], "equals": fld["value"]}),
                    },
                    identity="attacker",
                    source="llm" if getattr(llm, "enabled", False) else "heuristic",
                ))
        return hyps

    def _fields(self, model: BehaviorModel, llm: LLMClient, logger):
        fallback = _fallback_fields()
        if not getattr(llm, "enabled", False):
            return fallback
        try:
            immut = [r.subject.get("field") for r in model.rules
                     if r.kind == "immutable_field"]
            user = ("Create-object endpoint. Fields that should NOT be client-"
                    f"settable (hints): {immut}. Propose unsolicited field "
                    "name/value pairs to attempt privilege escalation.")
            out = llm.complete(_SYSTEM, user, temperature=0.1, json_schema=_SCHEMA)
            if logger:
                logger.log_llm("phase2-mass_assignment", _SYSTEM, user, to_jsonable(out))
            fields = [{"name": f["name"], "value": f["value"]}
                      for f in (out or {}).get("fields", [])
                      if f.get("name")]
            return fields or fallback
        except Exception as e:
            if logger:
                logger.warning(f"mass_assignment LLM assist failed ({e}); fallback")
            return fallback


def _with_injected_field(tgt: dict, fld: dict) -> dict:
    import copy
    action = copy.deepcopy(tgt)
    body = dict(action.get("body") or {})
    body[fld["name"]] = fld["value"]
    action["body"] = body
    action["observe"] = True
    action.setdefault("identity", "attacker")
    return action
