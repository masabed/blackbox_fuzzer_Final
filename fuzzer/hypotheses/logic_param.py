"""Detector 2 — parameter/logic invariant abuse (target-agnostic).

Targets numeric/monetary invariants discovered in Phase 1 (e.g. quantity >= 1,
total >= 0) and proposes *valid-typed but semantically abusive* values that
violate them (negative / zero quantities). It reaches the mutable field two ways,
both target-agnostic:

  1. **Hinted recipe** — a stateful `hints.flows.order` sequence (from recon or
     the student) that builds up to the mutable field, e.g. Juice Shop's
     add-item -> set-quantity -> checkout.
  2. **Discovered surface** — any write endpoint the recon/canonicalize layer
     surfaced whose body carries a quantity/monetary field AND for which a
     *known-good* example body was observed (captured traffic, or Stage 2's
     controlled echo-write). The detector replays that accepted body with only
     the numeric field changed to an abusive value — no hand-written recipe.

LLM mechanism (point #2): schema-aware mutation — propose values that are the
right *type* yet break the business rule. Deterministic fallback: a fixed set
of boundary-violating values.
"""
from __future__ import annotations

from urllib.parse import urlparse

from ..canonicalize import numeric_invariant_field
from ..llm.client import LLMClient
from ..models import (BehaviorModel, EndpointInventory, Hypothesis,
                      TargetProfile, to_jsonable)

# How many discovered (endpoint, field) write targets to synthesize from, so a
# large surface can't explode the hypothesis count.
_MAX_DISCOVERED = 5
_WRITE_METHODS = {"POST", "PUT", "PATCH"}

_SYSTEM = ("You are a business-logic fuzzer. Given a numeric field and its "
           "invariant, you propose values that are the correct DATA TYPE but "
           "semantically abusive — they satisfy a naive type check yet violate "
           "the business rule (e.g. negative or zero quantities, huge values).")

_SCHEMA = {
    "type": "object",
    "properties": {"values": {"type": "array", "items": {"type": "number"}}},
    "required": ["values"],
}

_FALLBACK_VALUES = {
    "quantity": [-1, 0, -100],
    "qty": [-1, 0, -100],
    "amount": [-1, 0, -9999],
    "count": [-1, 0],
    "default": [-1, 0, -999],
}


class LogicParamDetector:
    vuln_class = "logic_param"

    def generate(self, model: BehaviorModel, inventory: EndpointInventory,
                 profile: TargetProfile, llm: LLMClient, logger=None
                 ) -> list[Hypothesis]:
        src = "llm" if getattr(llm, "enabled", False) else "heuristic"
        hyps: list[Hypothesis] = []

        # Path 1 — hinted stateful recipe (if the target profile supplies one).
        flows = profile.hints.get("flows") or {}
        order = flows.get("order")
        if order:
            mutable_field = self._mutable_field(order)
            for i, val in enumerate(self._values(mutable_field, model, llm,
                                                 logger), 1):
                plan = _clone_plan(order)
                hyps.append(Hypothesis(
                    id=f"logic-{i}",
                    vuln_class=self.vuln_class,
                    description=f"Set '{mutable_field}' to {val} and complete the "
                                f"order; expect the invariant to hold but it may "
                                f"not.",
                    steps=[],
                    mutation={
                        "type": "invariant_violation",
                        "field": mutable_field,
                        "value": val,
                        "plan": plan,
                        "invariant": {"field": mutable_field, "op": ">=",
                                      "value": 1},
                    },
                    identity="attacker",
                    source=src,
                ))

        # Path 2 — discovered surface: any write endpoint whose body carries a
        # quantity/monetary field AND for which a known-good example body was
        # observed. No hand-written recipe needed — replay the accepted body with
        # the one numeric field set to an abusive value.
        hyps.extend(self._from_discovered_surface(model, inventory, llm, logger))
        return hyps

    def _from_discovered_surface(self, model: BehaviorModel,
                                 inventory: EndpointInventory, llm: LLMClient,
                                 logger=None) -> list[Hypothesis]:
        src = "llm" if getattr(llm, "enabled", False) else "heuristic"
        hyps: list[Hypothesis] = []
        seen: set[tuple[str, str, str]] = set()
        n = 0
        for ep in inventory.endpoints:
            if n >= _MAX_DISCOVERED:
                break
            if ep.method.upper() not in _WRITE_METHODS:
                continue
            hit = numeric_invariant_field(ep.body_fields)
            if not hit:
                continue
            field, role = hit
            body = self._example_body(ep)
            if not body or field not in body:
                continue   # need a known-good body that actually carries the field
            path = self._example_path(ep) or ep.path
            key = (ep.method.upper(), path, field)
            if key in seen:
                continue
            seen.add(key)
            n += 1
            threshold = 0 if role == "monetary" else 1
            for j, val in enumerate(self._values(field, model, llm, logger), 1):
                plan = [{
                    "name": "mutate",
                    "method": ep.method.upper(),
                    "path": path,
                    "identity": "attacker",
                    "body": dict(body),
                    "mutable_field": field,
                    "observe": True,
                }]
                hyps.append(Hypothesis(
                    id=f"logic-d{n}-{j}",
                    vuln_class=self.vuln_class,
                    description=f"Replay accepted {ep.method.upper()} {path} with "
                                f"'{field}' set to {val} ({role}); invariant "
                                f"{field} >= {threshold} may not be enforced.",
                    steps=[],
                    mutation={
                        "type": "invariant_violation",
                        "field": field,
                        "value": val,
                        "plan": plan,
                        "invariant": {"field": field, "op": ">=",
                                      "value": threshold},
                    },
                    identity="attacker",
                    source=src,
                ))
        if logger and hyps:
            logger.info(f"logic_param: synthesized {len(hyps)} hypothesis(es) "
                        f"from {n} discovered write endpoint(s)")
        return hyps

    @staticmethod
    def _example_body(ep) -> dict | None:
        """First observed example whose request_body is a non-empty dict — a body
        the server already accepted for this endpoint."""
        for ex in getattr(ep, "examples", None) or []:
            rb = ex.get("request_body") if isinstance(ex, dict) else None
            if isinstance(rb, dict) and rb:
                return rb
        return None

    @staticmethod
    def _example_path(ep) -> str | None:
        """Concrete path from an observed example URL, so {id} targets a real
        object rather than the templated placeholder."""
        for ex in getattr(ep, "examples", None) or []:
            url = ex.get("url") if isinstance(ex, dict) else None
            if url:
                p = urlparse(url).path
                if p:
                    return p
        return None

    @staticmethod
    def _mutable_field(order: list[dict]) -> str:
        for step in order:
            if step.get("mutable_field"):
                return step["mutable_field"]
        return "quantity"

    def _values(self, field: str, model: BehaviorModel, llm: LLMClient, logger):
        # A dotted path (e.g. 'products.0.quantity') names its leaf for the
        # fallback lookup — the path itself won't match any _FALLBACK_VALUES key.
        leaf = field.rsplit(".", 1)[-1]
        fallback = _FALLBACK_VALUES.get(leaf.lower(), _FALLBACK_VALUES["default"])
        if not getattr(llm, "enabled", False):
            return fallback
        try:
            rule = next((r.statement for r in model.rules
                         if leaf.lower() in r.statement.lower()), "")
            user = (f"Field: {leaf}\nKnown invariant: {rule or f'{leaf} >= 1'}\n"
                    "Propose 3-5 numeric values that are valid numbers but violate "
                    "this invariant to create an abusive order.")
            out = llm.complete(_SYSTEM, user, temperature=0.1, json_schema=_SCHEMA)
            if logger:
                logger.log_llm("phase2-logic_param", _SYSTEM, user, to_jsonable(out))
            vals = [v for v in (out or {}).get("values", [])
                    if isinstance(v, (int, float))]
            return vals or fallback
        except Exception as e:
            if logger:
                logger.warning(f"logic_param LLM assist failed ({e}); fallback")
            return fallback


def _clone_plan(plan: list[dict]) -> list[dict]:
    import copy
    return copy.deepcopy(plan)
