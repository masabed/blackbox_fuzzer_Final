"""Detector 5 — stateful business-flow / total-integrity abuse (target-agnostic).

Where `logic_param` asks "did the server accept an out-of-range value?", this
detector asks the money question: "if a business parameter is tampered mid-flow
and the server accepts it, does the server-computed ORDER TOTAL stay
arithmetically consistent?" That catches price/quantity logic bugs that leave a
2xx, well-typed response but a corrupt total (a negative line item that lowers
the bill, a quantity the price engine mishandles, a total that no longer equals
subtotal + tax).

It is driven entirely by a profile-declared black-box recipe,
`hints.flows.order`, the same stateful flow the engine executes with value
propagation (extract a derived cart rowId / fresh CSRF token from response N,
inject it into request N+1). The flow must contain:
  * one step marked `mutable_field` — the business parameter to tamper, and
  * one step marked `totals: true` — a read whose response exposes the
    server-computed subtotal / tax / total for the logic oracle to inspect.

For each tamper value the detector emits a `stateful_flow` hypothesis carrying a
single-step `mutate` ({step, field, value}); the honest baseline is reconstructed
and re-run by the logic oracle at verify time, so confirmation is a deterministic
live differential — never a flag on its own.

LLM mechanism (point #2): propose values that are valid numbers yet likely to
corrupt a total. Deterministic fallback: a fixed boundary set.
"""
from __future__ import annotations

import copy

from ..llm.client import LLMClient
from ..models import (BehaviorModel, EndpointInventory, Hypothesis,
                      TargetProfile, to_jsonable)

_SYSTEM = ("You are a business-logic fuzzer attacking an e-commerce checkout. "
           "Given a mutable order field, propose values that are the correct "
           "DATA TYPE (valid numbers) but likely to corrupt the server-computed "
           "order total if the server fails to re-validate — e.g. zero, negative "
           "quantities, or absurdly large values.")

_SCHEMA = {
    "type": "object",
    "properties": {"values": {"type": "array", "items": {"type": "number"}}},
    "required": ["values"],
}

# Keyed by generic money/quantity field-name categories — target-agnostic, not
# an answer key. Count-like fields get large and non-positive counts; money-like
# fields get zero / negative / sub-cent values that corrupt a bill.
_FALLBACK_VALUES = {
    # count-like
    "quantity": [0, -1, -5, 1000000],
    "qty": [0, -1, -5, 1000000],
    "count": [0, -1, -5, 1000000],
    "units": [0, -1, -5, 1000000],
    # money-like
    "price": [0, -1, 0.01],
    "amount": [0, -1, 0.01],
    "total": [0, -1, 0.01],
    "subtotal": [0, -1, 0.01],
    "cost": [0, -1, 0.01],
    "fee": [0, -1, 0.01],
    "discount": [0, -1, 0.01],
    "rate": [0, -1, 0.01],
    "balance": [0, -1, 0.01],
    "default": [0, -1, 1000000],
}


class FlowLogicDetector:
    vuln_class = "flow_logic"

    def generate(self, model: BehaviorModel, inventory: EndpointInventory,
                 profile: TargetProfile, llm: LLMClient, logger=None
                 ) -> list[Hypothesis]:
        flows = profile.hints.get("flows") or {}
        order = flows.get("order")
        if not order:
            return []
        # Need both a parameter to tamper and a step that exposes the total,
        # otherwise there is no money signal to judge — stay silent.
        mutable_step = next((s for s in order if s.get("mutable_field")), None)
        totals_step = next((s for s in order if s.get("totals")), None)
        if not mutable_step or not totals_step:
            return []

        field = mutable_step["mutable_field"]
        step_name = mutable_step.get("name")
        src = "llm" if getattr(llm, "enabled", False) else "heuristic"
        hyps: list[Hypothesis] = []
        for i, val in enumerate(self._values(field, model, llm, logger), 1):
            hyps.append(Hypothesis(
                id=f"flow-{i}",
                vuln_class=self.vuln_class,
                description=(f"Drive the order flow with '{field}'={val}; if the "
                             f"server accepts it, check the computed total stays "
                             f"arithmetically consistent (total == subtotal + tax)."),
                steps=[],
                mutation={
                    "type": "stateful_flow",
                    "plan": copy.deepcopy(order),
                    "mutate": {"step": step_name, "field": field, "value": val},
                },
                identity="attacker",
                source=src,
            ))
        if logger and hyps:
            logger.info(f"flow_logic: {len(hyps)} hypothesis(es) over flow "
                        f"'order' tampering '{field}'")
        return hyps

    def _values(self, field: str, model: BehaviorModel, llm: LLMClient, logger):
        fallback = _FALLBACK_VALUES.get(field.lower(), _FALLBACK_VALUES["default"])
        if not getattr(llm, "enabled", False):
            return fallback
        try:
            rule = next((r.statement for r in model.rules
                         if field.lower() in r.statement.lower()), "")
            user = (f"Mutable order field: {field}\n"
                    f"Known rule (if any): {rule or 'none observed'}\n"
                    "Propose 3-5 numeric values that are valid numbers but likely "
                    "to corrupt the order total.")
            out = llm.complete(_SYSTEM, user, temperature=0.1, json_schema=_SCHEMA)
            if logger:
                logger.log_llm("phase2-flow_logic", _SYSTEM, user, to_jsonable(out))
            vals = [v for v in (out or {}).get("values", [])
                    if isinstance(v, (int, float))]
            # Code disposes: always keep the deterministic boundary seeds (0, -1,
            # …) and let the LLM *augment* the set rather than replace it. The LLM
            # often proposes overflow / sub-cent values that a single-line cart
            # renders as a still-consistent, still-positive total, so without the
            # seeds the oracle would have nothing negative/inconsistent to confirm.
            merged = list(fallback)
            for v in vals:
                if v not in merged:
                    merged.append(v)
            return merged
        except Exception as e:
            if logger:
                logger.warning(f"flow_logic LLM assist failed ({e}); fallback")
            return fallback
