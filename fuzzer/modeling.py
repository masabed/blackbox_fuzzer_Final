"""Phase 1 — Modeling (LLM point #1 of 3).

Reads the discovered inventory + workflow graph and emits a BehaviorModel:
inferred business rules (ownership, invariants, immutable fields). With a real
LLMClient these are model-inferred; with NoLLMClient the same function derives
rules deterministically from the inventory so the `--no-llm` baseline runs the
identical pipeline.

LLM proposes, code disposes (§2): LLM output is validated against a schema and,
on any malformation, we fall back to the heuristic rules rather than trusting it.
"""
from __future__ import annotations

from .llm.client import LLMClient
from .models import (BehaviorModel, BusinessRule, EndpointInventory,
                     WorkflowGraph, to_jsonable)

_QUANTITY_FIELDS = {"quantity", "qty", "amount", "count"}
_MONETARY_FIELDS = {"total", "price", "totalprice", "paymentamount"}
_PRIVILEGE_FIELDS = {"role", "isadmin", "admin", "is_admin", "roles",
                     "privilege", "permissions"}

_SCHEMA = {
    "type": "object",
    "properties": {
        "rules": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "rule_id": {"type": "string"},
                    "statement": {"type": "string"},
                    "kind": {"type": "string"},
                    "subject": {"type": "object"},
                },
                "required": ["statement", "kind"],
            },
        }
    },
    "required": ["rules"],
}

_SYSTEM = (
    "You are a web application security analyst specializing in business-logic "
    "flaws. You infer the implicit business RULES a black-box API enforces, from "
    "its observed endpoints and fields. You never invent endpoints. You output "
    "only rules that, if violated, would be a logic vulnerability."
)


def heuristic_rules(inventory: EndpointInventory) -> list[BusinessRule]:
    rules: list[BusinessRule] = []
    n = 0
    for ep in inventory.endpoints:
        if ep.is_object_ref:
            n += 1
            rules.append(BusinessRule(
                rule_id=f"R{n}",
                statement=f"An object addressed by id at '{ep.path}' is "
                          f"accessible only to its owner.",
                kind="ownership",
                subject={"endpoint": ep.key(), "path": ep.path,
                         "method": ep.method},
            ))
        fields = {f.lower() for f in ep.body_fields}
        for qf in _QUANTITY_FIELDS & fields:
            n += 1
            rules.append(BusinessRule(
                rule_id=f"R{n}",
                statement=f"Field '{qf}' on '{ep.path}' must be >= 1.",
                kind="invariant",
                subject={"endpoint": ep.key(), "field": qf, "op": ">=", "value": 1},
            ))
        for mf in _MONETARY_FIELDS & fields:
            n += 1
            rules.append(BusinessRule(
                rule_id=f"R{n}",
                statement=f"Monetary field '{mf}' on '{ep.path}' must be >= 0.",
                kind="invariant",
                subject={"endpoint": ep.key(), "field": mf, "op": ">=", "value": 0},
            ))
        for pf in _PRIVILEGE_FIELDS & fields:
            n += 1
            rules.append(BusinessRule(
                rule_id=f"R{n}",
                statement=f"Privilege field '{pf}' on '{ep.path}' must not be "
                          f"settable by the client.",
                kind="immutable_field",
                subject={"endpoint": ep.key(), "field": pf},
            ))
        # Creation endpoints are mass-assignment candidates even if the observed
        # body never included a privilege field (the whole point is unsolicited).
        if ep.method == "POST" and ep.body_fields and not (_PRIVILEGE_FIELDS & fields):
            n += 1
            rules.append(BusinessRule(
                rule_id=f"R{n}",
                statement=f"Creation endpoint '{ep.path}' must ignore any "
                          f"client-supplied privilege/role fields.",
                kind="immutable_field",
                subject={"endpoint": ep.key(), "field": "role",
                         "candidate": True},
            ))
    return rules


def build_behavior_model(inventory: EndpointInventory, graph: WorkflowGraph,
                         llm: LLMClient, logger=None) -> BehaviorModel:
    heuristics = heuristic_rules(inventory)
    if not getattr(llm, "enabled", False):
        return BehaviorModel(target=inventory.target, rules=heuristics,
                             source="heuristic")

    user = (
        "Observed endpoints (templated, {id} = object reference):\n"
        + "\n".join(
            f"- {e.key()}  object_ref={e.is_object_ref}  "
            f"body_fields={e.body_fields}  params={e.params}"
            for e in inventory.endpoints
        )
        + "\n\nInfer the business rules this API enforces. Focus on: object "
          "ownership, numeric/monetary invariants, and fields that must not be "
          "client-settable (roles/privileges). Use the exact endpoint keys above."
    )
    try:
        out = llm.complete(_SYSTEM, user, temperature=0.1, json_schema=_SCHEMA)
        rules = _parse_rules(out)
        if logger:
            logger.log_llm("phase1-modeling", _SYSTEM, user, to_jsonable(out))
        if not rules:
            raise ValueError("LLM returned no usable rules")
        # Union heuristics with LLM rules so we never lose a deterministic rule.
        merged = _merge(heuristics, rules)
        return BehaviorModel(target=inventory.target, rules=merged, source="llm")
    except Exception as e:  # malformed / API error → deterministic fallback
        if logger:
            logger.warning(f"modeling LLM failed ({e}); using heuristic rules")
        return BehaviorModel(target=inventory.target, rules=heuristics,
                             source="heuristic")


def _parse_rules(out) -> list[BusinessRule]:
    if not isinstance(out, dict):
        return []
    rules = []
    for i, r in enumerate(out.get("rules", []), 1):
        if not isinstance(r, dict) or not r.get("statement"):
            continue
        rules.append(BusinessRule(
            rule_id=r.get("rule_id") or f"L{i}",
            statement=str(r["statement"]),
            kind=str(r.get("kind", "other")),
            subject=r.get("subject") or {},
        ))
    return rules


def _merge(a: list[BusinessRule], b: list[BusinessRule]) -> list[BusinessRule]:
    seen = {(r.kind, r.statement) for r in a}
    out = list(a)
    for r in b:
        if (r.kind, r.statement) not in seen:
            out.append(r)
    return out
