"""Phase 0.5 — Canonicalize (the LLM "tidy the request/response" point).

Recon hands us a raw surface: endpoints, methods, fields, and a heuristic
`is_object_ref` guess per path. This step turns each endpoint into a cleaned,
*semantic* FlowSignature — what ROLE each param/field plays (object id, quantity,
monetary, privilege field) and what the response represents (an owner-scoped
object vs. a public collection). Those signatures are what the flow-pattern
dictionary is matched against (fuzzer/flow_match.py).

Two implementations behind one function, so the ablation runs identically:
  * LLM on  — the model re-reads the surface and assigns roles/semantics, and may
    recognize an owner-object read the regex templatizer missed. Validated against
    a schema; any malformation falls back to the heuristic.
  * LLM off — roles are assigned deterministically from the templated path and a
    fixed field-role vocabulary (the `--no-llm` baseline).

Safety contract (§2 "code disposes"): canonicalization may only ENRICH the
inventory — it can add an `is_object_ref` flag the heuristic missed, never remove
one. So the surface the detectors see can only grow, and a bad LLM answer can
never silently shrink coverage below the deterministic baseline.
"""
from __future__ import annotations

import copy

from .llm.client import LLMClient
from .models import EndpointInventory, FlowSignature, to_jsonable
from .recon.normalize import templatize

_QUANTITY_FIELDS = {"quantity", "qty", "amount", "count", "items", "num"}
_MONETARY_FIELDS = {"total", "price", "totalprice", "paymentamount", "cost",
                    "balance", "discount"}
_PRIVILEGE_FIELDS = {"role", "isadmin", "admin", "is_admin", "roles",
                     "privilege", "permissions", "usertype", "type"}

_SYSTEM = (
    "You are a web-application security analyst. You read a black-box API's "
    "observed endpoints and canonicalize each one: assign a semantic ROLE to "
    "every path parameter and body field, and classify what the response "
    "represents. You never invent endpoints or fields — you only label the ones "
    "given. Roles you may assign: object_id (addresses a specific object), "
    "quantity (a count that should stay >= 1), monetary (money that should stay "
    ">= 0), privilege_field (role/admin flags a client must not set), or other. "
    "Response classes: owner_object (data scoped to one user/owner), collection "
    "(a public or multi-owner listing), or other."
)

_SCHEMA = {
    "type": "object",
    "properties": {
        "signatures": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "endpoint": {"type": "string"},
                    "has_object_id": {"type": "boolean"},
                    "returns": {"type": "string"},
                    "param_roles": {"type": "object"},
                },
                "required": ["endpoint"],
            },
        }
    },
    "required": ["signatures"],
}


def _field_role(name: str) -> str:
    n = name.lower()
    if n in _PRIVILEGE_FIELDS:
        return "privilege_field"
    if n in _QUANTITY_FIELDS:
        return "quantity"
    if n in _MONETARY_FIELDS:
        return "monetary"
    if n.endswith("id") or n.endswith("_id"):
        return "object_id"
    return "other"


def field_role(name: str) -> str:
    """Public: the semantic role of a single field/param name (shared vocab)."""
    return _field_role(name)


def numeric_invariant_field(names) -> tuple[str, str] | None:
    """First field carrying a numeric business invariant, as (name, role).

    `quantity` fields should stay >= 1, `monetary` fields >= 0. Shared by the
    logic_param detector so it can target a discovered field with no hand-written
    recipe — the same vocabulary canonicalize uses to label signatures.
    """
    for n in names or []:
        role = _field_role(n)
        if role in ("quantity", "monetary"):
            return n, role
    return None


def _heuristic_signature(ep) -> FlowSignature:
    _, has_id = templatize(ep.path)
    has_id = has_id or ep.is_object_ref
    roles: dict[str, str] = {}
    for f in ep.body_fields:
        roles[f] = _field_role(f)
    for p in ep.params:
        roles[p] = _field_role(p)
    returns = ""
    if has_id and ep.method.upper() == "GET":
        returns = "owner_object"
    return FlowSignature(
        method=ep.method.upper(), path=ep.path, param_roles=roles,
        returns=returns, body_fields=list(ep.body_fields),
        has_object_id=has_id, source="heuristic",
    )


def heuristic_signatures(inventory: EndpointInventory) -> list[FlowSignature]:
    return [_heuristic_signature(ep) for ep in inventory.endpoints]


def _apply_llm(sigs: dict[str, FlowSignature], out) -> None:
    """Fold validated LLM labels onto the heuristic signatures, enrich-only."""
    if not isinstance(out, dict):
        return
    for item in out.get("signatures", []):
        if not isinstance(item, dict):
            continue
        key = item.get("endpoint")
        sig = sigs.get(key)
        if sig is None:
            continue  # never accept an endpoint the model invented
        # enrich-only: a True can be added, a flag is never cleared
        if item.get("has_object_id") is True:
            sig.has_object_id = True
        ret = item.get("returns")
        if ret in ("owner_object", "collection") and not sig.returns:
            sig.returns = ret
        roles = item.get("param_roles")
        if isinstance(roles, dict):
            for name, role in roles.items():
                # only label fields/params we actually observed
                if name in sig.param_roles and isinstance(role, str):
                    sig.param_roles[name] = role
        sig.source = "llm"


def canonicalize(inventory: EndpointInventory, llm: LLMClient, logger=None
                 ) -> tuple[list[FlowSignature], EndpointInventory]:
    """Return (flow signatures, enriched inventory). The enriched inventory is a
    copy whose `is_object_ref` flags reflect the canonicalized `has_object_id`
    (enrich-only), so the detectors downstream see at least the heuristic surface
    and, with the LLM on, any owner-object reads it recognized in addition."""
    sigs = {s.key(): s for s in heuristic_signatures(inventory)}

    if getattr(llm, "enabled", False) and inventory.endpoints:
        user = (
            "Observed endpoints (templated; {id} already marks a detected object "
            "reference):\n"
            + "\n".join(
                f"- {e.key()}  body_fields={e.body_fields}  params={e.params}"
                for e in inventory.endpoints)
            + "\n\nCanonicalize each. Use the exact endpoint keys above as "
              "'endpoint'. Mark has_object_id=true when the path addresses one "
              "object, set returns, and give param_roles only for the listed "
              "fields/params."
        )
        try:
            out = llm.complete(_SYSTEM, user, temperature=0.1, json_schema=_SCHEMA)
            if logger:
                logger.log_llm("phase0.5-canonicalize", _SYSTEM, user,
                               to_jsonable(out))
            _apply_llm(sigs, out)
        except Exception as e:
            if logger:
                logger.warning(f"canonicalize LLM failed ({e}); heuristic only")

    signatures = [sigs[ep.key()] for ep in inventory.endpoints]

    # Build the enrich-only inventory copy.
    enriched = copy.deepcopy(inventory)
    added = 0
    for ep in enriched.endpoints:
        sig = sigs.get(ep.key())
        if sig and sig.has_object_id and not ep.is_object_ref:
            ep.is_object_ref = True
            added += 1
    if logger:
        n_llm = sum(1 for s in signatures if s.source == "llm")
        logger.info(f"canonicalize: {len(signatures)} signatures "
                    f"({n_llm} LLM-labeled); enriched {added} endpoint(s) "
                    f"to object_ref")
    return signatures, enriched
