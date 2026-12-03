"""Stage-1 redesign: dictionary + canonicalize + flow-match (offline)."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from fuzzer.canonicalize import canonicalize, heuristic_signatures
from fuzzer.dictionaries import flow_patterns, privilege_fields
from fuzzer.flow_match import classes_in_play, match_flows
from fuzzer.llm.client import NoLLMClient
from fuzzer.models import Endpoint, EndpointInventory


def _inv():
    return EndpointInventory(target="t", endpoints=[
        Endpoint(method="GET", path="/api/orders/{id}", is_object_ref=True),
        Endpoint(method="PUT", path="/api/products/{id}",
                 body_fields=["price"], is_object_ref=True),
        Endpoint(method="POST", path="/api/Users",
                 body_fields=["email", "password"]),
        Endpoint(method="GET", path="/api/products"),   # public collection
    ])


# ------------------------------------------------------------ dictionary -- #
def test_dictionary_loads():
    ids = [p["id"] for p in flow_patterns()]
    assert {"object_ref_read", "object_ref_write", "mass_assignment_create",
            "mass_assignment_update", "logic_param_mutation"} <= set(ids)
    fields = privilege_fields()
    assert any(f["name"] == "role" and f["value"] == "admin" for f in fields)
    # expanded dictionary carries framework/trust shapes too
    assert any(f["name"] == "role" and f["value"] == "ROLE_ADMIN" for f in fields)
    assert any(f["name"] == "verified" for f in fields)


# ---------------------------------------------------------- canonicalize -- #
def test_heuristic_signatures_assign_roles():
    sigs = {s.key(): s for s in heuristic_signatures(_inv())}
    assert sigs["GET /api/orders/{id}"].returns == "owner_object"
    assert sigs["GET /api/orders/{id}"].has_object_id is True
    assert sigs["PUT /api/products/{id}"].param_roles["price"] == "monetary"
    # a GET collection with no id is neither an object ref nor owner-scoped
    assert sigs["GET /api/products"].has_object_id is False
    assert sigs["GET /api/products"].returns == ""


def test_canonicalize_nollm_is_enrich_only():
    inv = _inv()
    sigs, enriched = canonicalize(inv, NoLLMClient())
    assert len(sigs) == len(inv.endpoints)
    assert all(s.source == "heuristic" for s in sigs)
    # enrich-only: no flag that was set gets cleared, nothing invented
    before = {e.key(): e.is_object_ref for e in inv.endpoints}
    after = {e.key(): e.is_object_ref for e in enriched.endpoints}
    for k, v in before.items():
        assert after[k] or not v  # True stays True (never cleared)


# ------------------------------------------------------------- flow match - #
def test_flow_match_maps_signatures_to_classes():
    sigs, _ = canonicalize(_inv(), NoLLMClient())
    matches = match_flows(sigs)
    by_ep = {(m.endpoint, m.vuln_class) for m in matches}
    assert ("GET /api/orders/{id}", "bola") in by_ep
    assert ("PUT /api/products/{id}", "write_idor") in by_ep
    assert ("POST /api/Users", "mass_assignment") in by_ep
    # a write carrying a monetary field is now also a logic_param candidate
    # (and the price-bearing write anchors a flow_logic total-integrity flow),
    # and a PUT with a body is a mass-assignment-on-update candidate
    assert ("PUT /api/products/{id}", "logic_param") in by_ep
    assert ("PUT /api/products/{id}", "flow_logic") in by_ep
    assert ("PUT /api/products/{id}", "mass_assignment") in by_ep
    # a public collection matches nothing
    assert not any(m.endpoint == "GET /api/products" for m in matches)
    assert classes_in_play(matches) == {
        "bola", "write_idor", "mass_assignment", "logic_param", "flow_logic"}


def test_logic_param_pattern_needs_a_numeric_field():
    # a write with only non-numeric body fields must NOT match logic_param
    inv = EndpointInventory(target="t", endpoints=[
        Endpoint(method="PUT", path="/api/profile/{id}",
                 body_fields=["nickname"], is_object_ref=True),
    ])
    sigs, _ = canonicalize(inv, NoLLMClient())
    matches = match_flows(sigs)
    assert not any(m.vuln_class == "logic_param" for m in matches)
