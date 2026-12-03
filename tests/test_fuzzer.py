"""Offline unit tests against recorded fixtures (no live target required)."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
FIX = Path(__file__).resolve().parent / "fixtures"

from fuzzer.recon import load_flows, load_har, normalize
from fuzzer.recon.normalize import templatize
from fuzzer.llm.client import NoLLMClient, _extract_json
from fuzzer.modeling import build_behavior_model, heuristic_rules
from fuzzer.models import (ClassScore, Endpoint, EndpointInventory, Finding,
                           Observation, RequestRecord, ResponseRecord,
                           TargetProfile, WorkflowGraph)
from fuzzer.hypotheses import BolaDetector, LogicParamDetector, MassAssignmentDetector
from fuzzer.oracles import DifferentialOracle, InvariantOracle, PrivilegeOracle
from fuzzer.scoring import score


# --------------------------------------------------------------- recon ---- #
def test_templatize_flags_object_ref():
    path, ref = templatize("/rest/basket/5")
    assert path == "/rest/basket/{id}" and ref is True
    path2, ref2 = templatize("/api/Users")
    assert path2 == "/api/Users" and ref2 is False


def test_normalize_mitm_dump_builds_inventory():
    flows = load_flows(FIX / "juice_capture.jsonl")
    inv, graph = normalize(flows, "juice-shop")
    keys = {e.key() for e in inv.endpoints}
    assert "GET /rest/basket/{id}" in keys
    basket = inv.find("GET", "/rest/basket/{id}")
    assert basket.is_object_ref is True
    users = inv.find("POST", "/api/Users")
    assert "email" in users.body_fields
    assert isinstance(graph, WorkflowGraph)


def test_har_import():
    flows = load_har(FIX / "sample.har")
    assert flows[0].path == "/rest/basket/5"
    assert flows[1].request_body == {"ProductId": 1, "BasketId": 5, "quantity": 2}


# ----------------------------------------------------------------- llm ---- #
def test_no_llm_client_is_disabled_and_empty():
    c = NoLLMClient(seed=1)
    assert c.enabled is False
    assert c.complete("s", "u") == ""
    out = c.complete("s", "u", json_schema={"type": "object",
                                            "properties": {"rules": {"type": "array"}}})
    assert out == {"rules": []}


def test_extract_json_strips_fences():
    assert _extract_json("```json\n{\"a\": 1}\n```") == {"a": 1}
    with pytest.raises(Exception):
        _extract_json("not json at all")


# ------------------------------------------------------------- modeling --- #
def _juice_inventory():
    flows = load_flows(FIX / "juice_capture.jsonl")
    inv, _ = normalize(flows, "juice-shop")
    return inv


def _juice_profile():
    """Self-contained profile with the flow recipes the detectors consume, so
    this unit test does not depend on how the shipped juice-shop profile is
    currently configured (it may be stripped to a 'basic' auth-only profile)."""
    return TargetProfile(
        name="juice-shop", base_url="http://127.0.0.1:3000",
        identities={"attacker": {"email": "a@x"}, "victim": {"email": "v@x"}},
        hints={"flows": {
            "object_ref": {"endpoint": "GET /rest/basket/{id}", "id_source": "victim"},
            "order": [
                {"name": "add_item", "method": "POST", "path": "/api/BasketItems",
                 "identity": "attacker",
                 "body": {"ProductId": 1, "BasketId": "${attacker.user_id}", "quantity": 1},
                 "extract": {"item_id": "data.id"}},
                {"name": "set_qty", "method": "PUT", "path": "/api/BasketItems/${item_id}",
                 "identity": "attacker", "body": {"quantity": 1}, "mutable_field": "quantity"},
                {"name": "checkout", "method": "POST",
                 "path": "/rest/basket/${attacker.user_id}/checkout",
                 "identity": "attacker", "observe": True},
            ],
            "register": {"method": "POST", "path": "/api/Users", "identity": "attacker",
                         "body": {"email": "ma${rand}@x", "password": "p"},
                         "privilege_check": {"field": "role", "equals": "admin"}},
        }})


def test_heuristic_rules_cover_three_classes():
    inv = _juice_inventory()
    kinds = {r.kind for r in heuristic_rules(inv)}
    assert "ownership" in kinds          # BOLA signal
    assert "invariant" in kinds          # quantity >= 1
    assert "immutable_field" in kinds    # role not client-settable


def test_build_model_no_llm_uses_heuristics():
    inv = _juice_inventory()
    model = build_behavior_model(inv, WorkflowGraph("juice-shop"), NoLLMClient())
    assert model.source == "heuristic"
    assert model.rules


# ------------------------------------------------------------ detectors --- #
def test_detectors_generate_hypotheses_without_llm():
    profile = _juice_profile()
    inv = _juice_inventory()
    model = build_behavior_model(inv, WorkflowGraph("juice-shop"), NoLLMClient())
    llm = NoLLMClient()

    bola = BolaDetector().generate(model, inv, profile, llm)
    assert any(h.vuln_class == "bola" for h in bola)

    logic = LogicParamDetector().generate(model, inv, profile, llm)
    assert logic and all(h.mutation["field"] == "quantity" for h in logic)
    assert any(h.mutation["value"] < 1 for h in logic)

    mass = MassAssignmentDetector().generate(model, inv, profile, llm)
    assert any(h.mutation["injected_field"]["name"] == "role" for h in mass)


# -------------------------------------------------------------- oracles --- #
def test_differential_oracle_flags_200():
    o = DifferentialOracle()
    obs = Observation(hypothesis_id="bola-1",
                      request=RequestRecord("GET", "http://x/rest/basket/5"),
                      response=ResponseRecord(status=200, body={"data": {"id": 5}}))
    obs.note = "observe"

    class H:  # minimal hypothesis stand-in
        id = "bola-1"; vuln_class = "bola"
    flagged = o.flag([(H(), [obs])])
    assert flagged and flagged[0].status == "flagged"


def test_differential_verify_demotes_path_without_id_placeholder():
    # A canonicalized path with no {id} gives attacker and owner the identical
    # URL, so matching bodies only prove the page is public, not a BOLA.
    from types import SimpleNamespace
    from fuzzer.oracles.base import VerifyContext
    o = DifferentialOracle()

    class Engine:
        def send(self, *a, **k):  # must never be reached
            raise AssertionError("verify should demote before sending")

    ident = {"attacker": SimpleNamespace(name="attacker", user_id=1),
             "victim": SimpleNamespace(name="victim", user_id=2)}

    class IDs:
        def get(self, name):
            return ident.get(name)
    ctx = VerifyContext(engine=Engine(), identities=IDs(), profile=None)
    hyp = SimpleNamespace(id="bola-2", mutation={"path": "/product.php"})
    f = Finding(hypothesis_id="bola-2", vuln_class="bola", status="flagged",
                oracle="differential", evidence={})
    out = o.verify(f, hyp, [], ctx)
    assert out.status == "false_positive"
    assert "{id}" in out.detail


def test_invariant_reject_marker_turns_200_error_into_rejection():
    from fuzzer.oracles.invariant import _reject_marker
    prof = TargetProfile(name="x", base_url="http://x",
                         hints={"flows": {"reject_markers": ["data error"]}})
    def obs(body):
        return Observation(hypothesis_id="h",
                           request=RequestRecord("POST", "http://x/o"),
                           response=ResponseRecord(status=200, body=body))
    assert _reject_marker(obs("data error!"), prof) == "data error"
    assert _reject_marker(obs({"msg": "Data Error"}), prof) == "data error"
    assert _reject_marker(obs("0200"), prof) is None
    # no markers declared -> status-code behaviour is unchanged
    bare = TargetProfile(name="x", base_url="http://x", hints={})
    assert _reject_marker(obs("data error!"), bare) is None


def test_invariant_violates_helper():
    from fuzzer.oracles.invariant import _violates
    assert _violates(-1, {"op": ">=", "value": 1}) is True
    assert _violates(5, {"op": ">=", "value": 1}) is False


def test_logic_parse_amounts_table_cart_ignores_row_columns_and_footer():
    # Table-style cart (per-row Item Price + Sub Total columns, then a grand
    # Total), followed by a footer that happens to contain the word 'tax'. The
    # parser must pair each summary label with the amount that follows it and
    # stop at the grand total, so no phantom 'tax' component is invented.
    from fuzzer.oracles.logic import _parse_amounts, _consistent, _nonsensical
    html = (
        "<table><thead><tr><th>Item Price</th><th>Sub Total</th></tr></thead>"
        "<tbody><tr><td>Carrots</td><td>₦1.17</td><td>1</td>"
        "<td>Remove</td><td>₦1.17</td></tr>"
        "<tr><td>Total</td><td>₦1.17</td></tr></tbody></table>"
        "<footer>Contact Shop Privacy Policy FAQ tax notice</footer>")
    amounts = _parse_amounts(html)
    assert amounts == {"subtotal": 1.17, "total": 1.17}
    assert _consistent(amounts) is True
    assert _nonsensical(amounts) is False
    # Negative tamper on the same layout is read as negative (nonsensical).
    neg = _parse_amounts(html.replace("₦1.17", "₦-1.00"))
    assert neg == {"subtotal": -1.0, "total": -1.0}
    assert _nonsensical(neg) is True


def test_logic_parse_amounts_summary_cart_keeps_breakdown():
    # Summary-style cart (Subtotal / Shipping / Tax / Total lines). The real
    # breakdown must survive, and a 'tax' word in the footer past the grand
    # total must not be picked up.
    from fuzzer.oracles.logic import _parse_amounts, _consistent
    html = ("<div>Subtotal: $100.00</div><div>Shipping: $10.00</div>"
            "<div>Tax: $5.00</div><div>Total: $115.00</div>"
            "<footer>Total sales tax info</footer>")
    amounts = _parse_amounts(html)
    assert amounts == {"subtotal": 100.0, "shipping": 10.0,
                       "tax": 5.0, "total": 115.0}
    assert _consistent(amounts) is True


def test_privilege_echo_detection():
    from fuzzer.models import Hypothesis
    h = Hypothesis(id="m1", vuln_class="mass_assignment", description="",
                   mutation={"injected_field": {"name": "role", "value": "admin"},
                             "privilege_check": {"field": "role", "equals": "admin"},
                             "plan": []})
    obs = Observation(hypothesis_id="m1",
                      request=RequestRecord("POST", "http://x/api/Users"),
                      response=ResponseRecord(status=201,
                                              body={"data": {"role": "admin"}}))
    obs.note = "observe"
    flagged = PrivilegeOracle().flag([(h, [obs])])
    assert flagged and flagged[0].status == "flagged"


# -------------------------------------------------------------- scoring --- #
def test_scoring_is_black_box():
    # Black-box: no answer key. The report lists confirmed findings per class
    # (tp = count), computes no P/R/FP, and is always flagged unscored.
    confirmed = [Finding("bola-1", "bola", "confirmed"),
                 Finding("bola-2", "bola", "confirmed"),
                 Finding("ma-1", "mass_assignment", "confirmed"),
                 Finding("x-1", "bola", "false_positive")]
    rep = score("t", True, confirmed)
    assert rep.scored is False
    assert rep.per_class["bola"].tp == 2          # only confirmed ones counted
    assert rep.per_class["mass_assignment"].tp == 1
    assert rep.per_class["bola"].fp == 0 and rep.per_class["bola"].fn == 0


def test_class_score_math():
    s = ClassScore(tp=1, fp=1, fn=0)
    assert s.precision == pytest.approx(0.5)
    assert s.recall == pytest.approx(1.0)
    assert s.f1 == pytest.approx(2 / 3)


def test_engine_replays_header_csrf_token_on_writes_only():
    # A token captured at login (hints.auth.csrf.header) must ride on every
    # later non-GET request, and never on GETs.
    from types import SimpleNamespace
    from fuzzer.engine import Engine
    from fuzzer.models import Identity

    sent = []

    class _Resp:
        status_code = 200
        headers = {}
        content = b"{}"
        text = "{}"
        def json(self):
            return {}

    class _Sess:
        cookies = SimpleNamespace(clear=lambda: None)
        def request(self, method, url, headers=None, **kw):
            sent.append((method, dict(headers or {})))
            return _Resp()

    eng = Engine(SimpleNamespace(base_url="http://x"), NoLLMClient(seed=1),
                 request_delay_ms=0)
    eng.session = _Sess()
    ident = Identity(name="a", base_url="http://x", cookies={"sid": "1"},
                     extra={"csrf_header": "X-CSRF-Token", "csrf_token": "tok"})
    eng.send(ident, "POST", "/w", body={"a": 1})
    eng.send(ident, "GET", "/r")
    assert sent[0][1].get("X-CSRF-Token") == "tok"
    assert "X-CSRF-Token" not in sent[1][1]


def test_logic_oracle_does_not_blame_tamper_when_baseline_already_negative():
    # A session cart that accumulates across replays can leave the HONEST
    # baseline negative. A negative tampered total is then not evidence about
    # the tampered value, so the finding must not confirm.
    from types import SimpleNamespace
    from fuzzer.models import (Finding, Hypothesis, Observation, RequestRecord,
                               ResponseRecord, TargetProfile)
    from fuzzer.oracles.logic import LogicOracle

    plan = [{"name": "add", "method": "POST", "path": "/add"},
            {"name": "view", "method": "GET", "path": "/cart", "totals": True}]

    def obs(status, body):
        return Observation("h", RequestRecord("GET", "http://x/cart"),
                           ResponseRecord(status=status, body=body))

    def page(total):
        return f"<p>Subtotal: ${total}</p><p>Total: ${total}</p>"

    base = [obs(302, ""), obs(200, page("-50.00"))]
    tamper = [obs(302, ""), obs(200, page("-75.00"))]
    calls = iter([base, tamper])
    eng = SimpleNamespace(_execute_plan=lambda p, c, h: next(calls),
                          _plan_for=lambda h: plan)
    hyp = Hypothesis(id="flow-1", vuln_class="flow_logic", description="d",
                     mutation={"mutate": {"step": "add", "field": "quantity",
                                          "value": -1}})
    profile = TargetProfile(name="x", base_url="http://x",
                            hints={"flows": {"order": plan}})
    ctx = SimpleNamespace(engine=eng, profile=profile)
    f = Finding(hypothesis_id="flow-1", vuln_class="flow_logic",
                status="flagged", oracle="logic")
    out = LogicOracle().verify(f, hyp, [], ctx)
    assert out.status == "false_positive"
    assert "base_ok=False" in out.detail
