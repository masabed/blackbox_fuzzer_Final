"""Stage-3: logic_param synthesizes invariant-violation hypotheses from the
discovered surface (a write endpoint carrying a quantity/monetary field plus a
known-good example body), not just from a hand-written `hints.flows.order`.

Offline — no live target. Covers synthesis, dedup, invariant thresholds
(quantity >= 1, monetary >= 0), the empty case when no accepted body exists, and
that the engine+invariant-oracle confirm such a hypothesis against a fake server.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from fuzzer.hypotheses.logic_param import LogicParamDetector
from fuzzer.llm.client import NoLLMClient
from fuzzer.models import (BehaviorModel, Endpoint, EndpointInventory, Identity,
                           TargetProfile)

BASE = "http://t.local"


def _profile(hints=None):
    return TargetProfile(name="t", base_url=BASE,
                         hints=hints or {})


def _model():
    return BehaviorModel(target="t", rules=[])


def _ep_with_example(method, path, body_fields, example_body, example_url):
    return Endpoint(
        method=method, path=path, body_fields=body_fields, is_object_ref=True,
        examples=[{"url": example_url, "status": 200,
                   "request_body": example_body, "response_body": {}}],
    )


# --------------------------------------------------------- synthesis ------- #
def test_synthesizes_from_discovered_quantity_endpoint():
    inv = EndpointInventory(target="t", endpoints=[
        _ep_with_example("PUT", "/api/basket/{id}",
                         body_fields=["id", "quantity"],
                         example_body={"id": 5, "quantity": 2},
                         example_url=BASE + "/api/basket/5"),
    ])
    hyps = LogicParamDetector().generate(_model(), inv, _profile(), NoLLMClient())
    assert hyps, "expected at least one synthesized hypothesis"
    for h in hyps:
        assert h.vuln_class == "logic_param"
        m = h.mutation
        assert m["type"] == "invariant_violation"
        assert m["field"] == "quantity"
        assert m["invariant"] == {"field": "quantity", "op": ">=", "value": 1}
        step = m["plan"][0]
        # concrete path from the example (so {id} hits a real object)
        assert step["path"] == "/api/basket/5"
        assert step["method"] == "PUT"
        assert step["mutable_field"] == "quantity"
        # the known-good body is carried; only the numeric field will be mutated
        assert step["body"]["id"] == 5
    # abusive values: all below the invariant threshold of 1
    vals = {h.mutation["value"] for h in hyps}
    assert all(v < 1 for v in vals)


def test_monetary_threshold_is_zero():
    inv = EndpointInventory(target="t", endpoints=[
        _ep_with_example("POST", "/api/orders",
                         body_fields=["total", "ref"],
                         example_body={"total": 100, "ref": "x"},
                         example_url=BASE + "/api/orders"),
    ])
    hyps = LogicParamDetector().generate(_model(), inv, _profile(), NoLLMClient())
    assert hyps
    assert all(h.mutation["field"] == "total" for h in hyps)
    assert all(h.mutation["invariant"]["value"] == 0 for h in hyps)


def test_no_example_body_yields_nothing():
    # object-ref write endpoint with a quantity field but NO accepted example body
    inv = EndpointInventory(target="t", endpoints=[
        Endpoint(method="PUT", path="/api/basket/{id}",
                 body_fields=["id", "quantity"], is_object_ref=True),
    ])
    hyps = LogicParamDetector().generate(_model(), inv, _profile(), NoLLMClient())
    assert hyps == []


def test_read_and_noninvariant_endpoints_ignored():
    inv = EndpointInventory(target="t", endpoints=[
        # GET is not a write method
        _ep_with_example("GET", "/api/basket/{id}", ["id", "quantity"],
                         {"id": 1, "quantity": 2}, BASE + "/api/basket/1"),
        # PUT but no quantity/monetary field
        _ep_with_example("PUT", "/api/profile/{id}", ["id", "nickname"],
                         {"id": 1, "nickname": "z"}, BASE + "/api/profile/1"),
    ])
    hyps = LogicParamDetector().generate(_model(), inv, _profile(), NoLLMClient())
    assert hyps == []


def test_dedup_across_examples_and_cap():
    # Two examples on one endpoint must not double-count; one (method,path,field).
    ep = _ep_with_example("PUT", "/api/basket/{id}", ["id", "quantity"],
                          {"id": 9, "quantity": 3}, BASE + "/api/basket/9")
    ep.examples.append({"url": BASE + "/api/basket/9", "status": 200,
                        "request_body": {"id": 9, "quantity": 4},
                        "response_body": {}})
    inv = EndpointInventory(target="t", endpoints=[ep])
    hyps = LogicParamDetector().generate(_model(), inv, _profile(), NoLLMClient())
    paths = {(h.mutation["plan"][0]["method"], h.mutation["plan"][0]["path"],
              h.mutation["field"]) for h in hyps}
    assert paths == {("PUT", "/api/basket/9", "quantity")}


def test_hint_recipe_and_discovered_are_additive():
    order = [{"name": "set_qty", "method": "PUT", "path": "/api/BasketItems/1",
              "identity": "attacker", "body": {"quantity": 1},
              "mutable_field": "quantity", "observe": True}]
    inv = EndpointInventory(target="t", endpoints=[
        _ep_with_example("POST", "/api/orders", ["total"],
                         {"total": 50}, BASE + "/api/orders"),
    ])
    hyps = LogicParamDetector().generate(
        _model(), inv, _profile({"flows": {"order": order}}), NoLLMClient())
    ids = [h.id for h in hyps]
    assert any(i.startswith("logic-") and "-d" not in i for i in ids)  # hint path
    assert any(i.startswith("logic-d") for i in ids)                   # discovered


# ------------------------------------------- end-to-end oracle confirmation - #
class _FakeResp:
    def __init__(self, status, body):
        self.status_code = status
        self._body = body
        self.content = b"{}"
        self.headers = {}
        self.text = ""

    def json(self):
        return self._body


class _FakeSession:
    """Accepts any PUT/POST with 200 — models a server that fails to enforce the
    quantity >= 1 invariant, so the oracle should CONFIRM."""
    def request(self, method, url, json=None, headers=None, cookies=None,
                timeout=None):
        return _FakeResp(200, {"ok": True, "echo": json})


def _engine(monkeypatch):
    import fuzzer.engine as engine_mod
    from fuzzer.identities import IdentityManager
    prof = _profile()
    mgr = IdentityManager(prof)
    mgr.identities = {"attacker": Identity(name="attacker", base_url=BASE,
                                           token="A", user_id=1)}
    monkeypatch.setattr(engine_mod.requests, "Session", lambda: _FakeSession())
    eng = engine_mod.Engine(mgr, NoLLMClient(), request_delay_ms=0)
    return eng, mgr, prof


def test_invariant_oracle_confirms_discovered_hypothesis(monkeypatch):
    from fuzzer.oracles.base import VerifyContext
    from fuzzer.oracles.invariant import InvariantOracle

    inv = EndpointInventory(target="t", endpoints=[
        _ep_with_example("PUT", "/api/basket/{id}", ["id", "quantity"],
                         {"id": 5, "quantity": 2}, BASE + "/api/basket/5"),
    ])
    hyps = LogicParamDetector().generate(_model(), inv, _profile(), NoLLMClient())
    hyp = hyps[0]

    eng, mgr, prof = _engine(monkeypatch)
    observations = eng.run_hypothesis(hyp)

    oracle = InvariantOracle()
    flagged = oracle.flag([(hyp, observations)])
    assert flagged, "mutating request accepted (200) should be flagged"

    ctx = VerifyContext(engine=eng, identities=mgr, profile=prof)
    confirmed = oracle.verify(flagged[0], hyp, observations, ctx)
    assert confirmed.status == "confirmed"
    assert confirmed.locus["param"] == "quantity"
    assert confirmed.locus["value"] < 1
