"""write_idor: id_in="body" support.

Covers the vaahstore-shaped bug class — a write endpoint that addresses its
target object through a JSON *body* field (e.g. `{"user":{"id": X}}`) instead
of a URL path segment, and never checks that id against the caller's own
identity. The path-based id_in="path" case already had coverage through the
existing hints-driven flows; this file is end-to-end (detector -> oracle)
against a fake server that reproduces exactly that body-field-trust bug, so
the oracle should CONFIRM it.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from fuzzer.hypotheses.write_idor import WriteIdorDetector
from fuzzer.llm.client import NoLLMClient
from fuzzer.models import BehaviorModel, EndpointInventory, Identity, TargetProfile
from fuzzer.oracles.base import VerifyContext
from fuzzer.oracles.write_idor import WriteIdorOracle

BASE = "http://t.local"

OBJECT_REF_WRITE_HINT = [{
    "endpoint": "POST /carts/generate",
    "id_source": "victim",
    "id_in": "body",
    "id_field": "user.id",
    "body_template": {"user": {"id": None},
                      "products": [{"id": 2, "quantity": 1}]},
    "write_field": "products.0.quantity",
    "read_path": "/carts",
    "read_field": "products.0.quantity",
}]


def _profile():
    return TargetProfile(name="t", base_url=BASE,
                         hints={"flows": {"object_ref_write": OBJECT_REF_WRITE_HINT}})


def test_detector_builds_body_id_mutation():
    hyps = WriteIdorDetector().generate(
        BehaviorModel(target="t", rules=[]), EndpointInventory(target="t"),
        _profile(), NoLLMClient())
    assert len(hyps) == 1
    m = hyps[0].mutation
    assert m["id_in"] == "body"
    assert m["id_field"] == "user.id"
    assert m["write_field"] == "products.0.quantity"
    assert m["read_path"] == "/carts"
    assert m["body_template"] == {"user": {"id": None},
                                  "products": [{"id": 2, "quantity": 1}]}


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


class _FakeCartServer:
    """Models the real vaahstore bug: POST /carts/generate trusts whatever
    user id is in the JSON body and writes THAT user's cart, no matter which
    identity's bearer token made the request. GET /carts reads back the
    caller's own cart (resolved from the Authorization header)."""
    TOKEN_TO_UID = {"OWNER_TOKEN": 1, "ATTACKER_TOKEN": 2}

    def __init__(self):
        self.carts = {1: {"products": [{"id": 2, "quantity": 1}]},
                      2: {"products": [{"id": 2, "quantity": 1}]}}

    def request(self, method, url, json=None, headers=None, cookies=None,
                timeout=None):
        path = url.split(BASE, 1)[1]
        if path == "/carts" and method == "GET":
            auth = (headers or {}).get("Authorization", "")
            uid = self.TOKEN_TO_UID.get(auth.replace("Bearer ", ""))
            return _FakeResp(200, self.carts.get(uid, {}))
        if path == "/carts/generate" and method == "POST":
            uid = json["user"]["id"]          # no ownership check — the bug
            self.carts[uid] = {"products": json["products"]}
            return _FakeResp(200, {"success": True})
        return _FakeResp(404, {})


def _engine(monkeypatch, server):
    import fuzzer.engine as engine_mod
    from fuzzer.identities import IdentityManager
    prof = _profile()
    mgr = IdentityManager(prof)
    mgr.identities = {
        "attacker": Identity(name="attacker", base_url=BASE,
                             token="ATTACKER_TOKEN", user_id=2),
        "victim": Identity(name="victim", base_url=BASE,
                           token="OWNER_TOKEN", user_id=1),
    }
    monkeypatch.setattr(engine_mod.requests, "Session", lambda: server)
    eng = engine_mod.Engine(mgr, NoLLMClient(), request_delay_ms=0)
    return eng, mgr, prof


def test_write_idor_confirms_body_field_id_bug(monkeypatch):
    hyps = WriteIdorDetector().generate(
        BehaviorModel(target="t", rules=[]), EndpointInventory(target="t"),
        _profile(), NoLLMClient())
    hyp = hyps[0]

    server = _FakeCartServer()
    eng, mgr, prof = _engine(monkeypatch, server)

    oracle = WriteIdorOracle()
    flagged = oracle.flag([(hyp, [])])
    assert flagged, "every write_idor candidate is flagged; verify() does the real check"

    ctx = VerifyContext(engine=eng, identities=mgr, profile=prof)
    confirmed = oracle.verify(flagged[0], hyp, [], ctx)

    assert confirmed.status == "confirmed"
    assert confirmed.locus["param"] == "products.0.quantity"
    # victim's cart (uid 1) now reflects the attacker's write
    assert server.carts[1]["products"][0]["quantity"] == confirmed.locus["value"]
    assert confirmed.locus["value"] != 1


def test_write_idor_confirms_when_field_is_a_delta(monkeypatch):
    """Server adds the sent quantity to the stored one (vaahstore's generate
    behaviour when a pivot row already exists) — still a cross-user write."""
    hyp = WriteIdorDetector().generate(
        BehaviorModel(target="t", rules=[]), EndpointInventory(target="t"),
        _profile(), NoLLMClient())[0]

    class _DeltaServer(_FakeCartServer):
        def request(self, method, url, json=None, headers=None, cookies=None,
                    timeout=None):
            path = url.split(BASE, 1)[1]
            if path == "/carts/generate" and method == "POST":
                uid = json["user"]["id"]
                self.carts[uid]["products"][0]["quantity"] += \
                    json["products"][0]["quantity"]
                return _FakeResp(200, {"success": True})
            return super().request(method, url, json, headers, cookies, timeout)

    server = _DeltaServer()
    server.carts[1]["products"][0]["quantity"] = 5
    eng, mgr, prof = _engine(monkeypatch, server)
    oracle = WriteIdorOracle()
    flagged = oracle.flag([(hyp, [])])
    ctx = VerifyContext(engine=eng, identities=mgr, profile=prof)
    confirmed = oracle.verify(flagged[0], hyp, [], ctx)

    assert confirmed.status == "confirmed"
    assert server.carts[1]["products"][0]["quantity"] == 5 + confirmed.locus["value"]


def test_write_idor_does_not_confirm_when_ownership_is_enforced(monkeypatch):
    """Same fixture, but the server is patched to ignore the body id and
    always write the CALLER's own cart (ownership enforced) — must NOT confirm."""
    hyps = WriteIdorDetector().generate(
        BehaviorModel(target="t", rules=[]), EndpointInventory(target="t"),
        _profile(), NoLLMClient())
    hyp = hyps[0]

    class _SafeCartServer(_FakeCartServer):
        def request(self, method, url, json=None, headers=None, cookies=None,
                    timeout=None):
            path = url.split(BASE, 1)[1]
            if path == "/carts/generate" and method == "POST":
                auth = (headers or {}).get("Authorization", "")
                uid = self.TOKEN_TO_UID.get(auth.replace("Bearer ", ""))
                self.carts[uid] = {"products": json["products"]}
                return _FakeResp(200, {"success": True})
            return super().request(method, url, json, headers, cookies, timeout)

    server = _SafeCartServer()
    eng, mgr, prof = _engine(monkeypatch, server)

    oracle = WriteIdorOracle()
    flagged = oracle.flag([(hyp, [])])
    ctx = VerifyContext(engine=eng, identities=mgr, profile=prof)
    confirmed = oracle.verify(flagged[0], hyp, [], ctx)

    assert confirmed.status == "false_positive"
    assert server.carts[1]["products"][0]["quantity"] == 1   # victim's cart untouched


# ------------------------- form-urlencoded body + HTML read-back (PHP MVC) - #
FORM_HINT = [{
    "endpoint": "POST /user/edit",
    "id_source": "victim",
    "id_in": "body",
    "id_field": "user_id",
    "body_format": "form",
    "body_template": {"user_id": 0, "name": "n", "address": "orig"},
    "write_field": "address",
    "read_path": "/user/edit?user_id={id}",
    "read_field": "html_input:address",
}]


class _HtmlResp:
    def __init__(self, status, text):
        self.status_code = status
        self.text = text
        self.content = text.encode()
        self.headers = {}

    def json(self):
        raise ValueError("not json")


class _FakeProfileServer:
    """Server-rendered profile app: edit form posts form-urlencoded with a
    `user_id` field; the page re-renders the address in an <input>. With
    `enforce=True` the handler ignores the posted id (writes the caller)."""
    TOKEN_TO_UID = {"OWNER_COOKIE": 1, "ATTACKER_COOKIE": 2}

    def __init__(self, enforce=False):
        self.enforce = enforce
        self.addr = {1: "orig", 2: "orig"}
        self.last_form = None
        self.cookies = type("Jar", (), {"clear": lambda self: None})()

    def _uid(self, cookies):
        return self.TOKEN_TO_UID.get((cookies or {}).get("sid"))

    def request(self, method, url, json=None, data=None, headers=None,
                cookies=None, timeout=None):
        path = url.split(BASE, 1)[1]
        if method == "GET" and path.startswith("/user/edit?user_id="):
            uid = int(path.split("=")[1])
            if uid != self._uid(cookies):          # view is guarded
                return _HtmlResp(302, "")
            return _HtmlResp(200, '<form><input name="address" '
                                  f'value="{self.addr[uid]}"></form>')
        if method == "POST" and path == "/user/edit":
            assert json is None and data is not None, "must be form-encoded"
            self.last_form = data
            uid = self._uid(cookies) if self.enforce else int(data["user_id"])
            self.addr[uid] = data["address"]
            return _HtmlResp(200, "ok")
        return _HtmlResp(404, "")


def _form_engine(monkeypatch, server):
    import fuzzer.engine as engine_mod
    from fuzzer.identities import IdentityManager
    prof = TargetProfile(name="t", base_url=BASE,
                         hints={"flows": {"object_ref_write": FORM_HINT}})
    mgr = IdentityManager(prof)
    mgr.identities = {
        "attacker": Identity(name="attacker", base_url=BASE, user_id=2,
                             cookies={"sid": "ATTACKER_COOKIE"}),
        "victim": Identity(name="victim", base_url=BASE, user_id=1,
                           cookies={"sid": "OWNER_COOKIE"}),
    }
    monkeypatch.setattr(engine_mod.requests, "Session", lambda: server)
    eng = engine_mod.Engine(mgr, NoLLMClient(), request_delay_ms=0)
    return eng, mgr, prof


def _run_form(monkeypatch, server):
    eng, mgr, prof = _form_engine(monkeypatch, server)
    hyp = WriteIdorDetector().generate(
        BehaviorModel(target="t", rules=[]), EndpointInventory(target="t"),
        prof, NoLLMClient())[0]
    assert hyp.mutation["body_format"] == "form"
    oracle = WriteIdorOracle()
    flagged = oracle.flag([(hyp, [])])
    ctx = VerifyContext(engine=eng, identities=mgr, profile=prof)
    return oracle.verify(flagged[0], hyp, [], ctx)


def test_write_idor_confirms_form_body_with_html_readback(monkeypatch):
    server = _FakeProfileServer()
    confirmed = _run_form(monkeypatch, server)
    assert confirmed.status == "confirmed"
    assert confirmed.locus["param"] == "address"
    assert server.last_form["user_id"] == 1            # victim's id, not the caller's
    assert server.addr[1] == confirmed.locus["value"] != "orig"


def test_write_idor_form_not_confirmed_when_server_uses_caller_id(monkeypatch):
    server = _FakeProfileServer(enforce=True)
    confirmed = _run_form(monkeypatch, server)
    assert confirmed.status == "false_positive"
    assert server.addr[1] == "orig"                    # victim untouched


def test_write_idor_picks_sentinel_different_from_live_value(monkeypatch):
    """A previous run left the sentinel on the victim's object (state is never
    restored). The next run must pick a different one, not report 'no change'."""
    server = _FakeProfileServer()
    server.addr[1] = "orig-idorfuzz"       # what run #1's sentinel looks like
    confirmed = _run_form(monkeypatch, server)
    assert confirmed.status == "confirmed"
    assert server.addr[1] != "orig-idorfuzz"


class _FieldPickingLLM:
    """Enabled fake LLM that suggests tampering with the id field itself."""
    enabled = True

    def complete(self, system, user, **kw):
        return {"candidates": [{"endpoint": "POST /admin.php?controller=user&action=edit",
                                "field": "user_id", "reason": "id swap"}]}

    def log(self, *a, **k):
        pass


def test_hint_write_field_wins_over_llm_suggestion():
    """The profile-declared write_field is ground truth; an LLM suggesting the
    id field itself must not replace it (that is not a payload field)."""
    prof = TargetProfile(name="t", base_url=BASE,
                         hints={"flows": {"object_ref_write": FORM_HINT}})
    hyps = WriteIdorDetector().generate(
        BehaviorModel(target="t", rules=[]), EndpointInventory(target="t"),
        prof, _FieldPickingLLM())
    hint_hyp = next(h for h in hyps if h.mutation.get("id_in") == "body")
    assert hint_hyp.mutation["write_field"] == FORM_HINT[0]["write_field"]


# ----------- path-id write where read-back lives at a different URL (Laravel) - #
SPLIT_HINT = [{
    "endpoint": "POST /pm/update/{id}",
    "id_source": "victim",
    "object_id": 7,
    "write_field": "name",
    "read_path": "/pm/edit/{id}",
}]


class _FakePmServer:
    """POST-only /pm/update/{id} (no owner check) and GET-only /pm/edit/{id}."""
    def __init__(self):
        self.pm = {7: {"id": 7, "user_id": 1, "name": "visa"}}

    def request(self, method, url, json=None, headers=None, cookies=None,
                timeout=None):
        path = url.split(BASE, 1)[1]
        if path == "/pm/edit/7" and method == "GET":
            return _FakeResp(200, dict(self.pm[7]))
        if path == "/pm/update/7":
            if method != "POST":
                return _FakeResp(405, {})
            self.pm[7].update(json or {})
            return _FakeResp(200, dict(self.pm[7]))
        return _FakeResp(404, {})


def test_write_idor_path_mode_honors_separate_read_path(monkeypatch):
    prof = TargetProfile(name="t", base_url=BASE,
                         hints={"flows": {"object_ref_write": SPLIT_HINT}})
    hyp = WriteIdorDetector().generate(
        BehaviorModel(target="t", rules=[]), EndpointInventory(target="t"),
        prof, NoLLMClient())[0]
    assert hyp.mutation["read_path"] == "/pm/edit/{id}"

    server = _FakePmServer()
    eng, mgr, prof = _engine(monkeypatch, server)
    oracle = WriteIdorOracle()
    ctx = VerifyContext(engine=eng, identities=mgr, profile=prof)
    out = oracle.verify(oracle.flag([(hyp, [])])[0], hyp, [], ctx)

    assert out.status == "confirmed"
    assert out.locus["param"] == "name"
    assert server.pm[7]["name"] == out.locus["value"] != "visa"
