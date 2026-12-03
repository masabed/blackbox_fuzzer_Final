"""Active-probe recon tests: a self-describing fake API, no live target.

Verifies the probe (1) follows links/ids its responses reveal, (2) surfaces a
`/{id}` object-reference endpoint that normalize() flags, (3) stays read-only
and within budget, (4) never leaves the target origin.
"""
from __future__ import annotations

import fuzzer.recon.probe as probe_mod
from fuzzer.identities import IdentityManager
from fuzzer.models import Identity, TargetProfile
from fuzzer.recon import active_probe, normalize

BASE = "http://t.local"

# A tiny self-describing API: login reveals a collection link; the collection
# lists objects with ids; each id addresses an owner-scoped detail object.
ROUTES = {
    "/api/orders": {"data": [{"id": 11}, {"id": 12}]},
    "/api/orders/11": {"id": 11, "owner": 7, "total": 10},
    "/api/orders/12": {"id": 12, "owner": 7, "total": 20},
    "/api/orders/7": {"id": 7, "owner": 7},
    "/api/orders/2": {"id": 2, "owner": 2},
    "/external": {"link": "https://evil.example/leak"},  # must NOT be followed
}


class _Resp:
    def __init__(self, status, body):
        self.status_code = status
        self._body = body
        self.text = "" if isinstance(body, (dict, list)) else str(body)

    def json(self):
        if isinstance(self._body, (dict, list)):
            return self._body
        raise ValueError("not json")


class _FakeRequests:
    def __init__(self):
        self.calls = []

    def get(self, url, headers=None, cookies=None, timeout=None):
        assert url.startswith(BASE), f"probe left origin: {url}"
        self.calls.append(("GET", url, tuple(sorted((headers or {}).items()))))
        path = url[len(BASE):]
        if path in ROUTES:
            return _Resp(200, ROUTES[path])
        return _Resp(404, {"error": "not found"})

    class RequestException(Exception):
        pass


def _mgr(fake_base=BASE):
    prof = TargetProfile(name="fake", base_url=fake_base,
                         hints={"auth": {"login_path": "/api/login"}})
    mgr = IdentityManager(prof)
    login_resp = {"token": "ATTACKER", "links": ["/api/orders", "/external"]}
    mgr.identities = {
        "attacker": Identity(name="attacker", base_url=fake_base, token="ATTACKER",
                             user_id=2, email="a@t.local",
                             extra={"login_response": login_resp}),
        "victim": Identity(name="victim", base_url=fake_base, token="VICTIM",
                           user_id=7, email="v@t.local",
                           extra={"login_response": {"token": "VICTIM"}}),
    }
    return prof, mgr


def test_probe_discovers_object_ref(monkeypatch):
    fake = _FakeRequests()
    monkeypatch.setattr(probe_mod, "requests", fake)
    prof, mgr = _mgr()

    flows = active_probe(prof, mgr, max_requests=40, max_depth=3, delay_ms=0)
    inv, _ = normalize(flows, "fake")
    refs = {e.key() for e in inv.object_ref_endpoints()}

    # The /{id} shape is discovered and flagged as an object reference.
    assert "GET /api/orders/{id}" in refs
    # All probe requests were GET (read-only).
    assert all(c[0] == "GET" for c in fake.calls)


def test_probe_stays_on_origin(monkeypatch):
    fake = _FakeRequests()
    monkeypatch.setattr(probe_mod, "requests", fake)
    prof, mgr = _mgr()
    active_probe(prof, mgr, max_requests=40, max_depth=3, delay_ms=0)
    # The off-origin link under /external must never be fetched.
    assert all("evil.example" not in c[1] for c in fake.calls)


def test_is_session_destructive_matches_logout_variants():
    pos = ["/logout.php", "/user/logout", "/auth/sign-out", "/signout",
           "/account/log_out", "/logoff", "/api/session/signoff",
           "/admin.php?controller=home&action=logout",
           "/index.php?action=sign-out"]
    neg = ["/products", "/blogout", "/logout-policy/view", "/checkout.php",
           "/about/layout", "/cart-item-delete.php?id=77",
           "/admin.php?controller=user&action=edit&user_id=3",
           "/search?q=logout-policy"]
    assert all(probe_mod._is_session_destructive(p) for p in pos)
    assert not any(probe_mod._is_session_destructive(p) for p in neg)


def test_probe_never_follows_logout_link(monkeypatch):
    fake = _FakeRequests()
    monkeypatch.setattr(probe_mod, "requests", fake)
    prof, mgr = _mgr()
    # Login reveals a logout link alongside the real collection. Following it
    # would destroy the attacker session and make the rest of the crawl
    # (and every later authenticated flow) run anonymous.
    mgr.identities["attacker"].extra["login_response"] = {
        "token": "ATTACKER", "links": ["/api/orders", "/logout.php"]}
    active_probe(prof, mgr, max_requests=40, max_depth=3, delay_ms=0)
    assert all("/logout" not in c[1] for c in fake.calls)


def test_probe_respects_budget(monkeypatch):
    fake = _FakeRequests()
    monkeypatch.setattr(probe_mod, "requests", fake)
    prof, mgr = _mgr()
    active_probe(prof, mgr, max_requests=3, max_depth=5, delay_ms=0)
    assert len(fake.calls) <= 3


def test_probe_no_identities_is_noop(monkeypatch):
    fake = _FakeRequests()
    monkeypatch.setattr(probe_mod, "requests", fake)
    prof = TargetProfile(name="fake", base_url=BASE,
                         hints={"auth": {"login_path": "/api/login"}})
    mgr = IdentityManager(prof)  # no identities logged in
    assert active_probe(prof, mgr, delay_ms=0) == []
    assert fake.calls == []


# ------------------------------------------- controlled write pass (Stage 2) - #
class _StatefulRequests:
    """A fake API with mutable object state and a working PUT, to exercise the
    reversible echo-write pass. Records every call; applies PUTs to the store."""
    def __init__(self):
        self.calls = []
        self.store = {
            "/api/orders/11": {"id": 11, "owner": 7, "total": 10},
            "/api/orders/12": {"id": 12, "owner": 7, "total": 20},
        }
        self.collections = {"/api/orders": {"data": [{"id": 11}, {"id": 12}]}}

    def get(self, url, headers=None, cookies=None, timeout=None):
        assert url.startswith(BASE), f"probe left origin: {url}"
        self.calls.append(("GET", url))
        path = url[len(BASE):]
        if path in self.store:
            return _Resp(200, dict(self.store[path]))
        if path in self.collections:
            return _Resp(200, self.collections[path])
        return _Resp(404, {"error": "not found"})

    def put(self, url, json=None, headers=None, cookies=None, timeout=None):
        assert url.startswith(BASE), f"probe left origin: {url}"
        self.calls.append(("PUT", url, json))
        path = url[len(BASE):]
        if path in self.store:
            self.store[path] = dict(json)       # apply the write
            return _Resp(200, dict(self.store[path]))
        return _Resp(404, {"error": "not found"})

    class RequestException(Exception):
        pass


def _mgr_collection(fake_base=BASE):
    prof = TargetProfile(name="fake", base_url=fake_base,
                         hints={"auth": {"login_path": "/api/login"}})
    mgr = IdentityManager(prof)
    login_resp = {"token": "ATTACKER", "links": ["/api/orders"]}
    mgr.identities = {
        "attacker": Identity(name="attacker", base_url=fake_base, token="ATTACKER",
                             user_id=7, email="a@t.local",
                             extra={"login_response": login_resp}),
    }
    return prof, mgr


def test_writes_off_by_default(monkeypatch):
    fake = _StatefulRequests()
    monkeypatch.setattr(probe_mod, "requests", fake)
    prof, mgr = _mgr_collection()
    # default: allow_writes is False -> the probe must never issue a PUT.
    active_probe(prof, mgr, max_requests=40, max_depth=3, delay_ms=0)
    assert all(c[0] == "GET" for c in fake.calls)


def test_controlled_write_discovers_writable_endpoint(monkeypatch):
    fake = _StatefulRequests()
    monkeypatch.setattr(probe_mod, "requests", fake)
    prof, mgr = _mgr_collection()
    before = {k: dict(v) for k, v in fake.store.items()}

    flows = active_probe(prof, mgr, max_requests=40, max_depth=3, delay_ms=0,
                         allow_writes=True, max_writes=10)
    inv, _ = normalize(flows, "fake")
    refs = {e.key() for e in inv.endpoints}

    # The write surface is now discovered: PUT on the object-ref shape, flagged
    # as an object reference, with the body schema the echo carried.
    assert "PUT /api/orders/{id}" in refs
    put_ep = next(e for e in inv.endpoints if e.key() == "PUT /api/orders/{id}")
    assert put_ep.is_object_ref is True
    assert "total" in put_ep.body_fields
    # Echo-write is non-destructive: the object state is unchanged afterwards.
    assert fake.store == before


def test_controlled_write_respects_budget(monkeypatch):
    fake = _StatefulRequests()
    monkeypatch.setattr(probe_mod, "requests", fake)
    prof, mgr = _mgr_collection()
    active_probe(prof, mgr, max_requests=40, max_depth=3, delay_ms=0,
                 allow_writes=True, max_writes=1)
    puts = [c for c in fake.calls if c[0] == "PUT"]
    # One echo-write (budget), plus at most its one restore PUT if state changed.
    assert 1 <= len(puts) <= 2


def test_controlled_write_only_echoes_server_values(monkeypatch):
    fake = _StatefulRequests()
    monkeypatch.setattr(probe_mod, "requests", fake)
    prof, mgr = _mgr_collection()
    active_probe(prof, mgr, max_requests=40, max_depth=3, delay_ms=0,
                 allow_writes=True, max_writes=10)
    originals = {"/api/orders/11": {"id": 11, "owner": 7, "total": 10},
                 "/api/orders/12": {"id": 12, "owner": 7, "total": 20}}
    for _, url, body in [c for c in fake.calls if c[0] == "PUT"]:
        path = url[len(BASE):]
        # Every PUT body is exactly the object the server returned — no crafted
        # or escalated field is ever introduced during recon.
        assert body == originals[path]
