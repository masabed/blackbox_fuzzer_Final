"""Login/auth-mode tests: bearer (default) vs cookie session, no live target.

Verifies the IdentityManager can authenticate a form-encoded, cookie-session
app (session: "cookie") as well as the default JSON+bearer flow, and that the
captured credential is carried per-identity.
"""
from __future__ import annotations

import fuzzer.identities as id_mod
from fuzzer.identities import IdentityManager
from fuzzer.models import TargetProfile


class _Cookies:
    def __init__(self, d):
        self._d = dict(d)

    def get_dict(self):
        return dict(self._d)

    def get(self, key):
        return self._d.get(key)


class _Resp:
    def __init__(self, status, body, cookies=None, json_ok=True):
        self.status_code = status
        self._body = body
        self._json_ok = json_ok
        self.cookies = _Cookies(cookies or {})

    @property
    def ok(self):
        return self.status_code < 400

    def raise_for_status(self):
        if self.status_code >= 400:
            raise id_mod.requests.HTTPError(self.status_code)

    def json(self):
        if not self._json_ok:
            raise ValueError("not json")
        return self._body


class _FakeRequests:
    """Routes POST logins by (path, how body was sent) and records the call."""
    HTTPError = type("HTTPError", (Exception,), {})
    RequestException = type("RequestException", (Exception,), {})

    def __init__(self, handler):
        self._handler = handler
        self.calls = []
        # Session-like cookie jar: real requests.Session accumulates Set-Cookie
        # across requests, and identities.login() now reads session.cookies.
        self.cookies = _Cookies({})

    # identities.login() now opens a Session so the CSRF GET and the login POST
    # share cookies. The fake is itself session-like, so hand back self.
    def Session(self):
        return self

    def request(self, method, url, timeout=None, json=None, data=None,
                headers=None):
        self.calls.append({"method": method, "url": url, "json": json,
                           "data": data, "headers": headers})
        resp = self._handler(url, json, data)
        # Mimic a session jar soaking up the response's Set-Cookie.
        self.cookies._d.update(resp.cookies.get_dict())
        return resp

    def get(self, url, headers=None, cookies=None, timeout=None):
        self.calls.append({"method": "GET", "url": url,
                           "headers": headers, "cookies": cookies})
        return _Resp(404, {}, json_ok=False)


def _profile(auth):
    return TargetProfile(
        name="fake", base_url="http://t.local",
        identities={"attacker": {"email": "a@t.local", "password": "pw"}},
        hints={"auth": auth},
    )


def test_bearer_login_default(monkeypatch):
    def handler(url, json, data):
        # default flow: JSON body, token in the response
        assert json is not None and data is None
        return _Resp(200, {"authentication": {"token": "T0K", "bid": 7}})

    fake = _FakeRequests(handler)
    monkeypatch.setattr(id_mod, "requests", fake)
    mgr = IdentityManager(_profile({}))
    ident = mgr.login("attacker", {"email": "a@t.local", "password": "pw"})
    assert ident.token == "T0K"
    assert ident.cookies == {}
    assert ident.is_authed()


def test_cookie_session_login(monkeypatch):
    def handler(url, json, data):
        # form-encoded body, no token, session carried by Set-Cookie
        assert data is not None and json is None
        return _Resp(200, None, cookies={"session": "COOKIEVAL"}, json_ok=False)

    fake = _FakeRequests(handler)
    monkeypatch.setattr(id_mod, "requests", fake)
    auth = {
        "login_path": "/login",
        "body_template": {"username": "{email}", "password": "{password}"},
        "body_format": "form",
        "session": "cookie",
    }
    mgr = IdentityManager(_profile(auth))
    ident = mgr.login("attacker", {"email": "a@t.local", "password": "pw"})
    # No bearer token, but a session cookie was captured → authed.
    assert ident.token is None
    assert ident.cookies == {"session": "COOKIEVAL"}
    assert ident.is_authed()
    # The login request was form-encoded, not JSON.
    assert fake.calls[0]["data"] is not None and fake.calls[0]["json"] is None


def test_cookie_csrf_header_without_form_field(monkeypatch):
    def handler(url, json, data):
        assert data == {"email": "a@t.local", "password": "pw"}
        return _Resp(200, None, cookies={"XSRF-TOKEN": "encrypted-token",
                                          "session": "COOKIEVAL"}, json_ok=False)

    fake = _FakeRequests(handler)
    monkeypatch.setattr(id_mod, "requests", fake)
    auth = {
        "login_path": "/login",
        "body_template": {"email": "{email}", "password": "{password}"},
        "body_format": "form",
        "session": "cookie",
        "csrf": {"cookie": "XSRF-TOKEN", "header": "X-XSRF-TOKEN",
                 "field": None},
    }
    mgr = IdentityManager(_profile(auth))
    monkeypatch.setattr(mgr, "_fetch_csrf", lambda session, cfg: "encrypted-token")
    ident = mgr.login("attacker", {"email": "a@t.local", "password": "pw"})
    assert fake.calls[0]["headers"]["X-XSRF-TOKEN"] == "encrypted-token"
    assert ident.extra["csrf_token"] == "encrypted-token"
