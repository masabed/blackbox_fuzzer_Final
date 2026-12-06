"""Seed + manage authenticated sessions from a profile (§6 identities).

Login mechanics differ per target, so the *how* lives in the profile under
`hints.auth` (and optional `hints.whoami`), never hardcoded in core. Defaults
match OWASP Juice Shop so the reference target needs no hints.
"""
from __future__ import annotations

from typing import Any, Optional
from urllib.parse import unquote

import requests

try:                                       # HTML CSRF harvest is optional
    from bs4 import BeautifulSoup
    try:
        import lxml  # noqa: F401
        _HTML_PARSER = "lxml"
    except ImportError:
        _HTML_PARSER = "html.parser"
except ImportError:
    BeautifulSoup = None
    _HTML_PARSER = None

from .models import Identity, TargetProfile

# Juice-Shop-shaped defaults (overridable per target via hints.auth).
#   body_format: "json" (default) | "form"   — how the login body is encoded
#   session:     "bearer" (default) | "cookie" — how auth is carried afterwards
# For cookie sessions set session: "cookie"; token_path/user_id_path are then
# optional (the server tracks the session via Set-Cookie).
DEFAULT_AUTH = {
    "login_path": "/rest/user/login",
    "method": "POST",
    "body_template": {"email": "{email}", "password": "{password}"},
    "body_format": "json",
    "session": "bearer",
    "token_path": "authentication.token",
    "user_id_path": "authentication.bid",   # Juice Shop returns basket id here
}
DEFAULT_WHOAMI = {
    "path": "/rest/user/whoami",
    "user_id_path": "user.id",
}


def dotted_get(obj: Any, path: str, default: Any = None) -> Any:
    """Resolve a dotted path like 'authentication.token' through dicts/lists."""
    cur = obj
    if not path:
        return cur
    for part in path.split("."):
        if isinstance(cur, dict):
            cur = cur.get(part)
        elif isinstance(cur, list) and part.isdigit():
            idx = int(part)
            cur = cur[idx] if idx < len(cur) else None
        else:
            return default
        if cur is None:
            return default
    return cur


def dotted_set(obj: Any, path: str, value: Any) -> None:
    """Assign through a dotted path like 'products.0.quantity', walking
    dicts/lists the same way dotted_get reads them. A path with no dot is
    just `obj[path] = value`, so flat top-level mutation keeps working."""
    parts = path.split(".")
    cur = obj
    for part in parts[:-1]:
        if isinstance(cur, list) and part.isdigit():
            cur = cur[int(part)]
        else:
            cur = cur.setdefault(part, {})
    last = parts[-1]
    if isinstance(cur, list) and last.isdigit():
        cur[int(last)] = value
    else:
        cur[last] = value


def _fill(template: Any, creds: dict) -> Any:
    if isinstance(template, str):
        try:
            return template.format(**creds)
        except (KeyError, IndexError):
            return template
    if isinstance(template, dict):
        return {k: _fill(v, creds) for k, v in template.items()}
    if isinstance(template, list):
        return [_fill(v, creds) for v in template]
    return template


class IdentityManager:
    def __init__(self, profile: TargetProfile, timeout_s: int = 15, logger=None):
        self.profile = profile
        self.base_url = profile.base_url
        self.timeout_s = timeout_s
        self.logger = logger
        self.auth_cfg = {**DEFAULT_AUTH, **(profile.hints.get("auth") or {})}
        self.whoami_cfg = {**DEFAULT_WHOAMI, **(profile.hints.get("whoami") or {})}
        self.identities: dict[str, Identity] = {}

    def _log(self, msg: str) -> None:
        if self.logger:
            self.logger.info(msg)

    def login(self, name: str, creds: dict) -> Identity:
        url = self.base_url + self.auth_cfg["login_path"]
        body = _fill(self.auth_cfg["body_template"], creds)
        # One Session so the GET-for-CSRF and the POST share cookies (the
        # server ties the CSRF token to the session it sets on that GET).
        session = requests.Session()
        headers: dict[str, str] = dict(self.auth_cfg.get("headers") or {})
        # CSRF-protected form logins (Laravel/Django/Rails) reject a blind POST
        # with 419/403. When the profile sets hints.auth.csrf, fetch the login
        # page first, lift the token, and resend it as a field (and/or header).
        csrf_cfg = self.auth_cfg.get("csrf")
        csrf_header = csrf_token = None
        # Presence enables it (even `csrf: {}` = use all defaults); `csrf: false`
        # disables. An empty dict is falsy, so test for presence, not truthiness.
        if csrf_cfg is not None and csrf_cfg is not False:
            cfg = csrf_cfg if isinstance(csrf_cfg, dict) else {}
            token = self._fetch_csrf(session, cfg)
            if token:
                field_name = cfg.get("field", "_token")
                if isinstance(body, dict) and field_name:
                    body = {**body, field_name: token}
                hname = cfg.get("header")
                if hname:
                    headers[hname] = token
                    # Remember it: apps that validate the token as a header
                    # (Yii2/Rails meta-tag style) need it on every later write,
                    # not just on the login POST. The engine replays it.
                    csrf_header, csrf_token = hname, token
        # Send json or form-encoded per the profile; form logins are what most
        # cookie-session apps expect.
        kw = ({"data": body} if self.auth_cfg.get("body_format") == "form"
              else {"json": body})
        r = session.request(self.auth_cfg.get("method", "POST"), url,
                            timeout=self.timeout_s,
                            headers=headers or None, **kw)
        r.raise_for_status()
        # Some frameworks (Yii2) rotate the CSRF cookie when the session is
        # authenticated, which invalidates the pre-login token. Re-read it from
        # the now-authenticated session so the token we replay on later writes
        # matches the cookie we keep.
        if csrf_header and isinstance(csrf_cfg, dict):
            cookie_name = csrf_cfg.get("cookie")
            if cookie_name:
                raw = session.cookies.get(cookie_name)
                fresh = unquote(raw) if raw else None
            else:
                fresh = self._fetch_csrf(session, csrf_cfg)
            if fresh:
                csrf_token = fresh
        # Cookie-session logins often answer with a redirect/HTML, not JSON.
        try:
            data = r.json()
        except ValueError:
            data = {}
        is_cookie = self.auth_cfg.get("session") == "cookie"
        token = None if is_cookie else dotted_get(data, self.auth_cfg["token_path"])
        user_id = dotted_get(data, self.auth_cfg.get("user_id_path", ""))
        # From the Session so the authenticated cookie set on the POST (and any
        # carried from the CSRF GET) are all captured.
        cookies = session.cookies.get_dict()
        if is_cookie and not cookies:
            self._log(f"identity '{name}': cookie session but no Set-Cookie "
                      f"returned by {self.auth_cfg['login_path']}")
        ident = Identity(name=name, base_url=self.base_url, token=token,
                         user_id=user_id, email=creds.get("email"),
                         cookies=cookies,
                         extra={"login_response": data})
        if self.auth_cfg.get("headers"):
            ident.extra["headers"] = dict(self.auth_cfg["headers"])
        if csrf_header and csrf_token:
            ident.extra["csrf_header"] = csrf_header
            ident.extra["csrf_token"] = csrf_token
        # Resolve a stable server-side user id via whoami when available.
        # Cookie-session logins rarely return a user id in the login body
        # itself (often HTML/redirect) -- whoami is their only source, so
        # backfill user_id from it when the login response didn't supply one.
        self._resolve_whoami(ident)
        if ident.user_id is None and "whoami_user_id" in ident.extra:
            ident.user_id = ident.extra["whoami_user_id"]
        # Last resort: some targets expose no JSON login/whoami body at all
        # (plain HTML cookie sessions) -- let the profile declare a known
        # id for that seeded account, the same way it already declares
        # email/password, rather than leaving user_id permanently None.
        if ident.user_id is None and creds.get("user_id") is not None:
            ident.user_id = creds["user_id"]
        self.identities[name] = ident
        self._log(f"identity '{name}' logged in (user_id={ident.user_id})")
        return ident

    def _fetch_csrf(self, session: requests.Session, cfg: dict) -> Optional[str]:
        """GET the login page and lift its CSRF token.

        Order: HTML hidden input (default name ``_token``), then a
        ``<meta name="csrf-token">``, then an explicit ``cookie`` source
        (e.g. Laravel's url-encoded ``XSRF-TOKEN``). Driven by hints.auth.csrf:
          csrf:
            get_path: /login      # page to GET (default: login_path)
            field:    _token      # body field to inject (default _token)
            input:    _token      # HTML input name to read (default _token)
            meta:     csrf-token  # meta name fallback (default csrf-token)
            header:   X-CSRF-TOKEN  # optional: also send token as this header
            cookie:   XSRF-TOKEN  # optional: read token from this cookie
        """
        get_path = cfg.get("get_path", self.auth_cfg["login_path"])
        try:
            gr = session.get(self.base_url + get_path, timeout=self.timeout_s)
        except requests.RequestException as e:
            self._log(f"csrf: GET {get_path} failed: {e}")
            return None
        if BeautifulSoup is not None and gr.text:
            soup = BeautifulSoup(gr.text, _HTML_PARSER)
            inp = soup.find("input", attrs={"name": cfg.get("input", "_token")})
            if inp and inp.get("value"):
                return inp["value"]
            meta = soup.find("meta", attrs={"name": cfg.get("meta", "csrf-token")})
            if meta and meta.get("content"):
                return meta["content"]
        cookie_name = cfg.get("cookie")
        if cookie_name:
            raw = session.cookies.get(cookie_name)
            if raw:
                return unquote(raw)
        self._log(f"csrf: no token found at {get_path}")
        return None

    def _resolve_whoami(self, ident: Identity) -> None:
        path = self.whoami_cfg.get("path")
        if not path or not ident.is_authed():
            return
        try:
            r = requests.get(self.base_url + path,
                             headers=ident.auth_header(),
                             cookies=ident.cookies or None, timeout=self.timeout_s)
            if r.ok:
                uid = dotted_get(r.json(), self.whoami_cfg.get("user_id_path", ""))
                if uid is not None:
                    ident.extra["whoami_user_id"] = uid
        except requests.RequestException:
            pass

    def login_all(self) -> dict[str, Identity]:
        for name, creds in self.profile.identities.items():
            try:
                self.login(name, creds)
            except requests.RequestException as e:
                self._log(f"identity '{name}' login failed: {e}")
        return self.identities

    def get(self, name: str) -> Optional[Identity]:
        return self.identities.get(name)
