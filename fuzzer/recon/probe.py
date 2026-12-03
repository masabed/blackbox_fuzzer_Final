"""Active discovery recon (Phase 0, third capture source).

The capture path (`--capture`) needs a human to drive the app through a proxy;
the hint path needs the student to know the endpoints in advance. This module
is the in-between: from a *minimal* profile (login + identities) it bootstraps
an attack surface **by exercising the target itself** and following the object
ids and links the app's own responses reveal — never a path wordlist.

The read pass is strictly read-only (GET), origin-locked to the profile
base_url, and budget-bounded (max requests + depth + a per-request delay), so it
stays within the §12 safety constraints: no destructive actions, no flooding, no
third-party hosts. The `Flow` objects it emits go straight into the same
`normalize()` the capture path uses, so the detectors are fed identically — no
detector/oracle code is aware this surface was discovered rather than captured.

Stage 2 adds an **opt-in, controlled write pass** (`allow_writes`, off by
default) so the *write* surface is discovered rather than only hinted. It is
non-destructive by construction: for each object-reference endpoint the read
pass surfaced (`GET /x/{id}` returning an object), it issues a single
**reversible echo-write** — `PUT /x/{id}` carrying back the exact body the
server just returned. The safety invariant is that the probe only ever writes
values the server itself produced for that same object: never a fabricated or
escalated value. It is additionally budget-capped (`max_writes`), throttled,
origin-locked, and verifies-then-restores the object afterwards (§12 "reset data
after"). The business-logic *mutations* (negative quantity, role=admin) remain
where they belong — later, in the engine against hypotheses, confirmed by
oracles. The echo-write's only job here is to reveal that `PUT /x/{id}` is a
real, writable endpoint (and its body schema), which `normalize()` then hands to
the write-IDOR detector exactly as if it had been captured.

What it can surface:
  * BOLA / object-reference endpoints — `normalize()` flags `{id}` segments, the
    signal the BOLA detector keys on (read pass).
  * Writable object endpoints — `PUT /x/{id}` accepted by the server, with its
    body schema (controlled write pass, when `allow_writes` is set).
What it deliberately does NOT do:
  * POST create flows (would fabricate state it cannot reverse) — mass
    assignment's register flow still comes from hints or capture.
  * Any write carrying a value the server did not itself return for that object.
"""
from __future__ import annotations

import re
import time
from collections import deque
from typing import Any, Iterable, Optional
from urllib.parse import parse_qsl, urljoin, urlparse

import requests

try:
    from bs4 import BeautifulSoup
    try:
        import lxml  # noqa: F401 — faster, more forgiving HTML parser
        _HTML_PARSER = "lxml"
    except ImportError:
        _HTML_PARSER = "html.parser"      # stdlib fallback, no extra dependency
except ImportError:                        # HTML recon is optional, like mitmproxy
    BeautifulSoup = None
    _HTML_PARSER = None

from ..identities import IdentityManager
from ..models import Identity
from .capture import Flow
from .normalize import templatize

_ID_KEYS = ("id", "_id", "uuid", "pk", "bid")
# How many concrete ids to probe per templated collection shape — enough to let
# normalize() flag the `/{id}` endpoint without hammering a numeric id space.
_IDS_PER_SHAPE = 2
# How many slug/detail children to crawl under one collection parent before we
# stop following its siblings (budget guard for catalog pages; see _sibling_ok).
_MAX_SIBLINGS = 5
# How many distinct query-string variants to crawl per base path. Catalog pages
# link every sort/page/category combination (`/shop?category=x&sort=y&page=z`),
# all the SAME endpoint; a few variants are plenty (see _query_ok).
_MAX_QUERY_VARIANTS = 3


def _scalar_id(v: Any) -> bool:
    return isinstance(v, (int, str)) and not isinstance(v, bool) and str(v) != ""


def _walk(obj: Any) -> Iterable[Any]:
    yield obj
    if isinstance(obj, dict):
        for v in obj.values():
            yield from _walk(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _walk(v)


def _as_path(s: str, base_url: str) -> Optional[str]:
    """Turn a response string into a same-origin path, or None.

    Only strings that are local paths (or absolute URLs back to base_url) pass;
    anything pointing at another host is dropped — the probe never leaves the
    target's origin.
    """
    if not isinstance(s, str):
        return None
    s = s.strip()
    if not s or len(s) > 200 or " " in s:
        return None
    if s.startswith(("http://", "https://")):
        u, b = urlparse(s), urlparse(base_url)
        if u.netloc != b.netloc:
            return None
        s = u.path or "/"
    else:
        s = s.split("?")[0].split("#")[0]
    if s.startswith("/") and not s.startswith("//"):
        return s
    return None


def _harvest_paths(body: Any, base_url: str) -> set[str]:
    out: set[str] = set()
    for node in _walk(body):
        p = _as_path(node, base_url) if isinstance(node, str) else None
        if p:
            out.add(p)
    return out


# Follow navigable links/forms, but not stylesheet/script asset refs — those
# are never object endpoints and would eat the crawl budget on an HTML app.
_HTML_REFS = (("a", "href"), ("area", "href"), ("form", "action"))
_SKIP_SCHEMES = ("javascript:", "mailto:", "tel:", "data:", "#")
# Static assets: no attack surface, so they never enter the crawl queue.
_ASSET_EXTS = (".css", ".js", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg",
               ".ico", ".webp", ".woff", ".woff2", ".ttf", ".eot", ".otf",
               ".pdf", ".zip", ".mp4", ".webm", ".mp3", ".wav")


def _is_asset(path: str) -> bool:
    return path.split("?")[0].rsplit("/", 1)[-1].lower().endswith(_ASSET_EXTS)


# Session-destroying links the authenticated crawler must NEVER follow. A logged
# in crawl discovers a logout / sign-out link on nearly every page; GETting it
# with the identity's cookies destroys that identity's server-side session, so
# every later authenticated request (BOLA re-tests, stateful business flows) runs
# anonymous and reads empty. We match on the last path segment so "/logout.php",
# "/user/logout", "/auth/sign-out" are all skipped while a product called
# "logoutics" is not. Front-controller apps (index.php?controller=home&action=
# logout) put the verb in a query VALUE instead, so those are checked too.
# Black-box safe and target-agnostic.
_SESSION_DESTRUCTIVE = re.compile(
    r"(?:^|[/_-])(log[\s_-]?out|sign[\s_-]?out|logoff|signoff)(?:$|[./_-])", re.I)


_SESSION_VERB = re.compile(r"log[\s_-]?out|sign[\s_-]?out|logoff|signoff", re.I)


def _is_session_destructive(path: str) -> bool:
    base, _, query = path.partition("?")
    leaf = base.rstrip("/").rsplit("/", 1)[-1]
    if _SESSION_DESTRUCTIVE.search(leaf):
        return True
    # A query VALUE must be the bare verb (action=logout), not merely contain
    # it, so a search term like q=logout-policy is still crawled.
    return any(_SESSION_VERB.fullmatch(v)
               for _, v in parse_qsl(query, keep_blank_values=True))


def _harvest_html(html: str, base_url: str, page_path: str) -> set[str]:
    """Extract same-origin navigable paths from an HTML body.

    Where `_harvest_paths` walks a JSON structure, this parses markup, so it
    works on server-rendered HTML / PHP sites. It reads the link-bearing
    attributes in `_HTML_REFS` (`<a href>`, `<form action>`, ...), resolves each
    against the page URL so relative links work, and — unlike the JSON harvester
    — KEEPS THE QUERY STRING, so PHP-style object references like
    `view.php?id=5` survive for the crawl to follow. Origin-locked: anything off
    the target host, or a non-http scheme, is dropped. Returns an empty set when
    BeautifulSoup is not installed (HTML recon is an optional feature)."""
    out: set[str] = set()
    if BeautifulSoup is None or not isinstance(html, str) or not html:
        return out
    try:
        soup = BeautifulSoup(html, _HTML_PARSER)
    except Exception:       # malformed markup should never crash the crawl
        return out
    host = urlparse(base_url).netloc
    page_url = base_url.rstrip("/") + (page_path if page_path.startswith("/")
                                       else "/" + page_path)
    for tag, attr in _HTML_REFS:
        for el in soup.find_all(tag):
            val = (el.get(attr) or "").strip()
            if not val or val.lower().startswith(_SKIP_SCHEMES):
                continue
            u = urlparse(urljoin(page_url, val))
            if u.scheme not in ("http", "https") or u.netloc != host:
                continue                            # origin-locked
            path = u.path or "/"
            if _is_asset(path):                      # skip css/js/img/fonts
                continue
            if u.query:
                path = f"{path}?{u.query}"           # keep ?id=.. for PHP refs
            if path.startswith("/") and len(path) <= 200:
                out.add(path)
    return out


def _detail_candidates(path: str, body: Any) -> list[str]:
    """If `body` is a collection of objects carrying ids, build `path/{id}`."""
    items = body.get("data") if isinstance(body, dict) else body
    out: list[str] = []
    if isinstance(items, list):
        for it in items:
            if isinstance(it, dict):
                for k in _ID_KEYS:
                    if k in it and _scalar_id(it[k]):
                        out.append(path.rstrip("/") + "/" + str(it[k]))
                        break
    return out


class _Probe:
    def __init__(self, base_url: str, max_requests: int, max_depth: int,
                 delay_ms: int, timeout_s: int, logger=None,
                 allow_writes: bool = False, max_writes: int = 0):
        self.base_url = base_url.rstrip("/")
        self.max_requests = max_requests
        self.max_depth = max_depth
        self.delay_s = max(0, delay_ms) / 1000.0
        self.timeout_s = timeout_s
        self.logger = logger
        self.allow_writes = allow_writes
        self.max_writes = max(0, max_writes)
        self.flows: list[Flow] = []
        self.sent = 0
        self.writes_sent = 0                        # controlled echo-writes done
        self.restores = 0                           # objects restored afterwards
        self._seen_requests: set[str] = set()      # concrete "GET /path" done
        self._shape_counts: dict[str, int] = {}    # templated key -> probes
        self._sibling_counts: dict[str, int] = {}  # parent collection -> children
        self._query_counts: dict[str, int] = {}    # base path -> query variants

    def _log(self, msg: str) -> None:
        if self.logger:
            self.logger.debug(msg)

    def _budget_left(self) -> bool:
        return self.sent < self.max_requests

    def _shape_ok(self, path: str) -> bool:
        tpath, _ = templatize(path)
        key = f"GET {tpath}"
        if self._shape_counts.get(key, 0) >= _IDS_PER_SHAPE:
            return False
        self._shape_counts[key] = self._shape_counts.get(key, 0) + 1
        return True

    def _sibling_ok(self, path: str) -> bool:
        """Cap how many detail children of the same collection we crawl.

        A catalog page links dozens of slug detail pages (`/shop/laptop-12`,
        `/shop/camera-7`, ...). Their slugs aren't numeric, so templatize can't
        collapse them and `_shape_ok` can't cap them — left unchecked they eat
        the whole budget before the crawl reaches owner-scoped pages (orders,
        profile). A handful of siblings is enough to learn the shape. Top-level
        pages (parent `/`) are never capped: they're few and high-value."""
        base = path.split("?")[0].rstrip("/")
        parent = base.rsplit("/", 1)[0]
        leaf = base.rsplit("/", 1)[-1]
        if parent in ("", "/") or not leaf:
            return True
        n = self._sibling_counts.get(parent, 0)
        if n >= _MAX_SIBLINGS:
            return False
        self._sibling_counts[parent] = n + 1
        return True

    def _query_ok(self, path: str) -> bool:
        """Allow the query-less path always, plus a few query variants per base
        path — so catalog filter/sort/pagination links don't drain the budget."""
        if "?" not in path:
            return True
        base = path.split("?")[0]
        n = self._query_counts.get(base, 0)
        if n >= _MAX_QUERY_VARIANTS:
            return False
        self._query_counts[base] = n + 1
        return True

    def _get(self, ident: Identity, path: str) -> Optional[Flow]:
        req_key = f"GET {path}"
        if req_key in self._seen_requests or not self._budget_left():
            return None
        if _is_session_destructive(path):
            # Following a logout/sign-out link would destroy this identity's
            # server-side session and make every later authenticated request
            # anonymous; skip it so the crawl stays logged in.
            self._log(f"probe skip session-destructive {path}")
            return None
        if not self._query_ok(path):
            return None
        if not self._sibling_ok(path):
            return None
        if not self._shape_ok(path):
            return None
        self._seen_requests.add(req_key)
        url = self.base_url + path
        if self.delay_s:
            time.sleep(self.delay_s)
        try:
            r = requests.get(url, headers=ident.auth_header(),
                             cookies=ident.cookies or None, timeout=self.timeout_s)
        except requests.RequestException as e:
            self._log(f"probe GET {path} failed: {e}")
            return None
        self.sent += 1
        try:
            body = r.json()
        except ValueError:
            body = r.text
        flow = Flow(method="GET", url=url, status=r.status_code,
                    response_body=body,
                    request_headers=self._masked_headers(ident))
        self.flows.append(flow)
        self._log(f"probe GET {path} -> {r.status_code} (as {ident.name})")
        return flow

    def crawl(self, identities: list[Identity], seeds: Iterable[str]) -> None:
        primary = identities[0]
        queue: deque[tuple[str, int]] = deque((s, 0) for s in dict.fromkeys(seeds))

        while queue and self._budget_left():
            path, depth = queue.popleft()
            flow = self._get(primary, path)
            if flow is None or flow.status >= 400 or flow.response_body is None:
                continue
            body = flow.response_body

            # Reveal `/collection/{id}` shapes two ways:
            #  (a) ids embedded in a listing -> detail paths,
            #  (b) each identity's own id appended to this (collection) path,
            #      which exposes owner-scoped objects the BOLA oracle re-tests.
            new_paths: list[str] = []
            if depth < self.max_depth:
                if isinstance(body, str):
                    # HTML / server-rendered (PHP) response: follow markup links
                    # and form actions instead of walking JSON fields.
                    new_paths += list(_harvest_html(body, self.base_url, path))
                else:
                    new_paths += _detail_candidates(path, body)
                    if not templatize(path)[1]:    # not already an {id} path
                        for ident in identities:
                            if ident.user_id is not None:
                                new_paths.append(path.rstrip("/") + "/" + str(ident.user_id))
                    new_paths += list(_harvest_paths(body, self.base_url))

            for np in dict.fromkeys(new_paths):
                if f"GET {np}" not in self._seen_requests:
                    queue.append((np, depth + 1))

    # --------------------------------------------------------------- writes -- #
    def _masked_headers(self, ident: Identity) -> dict[str, str]:
        h: dict[str, str] = {}
        if ident.token:
            h["Authorization"] = "Bearer ***"
        if ident.cookies:
            h["Cookie"] = "***"
        return h

    def write_probe(self, identities: list[Identity]) -> None:
        """Controlled write pass (opt-in): for each object-reference endpoint the
        read pass surfaced, issue one reversible echo-write so the write surface
        is discovered. Off unless `allow_writes`; capped by `max_writes`."""
        if not self.allow_writes or self.max_writes <= 0:
            return
        primary = identities[0]
        done_shapes: set[str] = set()
        # Snapshot the read-pass GET flows now; _echo_write appends to self.flows.
        for f in [fl for fl in self.flows if fl.method == "GET"]:
            if self.writes_sent >= self.max_writes:
                break
            if f.status >= 400 or not isinstance(f.response_body, dict):
                continue
            tpath, has_id = templatize(f.path)
            if not has_id:                      # only addressable objects
                continue
            shape = f"PUT {tpath}"
            if shape in done_shapes:            # one echo per shape is enough
                continue
            done_shapes.add(shape)
            self._echo_write(primary, f.path, f.response_body)

    def _echo_write(self, ident: Identity, path: str, snapshot: dict) -> None:
        """PUT the object's own just-read body back to it (a no-op write), then
        verify and restore. Never sends a value the server did not return."""
        url = self.base_url + path
        if self.delay_s:
            time.sleep(self.delay_s)
        try:
            r = requests.put(url, json=snapshot, headers=ident.auth_header(),
                             cookies=ident.cookies or None, timeout=self.timeout_s)
        except requests.RequestException as e:
            self._log(f"probe PUT {path} failed: {e}")
            return
        self.writes_sent += 1
        try:
            resp = r.json()
        except ValueError:
            resp = r.text
        self.flows.append(Flow(method="PUT", url=url, status=r.status_code,
                               request_body=dict(snapshot), response_body=resp,
                               request_headers=self._masked_headers(ident)))
        self._log(f"probe PUT {path} -> {r.status_code} (echo-write, as {ident.name})")
        self._restore_if_changed(ident, path, snapshot)

    def _restore_if_changed(self, ident: Identity, path: str,
                            snapshot: dict) -> None:
        """Re-read the object; if any field we echoed differs, PUT the snapshot
        back once. Safety-critical, so not gated by the write budget."""
        url = self.base_url + path
        if self.delay_s:
            time.sleep(self.delay_s)
        try:
            now = requests.get(url, headers=ident.auth_header(),
                               cookies=ident.cookies or None,
                               timeout=self.timeout_s).json()
        except (requests.RequestException, ValueError):
            return
        if not isinstance(now, dict):
            return
        if not any(k in now and now.get(k) != v for k, v in snapshot.items()):
            return                              # unchanged — echo was a no-op
        if self.delay_s:
            time.sleep(self.delay_s)
        try:
            requests.put(url, json=snapshot, headers=ident.auth_header(),
                         cookies=ident.cookies or None, timeout=self.timeout_s)
            self.restores += 1
            self._log(f"probe restored {path} to its pre-probe state")
        except requests.RequestException as e:
            self._log(f"probe RESTORE {path} FAILED: {e} -- data may be mutated")


def _login_flows(identities: list[Identity], mgr: IdentityManager) -> list[Flow]:
    """Re-cast each identity's login exchange as a Flow so normalize() sees the
    auth endpoint and its token-bearing response (feeds the workflow graph)."""
    url = mgr.base_url + mgr.auth_cfg["login_path"]
    flows = []
    for ident in identities:
        resp = ident.extra.get("login_response")
        if resp is not None:
            flows.append(Flow(method=mgr.auth_cfg.get("method", "POST"), url=url,
                              status=200, request_body={"email": ident.email},
                              response_body=resp))
    return flows


def _seed_paths(identities: list[Identity], mgr: IdentityManager,
                extra_seeds: Iterable[str]) -> list[str]:
    seeds: list[str] = []
    # The site root, always. On a JSON API it usually 404s harmlessly; on a
    # server-rendered (Laravel/PHP/Rails) app it IS the attack-surface entry
    # point — the authenticated homepage links out to products, orders, cart and
    # profile, whose `/collection/{id}` detail pages are exactly the BOLA surface
    # the crawler follows. Without it a cookie-session target has no crawl root,
    # because its login response is HTML that `r.json()` drops (no JSON fields to
    # harvest), so the crawl would otherwise start empty.
    seeds.append("/")
    # Paths/links the login responses themselves reveal (JSON fields or, for a
    # server-rendered login, the HTML the landing page links to).
    login_path = mgr.auth_cfg.get("login_path", "/")
    for ident in identities:
        resp = ident.extra.get("login_response")
        if resp is None:
            continue
        if isinstance(resp, str):
            seeds += sorted(_harvest_html(resp, mgr.base_url, login_path))
        else:
            seeds += sorted(_harvest_paths(resp, mgr.base_url))
    # A whoami path (if configured) is a reliable self-resource seed.
    whoami = (mgr.whoami_cfg or {}).get("path")
    if whoami:
        seeds.append(whoami)
    seeds += [s for s in extra_seeds if s]
    return list(dict.fromkeys(seeds))


def active_probe(profile, identities: IdentityManager, *,
                 max_requests: int = 40, max_depth: int = 3,
                 delay_ms: int = 50, timeout_s: int = 15,
                 seed_paths: Optional[Iterable[str]] = None,
                 allow_writes: bool = False, max_writes: int = 0,
                 logger=None) -> list[Flow]:
    """Discover a surface from already-logged-in identities. Returns Flows for
    `normalize()`. Empty when nothing self-describing was found (opaque API) —
    the caller still has the hint-bootstrapped surface to fall back on.

    With `allow_writes`, a controlled, reversible echo-write pass (capped by
    `max_writes`) additionally discovers which object endpoints accept writes."""
    idents = [i for i in identities.identities.values()
              if i.is_authed() or i.user_id is not None]
    if not idents:
        if logger:
            logger.debug("active_probe: no logged-in identities; skipped")
        return []

    login = _login_flows(idents, identities)
    seeds = _seed_paths(idents, identities, seed_paths or [])
    probe = _Probe(profile.base_url, max_requests, max_depth, delay_ms,
                   timeout_s, logger=logger,
                   allow_writes=allow_writes, max_writes=max_writes)
    if seeds:
        probe.crawl(idents, seeds)
        probe.write_probe(idents)
    flows = login + probe.flows
    if logger:
        refs = sum(1 for f in probe.flows if templatize(f.path)[1])
        wmsg = (f", {probe.writes_sent} controlled write(s), "
                f"{probe.restores} restored" if allow_writes else "")
        logger.info(f"active probe: {probe.sent} requests, "
                    f"{len(probe.flows)} flows, {refs} object-ref hits"
                    f"{wmsg} (budget {max_requests} req"
                    f"{f'/{max_writes} write' if allow_writes else ''}, "
                    f"depth {max_depth})")
    return flows
