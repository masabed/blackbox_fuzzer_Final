"""Phase 3 — deterministic executor + budget-bounded LLM feedback loop.

The engine is the deterministic heart (§2 principle 1). It:
  * sends multi-identity HTTP requests with a polite throttle (no flooding),
  * interprets a hypothesis's action plan with variable resolution + mutation,
  * computes cheap signals (status/size/latency/diff) that GATE the LLM,
  * runs a bounded LLM feedback loop (point #3) to steer the next mutation.

Variable syntax inside paths/bodies:
  ${ident.attr}   e.g. ${attacker.user_id}, ${victim.token}, ${attacker.email}
  ${var}          a value extracted by an earlier step
  ${rand}         a seeded random token (reproducible)
  {id}            (BOLA) the object id resolved from mutation.id_source
"""
from __future__ import annotations

import copy
import random
import re
import time
from typing import Any, Optional
from urllib.parse import unquote, urlsplit, urlunsplit, parse_qsl, urlencode

import requests

from .identities import IdentityManager, dotted_get, dotted_set
from .llm.client import LLMClient
from .models import (Hypothesis, Identity, Observation, RequestRecord,
                     ResponseRecord, now_ms, to_jsonable)

_VAR = re.compile(r"\$\{([^}]+)\}")


class Engine:
    def __init__(self, identities: IdentityManager, llm: LLMClient, *,
                 loop_budget: int = 5, request_delay_ms: int = 50,
                 timeout_s: int = 15, seed: int = 1337, logger=None):
        self.identities = identities
        self.llm = llm
        self.loop_budget = loop_budget
        self.request_delay_ms = request_delay_ms
        self.timeout_s = timeout_s
        self.logger = logger
        self.rng = random.Random(seed)
        self.base_url = identities.base_url
        self.session = requests.Session()

    # ----------------------------------------------------------------- send #
    def send(self, identity: Optional[Identity], method: str, path: str,
             body: Any = None, headers: Optional[dict] = None,
             hypothesis_id: str = "", form: bool = False) -> Observation:
        url = path if path.startswith("http") else self.base_url + path
        hdrs = dict(headers or {})
        cookies = None
        if identity:
            for key, value in (identity.extra.get("headers") or {}).items():
                hdrs.setdefault(key, value)
            hdrs.update(identity.auth_header())
            # Pass cookies per-request (overriding the shared jar for same-named
            # cookies) so attacker/victim sessions never cross-contaminate.
            cookies = identity.cookies or None
            # CSRF for cookie-session apps: Laravel/Django/Rails reject a
            # state-changing request without the session's token (HTTP 419/403).
            # The authenticated identity already carries the XSRF-TOKEN cookie
            # from login; echo it back as the header the framework validates
            # (Laravel decrypts X-XSRF-TOKEN and matches it to the session) —
            # exactly what axios/Angular do automatically. Only on writes, only
            # when the caller hasn't already set the header, so JSON/bearer APIs
            # are untouched.
            if method.upper() != "GET" and cookies:
                xsrf = cookies.get("XSRF-TOKEN")
                if xsrf and not any(k.lower() == "x-xsrf-token" for k in hdrs):
                    hdrs["X-XSRF-TOKEN"] = unquote(xsrf)
            # Header-style CSRF captured at login (hints.auth.csrf.header):
            # replay it on writes so token-per-session apps accept the request.
            ch = identity.extra.get("csrf_header")
            if (method.upper() != "GET" and ch and identity.extra.get("csrf_token")
                    and not any(k.lower() == ch.lower() for k in hdrs)):
                hdrs[ch] = identity.extra["csrf_token"]
        # Form-encoded (Laravel/PHP/Rails HTML apps) vs JSON (REST APIs). A
        # stateful business flow on a server-rendered app needs application/
        # x-www-form-urlencoded writes; a JSON API needs json=. `form` is set
        # per-action by the flow plan (or the profile's body_format).
        body_kw: dict[str, Any] = {}
        if body is not None:
            body_kw["data" if form else "json"] = body
        t0 = now_ms()
        try:
            # Identity isolation: when an identity carries its own session
            # cookies, THEY are authoritative for this request. The shared
            # self.session jar accumulates Set-Cookie from every prior
            # hypothesis, and a server that re-issues a same-named cookie (e.g.
            # PHP handing out an anonymous PHPSESSID on unauthenticated pages)
            # would otherwise leave TWO cookies of that name in the jar; merged
            # with the explicit ones the server receives duplicates and may pick
            # the wrong (anonymous) session, so a stateful cart reads empty.
            # Clearing the jar first makes the request send exactly the
            # identity's cookies — nothing the shared jar picked up elsewhere.
            if cookies:
                self.session.cookies.clear()
            resp = self.session.request(
                method.upper(), url,
                headers=hdrs, cookies=cookies, timeout=self.timeout_s,
                **body_kw)
            latency = now_ms() - t0
            parsed = _safe_json(resp)
            rr = ResponseRecord(status=resp.status_code,
                                headers=dict(resp.headers), body=parsed,
                                latency_ms=latency, size=len(resp.content or b""))
        except requests.RequestException as e:
            rr = ResponseRecord(status=0, body={"error": str(e)},
                                latency_ms=now_ms() - t0, size=0)
        req = RequestRecord(method=method.upper(), url=url, headers=hdrs,
                            body=body, identity=identity.name if identity else None)
        obs = Observation(hypothesis_id=hypothesis_id, request=req, response=rr,
                          signals=_signals(rr))
        time.sleep(self.request_delay_ms / 1000.0)
        if self.logger:
            self.logger.event("request", hypothesis_id=hypothesis_id,
                              method=method, url=url, status=rr.status,
                              size=rr.size)
        return obs

    # ------------------------------------------------------ run a hypothesis #
    def run_hypothesis(self, hyp: Hypothesis) -> list[Observation]:
        plan = self._plan_for(hyp)
        ctx: dict[str, Any] = {}
        observations = self._execute_plan(plan, ctx, hyp)

        # Feedback loop (LLM point #3) — only if the client is enabled AND the
        # cheap signals say it's worth reasoning about (principle 3).
        if getattr(self.llm, "enabled", False):
            observations += self._feedback_loop(hyp, observations)
        return observations

    def _plan_for(self, hyp: Hypothesis) -> list[dict]:
        m = hyp.mutation
        if m.get("type") == "cross_user_object_access":
            return [{
                "name": "cross_access",
                "method": m["method"],
                "path": m["path"],
                "identity": m.get("run_as", "attacker"),
                "id_from": m.get("id_source", "victim"),
                "observe": True,
            }]
        if m.get("type") == "cross_user_object_write":
            # Cheap probe only: can the attacker even GET the victim's object?
            # The real read-write-read confirmation lives in the write-IDOR
            # oracle's verify(). When the object id is explicit (not the user
            # id, e.g. a product id), bake it into the path.
            path, id_from = m["path"], m.get("id_source", "victim")
            if m.get("object_id") is not None and "{id}" in path:
                path = path.replace("{id}", str(m["object_id"]))
                id_from = None
            return [{
                "name": "cross_write_probe",
                "method": "GET",
                "path": path,
                "identity": m.get("run_as", "attacker"),
                "id_from": id_from,
                "observe": True,
            }]
        if m.get("type") == "stateful_flow":
            # A declared multi-step business flow (login->add->cart->adjust->
            # checkout). The honest run carries no `mutate`; a probe carries one
            # {step, field, value} tampering a single business parameter so the
            # oracle can diff it against the honest baseline.
            plan = copy.deepcopy(m.get("plan", []))
            mut = m.get("mutate")
            if mut:
                _apply_step_mutation(plan, mut)
            return plan
        # logic_param / mass_assignment carry an explicit plan; apply mutation.
        plan = copy.deepcopy(m.get("plan", []))
        if m.get("type") == "invariant_violation":
            _apply_field_mutation(plan, m["field"], m["value"])
        return plan

    def _execute_plan(self, plan: list[dict], ctx: dict,
                      hyp: Hypothesis) -> list[Observation]:
        out: list[Observation] = []
        for action in plan:
            ident = self.identities.get(action.get("identity", hyp.identity))
            path = self._resolve(action["path"], ctx, action, ident)
            body = self._resolve(action.get("body"), ctx, action, ident)
            obs = self.send(ident, action.get("method", "GET"), path, body,
                            hypothesis_id=hyp.id, form=bool(action.get("form")))
            if action.get("observe"):
                obs.note = "observe"
            # Value propagation: extract values this step reveals (a derived cart
            # rowId, a fresh CSRF _token, an order id) for later steps to inject
            # via ${var}. Specs may target JSON *or* HTML/headers — see
            # _extract_value — which is what lets the flow reach write-only,
            # server-computed surfaces a GET crawler never sees.
            for var, spec in (action.get("extract") or {}).items():
                val = self._extract_value(obs, spec)
                if val is not None:
                    ctx[var] = val
            out.append(obs)
        return out

    # --------------------------------------------------- value extraction #
    def _extract_value(self, obs: Observation, spec: str) -> Any:
        """Pull a value out of a response for a later step to inject.

        `spec` is `<method>:<arg>`; a bare spec defaults to a JSON dotted path
        (back-compatible). Methods mirror the value-propagation vocabulary
        server-rendered apps need:
          json:data.0.id        dotted path into a parsed JSON body
          html_input:_token     value="" of <input name="_token">
          meta:csrf-token       content="" of <meta name="csrf-token">
          regex:data-id="(..)"  first capture group over the raw text body
          header:Location       a response header
        """
        body = obs.response.body
        kind, sep, arg = spec.partition(":")
        if not sep:
            kind, arg = "json", spec
        if kind == "json":
            return dotted_get(body, arg)
        if kind == "header":
            for k, v in (obs.response.headers or {}).items():
                if k.lower() == arg.lower():
                    return v
            return None
        text = body if isinstance(body, str) else None
        if text is None:
            return None
        if kind == "regex":
            m = re.search(arg, text, re.S)
            if not m:
                return None
            return m.group(1) if m.groups() else m.group(0)
        if kind == "html_input":
            pat = re.escape(arg)
            m = (re.search(r'<input[^>]*\bname=["\']%s["\'][^>]*\bvalue=["\']([^"\']*)["\']' % pat, text, re.I)
                 or re.search(r'<input[^>]*\bvalue=["\']([^"\']*)["\'][^>]*\bname=["\']%s["\']' % pat, text, re.I))
            return m.group(1) if m else None
        if kind == "meta":
            pat = re.escape(arg)
            m = (re.search(r'<meta[^>]*\bname=["\']%s["\'][^>]*\bcontent=["\']([^"\']*)["\']' % pat, text, re.I)
                 or re.search(r'<meta[^>]*\bcontent=["\']([^"\']*)["\'][^>]*\bname=["\']%s["\']' % pat, text, re.I))
            return m.group(1) if m else None
        return None

    # ----------------------------------------------------- variable resolve #
    def _resolve(self, value: Any, ctx: dict, action: dict,
                 ident: Optional[Identity]) -> Any:
        if isinstance(value, str):
            # BOLA: {id} resolved from the id_from identity's object id.
            if "{id}" in value and action.get("id_from"):
                src = self.identities.get(action["id_from"])
                oid = (src.user_id if src else None)
                value = value.replace("{id}", str(oid))
            def repl(match: "re.Match") -> str:
                expr = match.group(1)
                return str(self._resolve_var(expr, ctx))
            return _VAR.sub(repl, value)
        if isinstance(value, dict):
            return {k: self._resolve(v, ctx, action, ident) for k, v in value.items()}
        if isinstance(value, list):
            return [self._resolve(v, ctx, action, ident) for v in value]
        return value

    def _resolve_var(self, expr: str, ctx: dict) -> Any:
        if expr == "rand":
            return self.rng.randrange(10_000, 99_999)
        if "." in expr:
            who, _, attr = expr.partition(".")
            ident = self.identities.get(who)
            if ident:
                if hasattr(ident, attr) and getattr(ident, attr) is not None:
                    return getattr(ident, attr)
                if attr in ident.extra:
                    return ident.extra[attr]
            return expr
        return ctx.get(expr, expr)

    # -------------------------------------------------------- feedback loop #
    def _feedback_loop(self, hyp: Hypothesis,
                       observations: list[Observation]) -> list[Observation]:
        extra: list[Observation] = []
        last = observations[-1] if observations else None
        if last is None:
            return extra
        for i in range(self.loop_budget):
            # Cheap gate: stop early if a plan already clearly succeeded.
            if _looks_successful(hyp, observations + extra):
                break
            proposal = self._ask_llm_next(hyp, (observations + extra)[-1], i)
            if not proposal or proposal.get("stop"):
                break
            new_plan = self._apply_proposal(hyp, proposal)
            if not new_plan:
                break
            ctx: dict[str, Any] = {}
            extra += self._execute_plan(new_plan, ctx, hyp)
        return extra

    def _ask_llm_next(self, hyp: Hypothesis, last: Observation,
                      iteration: int) -> dict:
        system = ("You steer a black-box logic fuzzer. Given the goal and the "
                  "last response, decide if it is anomalous and propose the NEXT "
                  "mutation to try. Respond with JSON.")
        schema = {
            "type": "object",
            "properties": {
                "anomaly": {"type": "boolean"},
                "reason": {"type": "string"},
                "next_value": {},          # logic_param: new field value
                "next_field": {"type": "object"},   # mass_assignment: {name,value}
                "stop": {"type": "boolean"},
            },
        }
        user = (
            f"Goal: {hyp.description}\nVuln class: {hyp.vuln_class}\n"
            f"Last request: {last.request.method} {last.request.url}\n"
            f"Last request body: {to_jsonable(last.request.body)}\n"
            f"Response status: {last.response.status}\n"
            f"Response body (truncated): {str(to_jsonable(last.response.body))[:600]}\n"
            f"Iteration {iteration + 1}/{self.loop_budget}. "
            "If this is not a success, propose a different value/field. "
            "Set stop=true if no further mutation is promising."
        )
        try:
            out = self.llm.complete(system, user, temperature=0.1, json_schema=schema)
            if self.logger:
                self.logger.log_llm(f"phase3-feedback-{hyp.id}-{iteration+1}",
                                    system, user, to_jsonable(out))
            return out if isinstance(out, dict) else {}
        except Exception as e:
            if self.logger:
                self.logger.warning(f"feedback LLM failed ({e}); stopping loop")
            return {"stop": True}

    def _apply_proposal(self, hyp: Hypothesis, proposal: dict) -> list[dict]:
        m = hyp.mutation
        if m.get("type") == "invariant_violation" and "next_value" in proposal \
                and isinstance(proposal["next_value"], (int, float)):
            plan = copy.deepcopy(m["plan"])
            _apply_field_mutation(plan, m["field"], proposal["next_value"])
            return plan
        if m.get("type") == "mass_assignment" and proposal.get("next_field"):
            fld = proposal["next_field"]
            if fld.get("name"):
                base = copy.deepcopy(m["plan"][0])
                body = dict(base.get("body") or {})
                body[fld["name"]] = fld.get("value", True)
                base["body"] = body
                base["observe"] = True
                return [base]
        return []


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
_TEXT_BODY_CAP = 200_000


def _safe_json(resp: "requests.Response") -> Any:
    try:
        return resp.json()
    except ValueError:
        # Keep enough of a non-JSON body (e.g. HTML) for value extraction:
        # derived values such as md5 cart rowIds or fresh CSRF tokens often
        # appear well past the first 2 KB. Cap generously to bound log size.
        text = resp.text
        return text[:_TEXT_BODY_CAP] if text else None


def _signals(rr: ResponseRecord) -> dict:
    return {"status": rr.status, "size": rr.size,
            "latency": round(rr.latency_ms, 1)}


def _apply_step_mutation(plan: list[dict], mut: dict) -> None:
    """Tamper one business parameter in one named step of a stateful flow.

    Adds the field if absent, so this covers both logic-parameter tampering
    (overwrite an existing field) and mass-assignment (inject an unexpected
    one, e.g. a client-supplied stock ceiling). `field` may be a dotted path
    (e.g. 'products.0.quantity') to reach a value nested inside a list, for
    APIs whose write body wraps the mutable field in an array of line items.
    """
    step, field, value = mut.get("step"), mut.get("field"), mut.get("value")
    for action in plan:
        if action.get("name") == step:
            if action.get("mutable_in") == "query":
                _set_query_field(action, field, value)
                return
            body = copy.deepcopy(action.get("body") or {})
            dotted_set(body, field, value)
            action["body"] = body
            return


def _apply_field_mutation(plan: list[dict], field: str, value: Any) -> None:
    # The body-contains-field fallback only makes sense for a flat field name:
    # for a dotted path (nested-list target) it would match the top-level key
    # on ANY step whose body happens to carry that key (e.g. another step's
    # unrelated "products" list), mutating a step that was never meant to be
    # tampered. Dotted paths must be targeted explicitly via mutable_field.
    flat = "." not in field
    for action in plan:
        if action.get("mutable_field") == field or \
                (flat and isinstance(action.get("body"), dict) and field in action["body"]):
            if action.get("mutable_in") == "query":
                _set_query_field(action, field, value)
                continue
            action.setdefault("body", {})
            dotted_set(action["body"], field, value)


def _set_query_field(action: dict, field: str, value: Any) -> None:
    """Replace a declared mutable query parameter while retaining the route."""
    parts = urlsplit(action["path"])
    query = dict(parse_qsl(parts.query, keep_blank_values=True))
    query[field] = str(value)
    action["path"] = urlunsplit((parts.scheme, parts.netloc, parts.path,
                                  urlencode(query), parts.fragment))


def _looks_successful(hyp: Hypothesis, observations: list[Observation]) -> bool:
    """Cheap deterministic success heuristic to stop the loop early.

    This is NOT the oracle — it only avoids spending LLM budget once a plan has
    plainly worked. The oracle still re-confirms every finding (§2 principle 2).
    """
    obs = [o for o in observations if o.note == "observe"] or observations
    last = obs[-1]
    if hyp.vuln_class in ("bola", "write_idor"):
        return last.response.status == 200 and bool(last.response.body)
    if hyp.vuln_class == "mass_assignment":
        chk = hyp.mutation.get("privilege_check", {})
        field, want = chk.get("field"), chk.get("equals")
        data = last.response.body
        got = dotted_get(data, f"data.{field}") if isinstance(data, dict) else None
        if got is None and isinstance(data, dict):
            got = data.get(field)
        return got == want
    if hyp.vuln_class == "logic_param":
        return last.response.status in (200, 201)
    return False
