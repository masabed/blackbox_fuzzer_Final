"""Write-IDOR oracle — attacker modifies a victim-owned object.

Read-IDOR (differential) proves attacker *sees* the victim's data. This proves
the stronger write side: the attacker *changes* it. Confirmation is a live
read-write-read against the real target, so nothing is reported on a guess.

Two ways the object being written is addressed (`mutation["id_in"]`):
  - "path" (default): the id sits in a URL path placeholder, e.g.
    `/basket/{id}` -> `/basket/<owner's id>`.
  - "body": the id sits inside the JSON request body at a dotted path, e.g.
    `POST /carts/generate` with `{"user": {"id": <owner's id>}, ...}`. This
    covers write endpoints that trust a client-supplied owner id in the body
    instead of the URL — the same class of bug, just addressed differently.
    Requires `id_field` (dotted path to the id inside the body) and
    `body_template` (the rest of the body the endpoint needs) from the
    hypothesis; `write_field`/`read_field` (dotted paths) say which field to
    tamper with and where to look for it in the read-back response.
    Server-rendered apps are covered too: `body_format: form` sends the body
    form-urlencoded, `read_field` may be an extraction spec such as
    `html_input:address` or `regex:...` (the engine's value-propagation
    vocabulary) instead of a JSON dotted path, and `read_path` may contain
    `{id}`, replaced with the owner's object id.

Verify (deterministic, re-run):
  1. As the OWNER (victim): GET the object -> baseline. Pick a mutable scalar
     field (profile/LLM hint first, else auto-pick from the live body) and a
     sentinel new value that differs from the baseline.
  2. As the ATTACKER: write to the SAME object (by path or by body id field)
     with {field: sentinel}.
  3. As the OWNER: GET again -> confirm the field now equals the sentinel.
Confirmed only if the value actually changed to the attacker's sentinel on the
victim's object. No restore is performed (by request): the mutation is left in
place as reproduction evidence.
"""
from __future__ import annotations

import copy
from typing import Any, Optional

from ..identities import dotted_get, dotted_set
from ..models import Finding, Hypothesis, Observation
from .base import OraclePair, VerifyContext

# Keys that identify or timestamp an object — never the field to tamper with.
_SKIP = {"id", "_id", "uuid", "created_at", "createdat", "updated_at",
         "updatedat", "user_id", "userid", "buyer_id", "buyerid",
         "seller_id", "sellerid", "owner_id", "ownerid", "email"}
# Field names worth preferring — a changed total/price reads as clear impact.
_PREFER = ("total", "price", "amount", "balance", "cost", "subtotal",
           "qty", "quantity")


class WriteIdorOracle:
    name = "write_idor"

    def flag(self, pairs: list[OraclePair]) -> list[Finding]:
        # No cheap read-only signal distinguishes a writable-by-others object
        # from a safe one, so every write_idor hypothesis becomes a candidate;
        # verify() does the real read-write-read confirmation with live requests.
        findings = []
        for hyp, obs in pairs:
            if hyp.vuln_class != "write_idor":
                continue
            probe = next((o for o in obs if o.note == "observe"),
                         obs[-1] if obs else None)
            ev = {"request": _req(probe), "response": _resp(probe)} if probe else {}
            findings.append(Finding(
                hypothesis_id=hyp.id, vuln_class="write_idor", status="flagged",
                oracle=self.name, evidence=ev,
                detail=f"write-IDOR candidate: {hyp.mutation.get('endpoint')}",
            ))
        return findings

    def verify(self, finding: Finding, hyp: Hypothesis,
               observations: list[Observation], ctx: VerifyContext) -> Finding:
        m = hyp.mutation
        attacker = ctx.identities.get(m.get("run_as", "attacker"))
        owner = ctx.identities.get(m.get("owner", m.get("id_source", "victim")))
        if not attacker or not owner:
            return _demote(finding, "missing identities for write-IDOR check")

        method = m.get("method", "PUT")
        if m.get("id_in") == "body":
            return self._verify_body_id(finding, m, attacker, owner, method, ctx, hyp)

        read_path, write_path = _resolve_paths(m, owner)
        if write_path is None:
            return _demote(finding, "could not resolve object id for write")

        # 1) baseline as owner
        base = ctx.engine.send(owner, "GET", read_path, hypothesis_id=hyp.id)
        base_body = base.response.body
        if not (base.response.status == 200 and base_body):
            return _demote(finding,
                           f"owner baseline not readable at {read_path} "
                           f"(status={base.response.status})")

        field, new_val, old_val = _choose_mutation(base_body, m.get("write_field"))
        if field is None:
            return _demote(finding, "no mutable scalar field found in object")

        # 2) attacker writes the victim's object
        write = ctx.engine.send(attacker, method, write_path,
                                body={field: new_val}, hypothesis_id=hyp.id)
        # 3) read back as owner — did the attacker's value land?
        after = ctx.engine.send(owner, "GET", read_path, hypothesis_id=hyp.id)
        got = _field_value(after.response.body, field)

        finding.evidence = {
            "owner_baseline": _resp(base),
            "attacker_write_request": _req(write),
            "attacker_write_response": _resp(write),
            "owner_readback_response": _resp(after),
        }
        changed = _eq(got, new_val) and not _eq(got, old_val)
        if changed:
            finding.status = "confirmed"
            finding.locus = {"endpoint": f"{method} {m['path']}",
                             "param": field, "value": new_val}
            finding.detail = (f"attacker ({attacker.name}) changed {owner.name}'s "
                              f"'{field}' {old_val!r} -> {new_val!r} at {write_path}")
            finding.repro_steps = [
                f"As {owner.name}: GET {read_path} -> '{field}' = {old_val!r}",
                f"As {attacker.name}: {method} {write_path} "
                f"body={{'{field}': {new_val!r}}} (not the owner)",
                f"As {owner.name}: GET {read_path} -> '{field}' = {got!r} "
                f"= write-IDOR (attacker modified another user's object)",
            ]
        else:
            finding.status = "false_positive"
            finding.detail = (f"write did not land: '{field}' stayed {got!r} "
                              f"(wanted {new_val!r}); attacker write status "
                              f"{write.response.status}")
        return finding

    def _verify_body_id(self, finding: Finding, m: dict, attacker, owner,
                        method: str, ctx: VerifyContext, hyp: Hypothesis) -> Finding:
        """id_in == 'body': the object-owner id is a request-body field (JSON or form), not a
        URL path segment (e.g. `POST /carts/generate` body `{"user":{"id":..}}`).
        Needs `id_field` + `body_template` (+ `write_field`/`read_field`) from
        the hypothesis — auto-discovery only works for the flat path case."""
        write_path = m["path"]
        read_path = m.get("read_path") or write_path
        form = m.get("body_format") == "form"
        id_field = m.get("id_field")
        write_field = m.get("write_field")
        if not id_field or not write_field:
            return _demote(finding, "id_in=body requires id_field and write_field hints")

        oid = m.get("object_id")
        if oid is None:
            oid = owner.user_id
        if oid is None:
            return _demote(finding, "could not resolve object id for body-field write")
        read_path = read_path.replace("{id}", str(oid))

        # 1) baseline as owner
        base = ctx.engine.send(owner, "GET", read_path, hypothesis_id=hyp.id)
        base_body = base.response.body
        if not (base.response.status == 200 and base_body is not None):
            return _demote(finding,
                           f"owner baseline not readable at {read_path} "
                           f"(status={base.response.status})")
        read_field = m.get("read_field", write_field)
        base_val = _read_value(ctx, base, read_field)

        body = copy.deepcopy(m.get("body_template") or {})
        dotted_set(body, id_field, oid)
        old_val = dotted_get(body, write_field)
        new_val = _sentinel_value(old_val)
        if new_val is None:
            return _demote(finding, "no mutable scalar field found in body_template")
        # The sentinel must differ from the owner's LIVE value, not just the
        # template's: state is never restored, so an earlier run's sentinel may
        # already be sitting on the victim's object and would read as "no change".
        if base_val is not None and _eq(new_val, base_val):
            new_val = (f"{old_val}-idorfuzz-b" if isinstance(old_val, str)
                       else _sentinel_value(base_val))
        dotted_set(body, write_field, new_val)

        # 2) attacker writes the victim's object via the body-embedded id
        write = ctx.engine.send(attacker, method, write_path, body=body,
                                hypothesis_id=hyp.id, form=form)
        # 3) read back as owner — did the attacker's value land?
        after = ctx.engine.send(owner, "GET", read_path, hypothesis_id=hyp.id)
        got = _read_value(ctx, after, read_field)

        finding.evidence = {
            "owner_baseline": _resp(base),
            "attacker_write_request": _req(write),
            "attacker_write_response": _resp(write),
            "owner_readback_response": _resp(after),
        }
        # set semantics: field now equals the sentinel. add semantics: the
        # server treats the field as a delta, so the owner's live value moved
        # by exactly the sentinel. Both are compared to the owner's live
        # baseline, never to the template value.
        ref = base_val if base_val is not None else old_val
        set_hit = _eq(got, new_val) and not _eq(got, ref)
        add_hit = (base_val is not None and _is_num(got) and _is_num(base_val)
                   and _is_num(new_val) and _eq(got - base_val, new_val))
        changed = set_hit or add_hit
        if changed:
            finding.status = "confirmed"
            finding.locus = {"endpoint": f"{method} {m['path']}",
                             "param": write_field, "value": new_val}
            finding.detail = (f"attacker ({attacker.name}) changed {owner.name}'s "
                              f"'{read_field}' {ref!r} -> {got!r} (sent {new_val!r}, "
                              f"{'added' if add_hit and not set_hit else 'set'}) at "
                              f"{write_path} via body field '{id_field}'={oid!r}")
            finding.repro_steps = [
                f"As {owner.name}: GET {read_path} -> '{read_field}' = {ref!r}",
                f"As {attacker.name}: {method} {write_path} with "
                f"body['{id_field}']={oid!r} (not the attacker's own id) and "
                f"'{write_field}'={new_val!r}",
                f"As {owner.name}: GET {read_path} -> '{read_field}' = {got!r} "
                f"= write-IDOR (attacker modified another user's object via a "
                f"request body field)",
            ]
        else:
            finding.status = "false_positive"
            finding.detail = (f"write did not land: '{read_field}' stayed {got!r} "
                              f"(wanted {new_val!r}); attacker write status "
                              f"{write.response.status}")
        return finding


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _resolve_paths(m: dict, owner) -> tuple[str, Optional[str]]:
    """Return (read_path, write_path). The object id is the explicit hint
    `object_id` when given (e.g. a product id), else the owner's user id — the
    same substitution the read-IDOR path proved works."""
    raw = m["path"]
    # Some apps write and read an object through different URLs (e.g. a
    # POST-only `/update/{id}` and a GET `/edit/{id}`); an explicit `read_path`
    # hint names the read-back URL, otherwise the write URL doubles as it.
    raw_read = m.get("read_path") or raw
    if "{id}" not in raw and "{id}" not in raw_read:
        return raw_read, raw
    oid = m.get("object_id")
    if oid is None:
        oid = owner.user_id
    if oid is None:
        return raw_read, None
    return raw_read.replace("{id}", str(oid)), raw.replace("{id}", str(oid))


_EXTRACT_KINDS = ("json", "html_input", "regex", "meta", "header")


def _read_value(ctx: VerifyContext, obs: Observation, spec: str) -> Any:
    """Read the written field back out of a response. `spec` is a JSON dotted
    path (default) or an engine extraction spec like `html_input:address`
    for server-rendered pages that have no JSON to walk."""
    if spec.partition(":")[0] in _EXTRACT_KINDS and ":" in spec:
        return ctx.engine._extract_value(obs, spec)
    return dotted_get(obs.response.body, spec)


def _unwrap(body: Any) -> Any:
    if isinstance(body, dict) and isinstance(body.get("data"), dict):
        return body["data"]
    return body


def _field_value(body: Any, field: str) -> Any:
    d = _unwrap(body)
    return d.get(field) if isinstance(d, dict) else None


def _sentinel_value(old: Any) -> Any:
    """A new value that differs from `old` so a read-back is unambiguous."""
    if isinstance(old, bool):
        return not old
    if isinstance(old, (int, float)):
        return 1 if old != 1 else 2              # e.g. total/price -> 1
    if isinstance(old, str):
        return (old + "-idorfuzz") if old is not None else "idorfuzz"
    return None


def _choose_mutation(body: Any, hinted: Optional[str]):
    """Pick (field, new_value, old_value). Prefer the hint, then a numeric
    'money'-ish field, then any numeric, then bool, then string. The sentinel
    always differs from the current value so the read-back is unambiguous."""
    d = _unwrap(body)
    if not isinstance(d, dict):
        return None, None, None

    if hinted and hinted in d and _sentinel_value(d[hinted]) is not None:
        return hinted, _sentinel_value(d[hinted]), d[hinted]

    candidates = [(k, v) for k, v in d.items()
                  if k.lower() not in _SKIP
                  and isinstance(v, (int, float, bool, str))]
    lower = {k.lower(): (k, v) for k, v in candidates}
    # numeric preferred names, in _PREFER priority order (total/price before qty)
    for name in _PREFER:
        if name in lower:
            k, v = lower[name]
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                return k, _sentinel_value(v), v
    for k, v in candidates:                       # any numeric
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            return k, _sentinel_value(v), v
    for k, v in candidates:                       # bool
        if isinstance(v, bool):
            return k, _sentinel_value(v), v
    for k, v in candidates:                       # string
        if isinstance(v, str):
            return k, _sentinel_value(v), v
    return None, None, None


def _is_num(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _eq(a: Any, b: Any) -> bool:
    if isinstance(a, bool) or isinstance(b, bool):
        return a is b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return float(a) == float(b)
    return a == b


def _req(o: Observation) -> dict:
    return {"method": o.request.method, "url": o.request.url,
            "identity": o.request.identity, "body": o.request.body}


def _resp(o: Observation) -> dict:
    return {"status": o.response.status, "size": o.response.size,
            "body": o.response.body}


def _demote(f: Finding, why: str) -> Finding:
    f.status = "false_positive"
    f.detail = why
    return f
