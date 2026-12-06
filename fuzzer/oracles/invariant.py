"""Invariant oracle — for parameter/logic flaws.

Flag: a plan that set a field to a value violating its invariant (e.g.
quantity < 1) completed without the server rejecting it.
Verify (re-run, deterministic): replay the plan and confirm the server ACCEPTED
the invariant-violating value (2xx on the mutating step, and on the observed
final step if any). A 4xx rejection demotes to false positive.

Many PHP apps reject bad input with HTTP 200 and an error text. A profile can
declare `hints.flows.reject_markers` (a list of regexes); a mutating-step
response whose body matches one of them counts as a rejection even on 2xx.
"""
from __future__ import annotations

import json
import re
from urllib.parse import parse_qs, urlsplit

from ..identities import dotted_get
from ..models import Finding, Hypothesis, Observation
from .base import OraclePair, VerifyContext


class InvariantOracle:
    name = "invariant"

    def flag(self, pairs: list[OraclePair]) -> list[Finding]:
        findings = []
        for hyp, obs in pairs:
            if hyp.vuln_class != "logic_param":
                continue
            mut = self._mutating_obs(hyp, obs)
            if mut and 200 <= mut.response.status < 300:
                findings.append(Finding(
                    hypothesis_id=hyp.id, vuln_class="logic_param",
                    status="flagged", oracle=self.name,
                    evidence={"request": _req(mut), "response": _resp(mut)},
                    detail=f"server accepted {hyp.mutation.get('field')}="
                           f"{hyp.mutation.get('value')} (status {mut.response.status})",
                ))
        return findings

    def verify(self, finding: Finding, hyp: Hypothesis,
               observations: list[Observation], ctx: VerifyContext) -> Finding:
        plan = ctx.engine._plan_for(hyp)          # mutation already applied
        replay = ctx.engine._execute_plan(plan, {}, hyp)
        field = hyp.mutation.get("field")
        value = hyp.mutation.get("value")
        inv = hyp.mutation.get("invariant", {})

        violates = _violates(value, inv)
        mut = self._mutating_obs(hyp, replay)
        accepted = bool(mut and 200 <= mut.response.status < 300)
        rejected_by = _reject_marker(mut, ctx.profile) if accepted else None
        if rejected_by:
            accepted = False
        observe = next((o for o in replay if o.note == "observe"), replay[-1] if replay else None)
        final_ok = bool(observe and 200 <= observe.response.status < 300)

        finding.evidence = {
            "mutating_request": _req(mut) if mut else None,
            "mutating_response": _resp(mut) if mut else None,
            "final_response": _resp(observe) if observe else None,
        }
        if violates and accepted and final_ok:
            finding.status = "confirmed"
            ep = mut.request.method + " " + (mut.request.url if mut else "") \
                if mut else hyp.mutation.get("path", "")
            finding.locus = {"endpoint": ep, "param": field, "value": value}
            finding.detail = (f"invariant '{field} {inv.get('op','>=')} "
                              f"{inv.get('value')}' broken: server accepted "
                              f"{field}={value} and completed the flow")
            finding.repro_steps = [
                f"{a.get('method','GET')} {a.get('path')}" for a in plan
            ]
        else:
            finding.status = "false_positive"
            finding.detail = (f"violates={violates} accepted={accepted} "
                              f"final_ok={final_ok}")
            if rejected_by:
                finding.detail += (f" (2xx body matched reject marker "
                                   f"{rejected_by!r})")
        return finding

    @staticmethod
    def _mutating_obs(hyp: Hypothesis, obs: list[Observation]):
        field = hyp.mutation.get("field")
        value = hyp.mutation.get("value")
        # Last match wins, not first: an earlier setup step (e.g. a reset that
        # legitimately clears a row to the same value a fallback candidate
        # probes, like quantity=0) can coincidentally carry the same
        # field/value pair the mutated step does. The step the mutation
        # actually targets is the one nearest the flow's observe/checkout end.
        match = None
        for o in obs:
            b = o.request.body
            if isinstance(b, dict) and dotted_get(b, field) == value:
                match = o
            elif str(value) in parse_qs(urlsplit(o.request.url).query).get(field, []):
                match = o
        if match is not None:
            return match
        return next((o for o in obs if o.note == "observe"), obs[-1] if obs else None)


def _reject_marker(obs, profile) -> str | None:
    """Return the first profile `reject_markers` regex that the response body
    matches, else None. Lets apps that answer errors with HTTP 200 be judged
    on the body instead of the status code."""
    if obs is None or profile is None:
        return None
    hints = getattr(profile, "hints", None) or {}
    markers = (hints.get("flows") or {}).get("reject_markers") or []
    if not markers:
        return None
    body = obs.response.body
    text = body if isinstance(body, str) else json.dumps(body, ensure_ascii=False)
    for pat in markers:
        if re.search(pat, text or "", re.IGNORECASE):
            return pat
    return None


def _violates(value, inv: dict) -> bool:
    if not inv or value is None:
        return value is not None and isinstance(value, (int, float)) and value < 1
    op, threshold = inv.get("op", ">="), inv.get("value", 1)
    try:
        if op == ">=":
            return not (value >= threshold)
        if op == ">":
            return not (value > threshold)
        if op == "<=":
            return not (value <= threshold)
    except TypeError:
        return False
    return False


def _req(o: Observation) -> dict:
    return {"method": o.request.method, "url": o.request.url,
            "identity": o.request.identity, "body": o.request.body}


def _resp(o: Observation) -> dict:
    return {"status": o.response.status, "size": o.response.size,
            "body": o.response.body}
