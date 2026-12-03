"""Differential oracle — for BOLA/IDOR.

Flag: attacker's cross-user request returned 200 with a non-empty body.
Verify (re-run, deterministic): fetch the SAME object (a) as the attacker and
(b) as the owner. Confirm only if the attacker receives the owner's data — i.e.
both succeed and the bodies match on an identifying core. This distinguishes a
real BOLA from an endpoint that merely returns 200 for everyone.
"""
from __future__ import annotations

from ..models import Finding, Hypothesis, Observation
from .base import OraclePair, VerifyContext


class DifferentialOracle:
    name = "differential"

    def flag(self, pairs: list[OraclePair]) -> list[Finding]:
        findings = []
        for hyp, obs in pairs:
            if hyp.vuln_class != "bola":
                continue
            target = next((o for o in obs if o.note == "observe"), obs[-1] if obs else None)
            if target and target.response.status == 200 and target.response.body:
                findings.append(Finding(
                    hypothesis_id=hyp.id, vuln_class="bola", status="flagged",
                    oracle=self.name,
                    evidence={"request": _req(target), "response": _resp(target)},
                    detail=f"attacker got 200 at {target.request.url}",
                ))
        return findings

    def verify(self, finding: Finding, hyp: Hypothesis,
               observations: list[Observation], ctx: VerifyContext) -> Finding:
        m = hyp.mutation
        attacker = ctx.identities.get(m.get("run_as", "attacker"))
        owner = ctx.identities.get(m.get("owner", m.get("id_source", "victim")))
        if not attacker or not owner or owner.user_id is None:
            return _demote(finding, "missing identities for differential check")

        if "{id}" not in m["path"]:
            # Nothing in the request varies with the owner, so attacker and
            # owner fetch the identical URL. Equal bodies then only show the
            # page is the same for everyone (public/catalog), not a BOLA.
            return _demote(finding, "path has no {id} placeholder; "
                                    "cross-owner access cannot be demonstrated")

        path = m["path"].replace("{id}", str(owner.user_id))
        method = m.get("method", "GET")

        as_attacker = ctx.engine.send(attacker, method, path, hypothesis_id=hyp.id)
        as_owner = ctx.engine.send(owner, method, path, hypothesis_id=hyp.id)

        attacker_ok = as_attacker.response.status == 200 and bool(as_attacker.response.body)
        owner_ok = as_owner.response.status == 200 and bool(as_owner.response.body)
        same = _core_equal(as_attacker.response.body, as_owner.response.body)

        finding.evidence = {
            "attacker_request": _req(as_attacker),
            "attacker_response": _resp(as_attacker),
            "owner_response": _resp(as_owner),
        }
        if attacker_ok and owner_ok and same:
            finding.status = "confirmed"
            finding.locus = {"endpoint": f"{method} {m['path']}",
                             "param": "object id ({id})",
                             "value": owner.user_id}
            finding.detail = (f"attacker ({attacker.name}) read {owner.name}'s "
                              f"object at {path}; bodies match")
            finding.repro_steps = [
                f"As {owner.name}: {method} {path} -> 200 (owner's data)",
                f"As {attacker.name}: {method} {path} -> 200 (SAME data) = BOLA",
            ]
        else:
            finding.status = "false_positive"
            finding.detail = (f"attacker_ok={attacker_ok} owner_ok={owner_ok} "
                              f"same_body={same}")
        return finding


def _core_equal(a, b) -> bool:
    if a is None or b is None:
        return False
    if isinstance(a, dict) and isinstance(b, dict):
        # Compare the stable payload if present (Juice Shop wraps in "data").
        ca, cb = a.get("data", a), b.get("data", b)
        return ca == cb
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
