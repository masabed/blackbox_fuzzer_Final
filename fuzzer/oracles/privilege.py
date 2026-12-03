"""Privilege oracle — for mass assignment.

Flag: a create request whose response echoes the injected privilege field with
the injected value (e.g. created user has role="admin").
Verify (re-run, deterministic): replay the creation with a fresh random identity
and confirm the privilege field is honored. If the profile supplies an
`admin_check` hint (an endpoint only privileged users reach), additionally log in
as the new account and confirm it reaches that area — a true privilege
differential.
"""
from __future__ import annotations

import copy

from ..identities import dotted_get
from ..models import Finding, Hypothesis, Identity, Observation
from .base import OraclePair, VerifyContext


class PrivilegeOracle:
    name = "privilege"

    def flag(self, pairs: list[OraclePair]) -> list[Finding]:
        findings = []
        for hyp, obs in pairs:
            if hyp.vuln_class != "mass_assignment":
                continue
            target = next((o for o in obs if o.note == "observe"), obs[-1] if obs else None)
            if target and self._privilege_echoed(hyp, target):
                findings.append(Finding(
                    hypothesis_id=hyp.id, vuln_class="mass_assignment",
                    status="flagged", oracle=self.name,
                    evidence={"request": _req(target), "response": _resp(target)},
                    detail=f"response honored injected "
                           f"{hyp.mutation['injected_field']}",
                ))
        return findings

    def verify(self, finding: Finding, hyp: Hypothesis,
               observations: list[Observation], ctx: VerifyContext) -> Finding:
        plan = copy.deepcopy(hyp.mutation["plan"])
        # Replay with a fresh random email so the create cannot collide.
        for a in plan:
            if isinstance(a.get("body"), dict):
                for k, v in a["body"].items():
                    if isinstance(v, str) and "@" in v:
                        a["body"][k] = f"ma{ctx.engine.rng.randrange(10**6)}@test.local"
        replay = ctx.engine._execute_plan(plan, {}, hyp)
        created = replay[-1] if replay else None

        finding.evidence = {"request": _req(created) if created else None,
                            "response": _resp(created) if created else None}
        if not (created and self._privilege_echoed(hyp, created)):
            finding.status = "false_positive"
            finding.detail = "privilege field not honored on replay"
            return finding

        fld = hyp.mutation["injected_field"]
        detail = f"created object honored unsolicited {fld['name']}={fld['value']!r}"
        repro = [f"{a.get('method','POST')} {a.get('path')} body+={fld}"
                 for a in plan]

        # Optional stronger differential: log in and reach an admin-only area.
        admin_check = (ctx.profile.hints.get("flows", {})
                       .get("register", {}).get("admin_check"))
        if admin_check:
            reached = self._reaches_admin_area(created, plan, admin_check, ctx, hyp)
            detail += f"; admin-area reachable={reached}"
            if reached:
                repro.append(f"login as new user -> GET {admin_check.get('path')} = privileged")

        finding.status = "confirmed"
        finding.locus = {
            "endpoint": f"{hyp.mutation.get('method','POST')} {hyp.mutation.get('path','')}",
            "param": fld["name"], "value": fld["value"]}
        finding.detail = detail
        finding.repro_steps = repro
        return finding

    # ------------------------------------------------------------------ #
    @staticmethod
    def _privilege_echoed(hyp: Hypothesis, obs: Observation) -> bool:
        chk = hyp.mutation.get("privilege_check", {})
        field, want = chk.get("field"), chk.get("equals")
        data = obs.response.body
        if not isinstance(data, dict):
            return False
        got = dotted_get(data, f"data.{field}")
        if got is None:
            got = data.get(field)
        return got == want

    def _reaches_admin_area(self, created, plan, admin_check, ctx, hyp) -> bool:
        try:
            body = plan[-1].get("body", {})
            email = next((v for v in body.values()
                          if isinstance(v, str) and "@" in v), None)
            pwd = body.get("password")
            if not email or not pwd:
                return False
            ident = ctx.identities.login("massassign_probe",
                                         {"email": email, "password": pwd})
            obs = ctx.engine.send(ident, admin_check.get("method", "GET"),
                                  admin_check["path"], hypothesis_id=hyp.id)
            return 200 <= obs.response.status < 300
        except Exception:
            return False


def _req(o: Observation) -> dict:
    return {"method": o.request.method, "url": o.request.url,
            "identity": o.request.identity, "body": o.request.body}


def _resp(o: Observation) -> dict:
    return {"status": o.response.status, "size": o.response.size,
            "body": o.response.body}
