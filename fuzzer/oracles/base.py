"""Oracle interface (§6 oracles.*).

An oracle operates on generic observations only. Two responsibilities (§4):
  * flag(pairs)  — cheaply mark candidate findings (status "flagged").
  * verify(f,ctx) — re-run a real request and promote to "confirmed" or demote
                    to "false_positive". NEVER trust a flag on its own (§2).

Verification runs deterministic code against the live target via VerifyContext.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from ..engine import Engine
from ..identities import IdentityManager
from ..models import Finding, Hypothesis, Observation, TargetProfile

# What flag() receives: each hypothesis paired with its observations.
OraclePair = tuple[Hypothesis, list[Observation]]


@dataclass
class VerifyContext:
    engine: Engine
    identities: IdentityManager
    profile: TargetProfile
    logger: object = None


class Oracle(Protocol):
    name: str

    def flag(self, pairs: list[OraclePair]) -> list[Finding]:
        ...

    def verify(self, finding: Finding, hyp: Hypothesis,
               observations: list[Observation], ctx: VerifyContext) -> Finding:
        ...
