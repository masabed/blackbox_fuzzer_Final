"""Detector interface (§6 hypotheses.*).

A detector is target-agnostic: it reads the generic BehaviorModel + inventory
(+ profile hints that supply stateful request *recipes* discovered per target)
and emits concrete, ready-to-run Hypotheses. Each detector owns exactly one vuln
class so it can be measured independently (§9). The LLM may *assist* generation
(point #2), but a detector must always produce hypotheses with no LLM too.
"""
from __future__ import annotations

from typing import Protocol

from ..llm.client import LLMClient
from ..models import BehaviorModel, EndpointInventory, Hypothesis, TargetProfile


class Detector(Protocol):
    vuln_class: str

    def generate(self, model: BehaviorModel, inventory: EndpointInventory,
                 profile: TargetProfile, llm: LLMClient, logger=None
                 ) -> list[Hypothesis]:
        ...
