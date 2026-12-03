"""Data contracts shared across all phases (§8 of the build brief).

These dataclasses are the *only* vocabulary the engine, detectors and oracles
speak. Nothing target-specific lives here; target specifics live in a profile
(targets/<name>/profile.yaml) and are loaded into TargetProfile / Identity.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field, asdict
from typing import Any, Literal, Optional


# --------------------------------------------------------------------------- #
# Targets & identities
# --------------------------------------------------------------------------- #
@dataclass
class Identity:
    """A seeded, authenticated principal (attacker / victim / admin)."""
    name: str
    base_url: str
    token: Optional[str] = None            # bearer token (header auth)
    user_id: Optional[Any] = None
    email: Optional[str] = None
    # session cookies (cookie auth); carried per-request so identities never
    # clobber each other through a shared cookie jar.
    cookies: dict[str, str] = field(default_factory=dict)
    # raw extra state a target's login returns (basket id, whoami id, ...)
    extra: dict[str, Any] = field(default_factory=dict)

    def auth_header(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}"} if self.token else {}

    def is_authed(self) -> bool:
        """True once login established *some* credential (token or cookie)."""
        return bool(self.token or self.cookies)


@dataclass
class TargetProfile:
    name: str
    base_url: str
    identities: dict[str, dict] = field(default_factory=dict)  # name -> creds
    hints: dict[str, Any] = field(default_factory=dict)


# --------------------------------------------------------------------------- #
# Recon artifacts (Phase 0)
# --------------------------------------------------------------------------- #
@dataclass
class Endpoint:
    method: str
    path: str                               # may contain {id} placeholders
    params: list[str] = field(default_factory=list)       # query params seen
    body_fields: list[str] = field(default_factory=list)  # json body keys seen
    is_object_ref: bool = False             # path/param references an object id
    examples: list[dict] = field(default_factory=list)    # sample req/resp

    def key(self) -> str:
        return f"{self.method.upper()} {self.path}"


@dataclass
class WorkflowStep:
    endpoint: Endpoint
    depends_on: list[str] = field(default_factory=list)   # step ids
    extracts: dict[str, str] = field(default_factory=dict)  # name -> jsonpath-ish


@dataclass
class EndpointInventory:
    target: str
    endpoints: list[Endpoint] = field(default_factory=list)

    def object_ref_endpoints(self) -> list[Endpoint]:
        return [e for e in self.endpoints if e.is_object_ref]

    def find(self, method: str, path: str) -> Optional[Endpoint]:
        for e in self.endpoints:
            if e.method.upper() == method.upper() and e.path == path:
                return e
        return None


@dataclass
class WorkflowGraph:
    target: str
    steps: list[WorkflowStep] = field(default_factory=list)


# --------------------------------------------------------------------------- #
# Canonicalization (Phase 0.5) — the LLM "merapihkan request/response" step.
# A FlowSignature is a cleaned, semantic view of one observed endpoint: the
# templated path plus the ROLE each param/field plays (object_id, quantity,
# privilege_field, ...) and what the response represents (owner_object, ...).
# It is matched against the vulnerable-flow dictionary (fuzzer/dictionaries).
# --------------------------------------------------------------------------- #
@dataclass
class FlowSignature:
    method: str
    path: str                                   # templated ({id} = object ref)
    param_roles: dict[str, str] = field(default_factory=dict)  # name -> role
    returns: str = ""                           # "owner_object"|"collection"|""
    body_fields: list[str] = field(default_factory=list)
    has_object_id: bool = False                 # a path segment is an object id
    source: str = "heuristic"                   # "llm" | "heuristic"
    evidence: dict[str, Any] = field(default_factory=dict)

    def key(self) -> str:
        return f"{self.method.upper()} {self.path}"


# --------------------------------------------------------------------------- #
# Modeling (Phase 1)
# --------------------------------------------------------------------------- #
@dataclass
class BusinessRule:
    rule_id: str
    statement: str                          # natural language rule
    kind: str                               # "ownership" | "invariant" | "immutable_field" | ...
    subject: dict[str, Any] = field(default_factory=dict)  # structured hook for detectors


@dataclass
class BehaviorModel:
    target: str
    rules: list[BusinessRule] = field(default_factory=list)
    source: str = "heuristic"               # "llm" | "heuristic"


# --------------------------------------------------------------------------- #
# Hypotheses (Phase 2)
# --------------------------------------------------------------------------- #
@dataclass
class Hypothesis:
    id: str
    vuln_class: str                         # "bola" | "logic_param" | "mass_assignment"
    description: str
    steps: list[WorkflowStep] = field(default_factory=list)
    mutation: dict[str, Any] = field(default_factory=dict)   # what to change
    identity: str = "attacker"              # which identity runs it
    source: str = "heuristic"               # "llm" | "heuristic"


# --------------------------------------------------------------------------- #
# Execution (Phase 3)
# --------------------------------------------------------------------------- #
@dataclass
class RequestRecord:
    method: str
    url: str
    headers: dict[str, str] = field(default_factory=dict)
    body: Any = None
    identity: Optional[str] = None


@dataclass
class ResponseRecord:
    status: int
    headers: dict[str, str] = field(default_factory=dict)
    body: Any = None
    latency_ms: float = 0.0
    size: int = 0


@dataclass
class Observation:
    hypothesis_id: str
    request: RequestRecord
    response: ResponseRecord
    signals: dict[str, Any] = field(default_factory=dict)   # status,size,latency,diff
    note: str = ""                          # why engine/LLM flagged it (if any)


# --------------------------------------------------------------------------- #
# Findings (Phase 4) & report (Phase 5)
# --------------------------------------------------------------------------- #
FindingStatus = Literal["flagged", "confirmed", "false_positive"]


@dataclass
class Finding:
    hypothesis_id: str
    vuln_class: str
    status: FindingStatus
    evidence: dict[str, Any] = field(default_factory=dict)   # request/response
    repro_steps: list[str] = field(default_factory=list)
    oracle: str = ""
    detail: str = ""
    # Structured "where/what" so reports can list the vulnerable endpoint and the
    # candidate parameter/field without re-parsing prose. Filled by each oracle.
    locus: dict[str, Any] = field(default_factory=dict)      # {endpoint,param,value}

    def is_confirmed(self) -> bool:
        return self.status == "confirmed"


@dataclass
class ClassScore:
    tp: int = 0
    fp: int = 0
    fn: int = 0

    @property
    def precision(self) -> float:
        d = self.tp + self.fp
        return self.tp / d if d else 0.0

    @property
    def recall(self) -> float:
        d = self.tp + self.fn
        return self.tp / d if d else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if (p + r) else 0.0


@dataclass
class Report:
    target: str
    llm_enabled: bool
    per_class: dict[str, ClassScore] = field(default_factory=dict)
    confirmed_findings: list[Finding] = field(default_factory=list)
    seed: int = 0
    run_id: str = ""
    # Always False: the tool is black-box, there is no answer key, so
    # precision/recall/FP are meaningless and renderers list findings instead.
    scored: bool = False
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def totals(self) -> ClassScore:
        agg = ClassScore()
        for s in self.per_class.values():
            agg.tp += s.tp
            agg.fp += s.fp
            agg.fn += s.fn
        return agg

    @property
    def precision(self) -> float:
        return self.totals.precision

    @property
    def recall(self) -> float:
        return self.totals.recall

    @property
    def f1(self) -> float:
        return self.totals.f1

    @property
    def fp_rate(self) -> float:
        t = self.totals
        d = t.tp + t.fp
        return t.fp / d if d else 0.0


def to_jsonable(obj: Any) -> Any:
    """Recursively convert dataclasses to plain dicts for JSON logging."""
    if hasattr(obj, "__dataclass_fields__"):
        return {k: to_jsonable(v) for k, v in asdict(obj).items()}
    if isinstance(obj, dict):
        return {k: to_jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [to_jsonable(v) for v in obj]
    return obj


def now_ms() -> float:
    return time.time() * 1000.0
