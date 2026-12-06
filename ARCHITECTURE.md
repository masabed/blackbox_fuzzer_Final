# Architecture — LLM-Assisted Black-Box Business-Logic Fuzzer

> Scheme of the system **as it runs today**. The Mermaid diagrams render as images
> on GitHub and in the VS Code preview (`Cmd+Shift+V`).
> Source of truth: `fuzzer/orchestrator.py` → `run_once()`.

**Contents**
1. [Core principle](#1-core-principle)
2. [End-to-end pipeline](#2-end-to-end-pipeline)
3. [Detector → Oracle pairing](#3-detector--oracle-pairing)
4. [The externalized dictionaries](#4-the-externalized-dictionaries)
5. [LLM touchpoints & ablation](#5-llm-touchpoints--ablation)
6. [The pluggable boundary](#6-the-pluggable-boundary)
7. [Folder layout](#7-folder-layout)

---

## 1. Core principle

**The orchestrator is deterministic; the LLM is just a component.** Plain code
manages sessions, sends requests, logs everything, and **re-confirms every
finding with a real request**. The LLM may *propose* (canonicalize, model,
mutate) but is never evidence on its own — **"LLM proposes, code disposes."**

**Ablation is first-class.** `--no-llm` runs the whole pipeline as a heuristic
baseline with zero LLM calls, so the LLM's contribution can be measured.

---

## 2. End-to-end pipeline

Each phase is a module; data flows strictly top to bottom.

```mermaid
flowchart TD
    T(["target app<br/>(owned / authorized)"]) --> MODE{"run mode<br/>python run.py --target X ..."}
    MODE -->|"--no-llm"| MA["METHOD A · baseline<br/>NoLLMClient: zero API calls<br/>fully deterministic"]
    MODE -->|"--llm"| MB["METHOD B · LLM-assisted<br/>provider from config.yaml<br/>LLM only proposes"]

    MA --> P0
    MB --> P0

    subgraph P0["Phase 0 · Recon — identical in both methods"]
        direction LR
        R1["log in identities<br/>attacker / victim"] --> R2["--capture HAR/mitm<br/>or read-only GET crawl<br/>→ endpoint_inventory + workflow_graph"]
    end

    P0 --> P05
    subgraph P05["Phase 0.5 / 0.6 · Canonicalize + Flow-match"]
        direction LR
        A05["A · regex + vocabulary<br/>field roles"]
        B05["B · LLM ① semantic<br/>field roles"]
    end

    P05 --> P1
    subgraph P1["Phase 1 · Modeling"]
        direction LR
        A1["A · template<br/>business rules"]
        B1["B · LLM ② infers<br/>business rules"]
    end

    P1 --> P2
    subgraph P2["Phase 2 · Hypotheses · 5 detectors<br/>bola · write_idor · logic_param · mass_assignment · flow_logic"]
        direction LR
        A2["A · fixed dictionary<br/>boundary values + fields"]
        B2["B · LLM ③ proposes<br/>target-specific values"]
    end

    P2 --> P3
    subgraph P3["Phase 3 · Engine execute (multi-identity requests)"]
        direction LR
        A3["A · planned mutations only<br/>no feedback loop"]
        B3["B · LLM ④ feedback loop<br/>steers next mutation (budget N)"]
    end

    P3 --> P4["Phase 4 · Oracle flag → verify (deterministic)<br/>RE-RUN a real request → confirmed | false_positive<br/>IDENTICAL for A and B"]
    P4 --> P5["Phase 5 · Report (deterministic)<br/>confirmed findings + evidence<br/>report.md / .json / .html"]

    B05 -. "LLM fails or times out →<br/>falls back to A for that step" .-> A05

    style MA fill:#e8eaed,stroke:#5f6368
    style MB fill:#fff3bf,stroke:#f08c00
    style P0 fill:#e8f0fe,stroke:#4285f4
    style P05 fill:#fef7e0,stroke:#f9ab00
    style P1 fill:#e6f4ea,stroke:#34a853
    style P2 fill:#fce8e6,stroke:#ea4335
    style P3 fill:#f3e8fd,stroke:#a142f4
    style P4 fill:#e6f4ea,stroke:#34a853
    style P5 fill:#e8eaed,stroke:#5f6368
    style A05 fill:#ffffff,stroke:#5f6368
    style A1 fill:#ffffff,stroke:#5f6368
    style A2 fill:#ffffff,stroke:#5f6368
    style A3 fill:#ffffff,stroke:#5f6368
    style B05 fill:#fff3bf,stroke:#f08c00
    style B1 fill:#fff3bf,stroke:#f08c00
    style B2 fill:#fff3bf,stroke:#f08c00
    style B3 fill:#fff3bf,stroke:#f08c00
```

**Two methods, one pipeline.** In every phase except 0, 4 and 5 there are two lanes:
**A** (`--no-llm`, white) and **B** (`--llm`, yellow). A run uses only one method.
Phases 0, 4 and 5 are plain code and identical in both, so a finding is always
confirmed by a live request, never by model output. Method B is a superset of A:
if an LLM call fails, that step falls back to its A heuristic and the run continues.

| Phase | Module | In → Out |
|---|---|---|
| 0 | `recon/` | target → `EndpointInventory`, `WorkflowGraph` |
| 0.5 | `canonicalize.py` | inventory → `FlowSignature[]` + enriched inventory |
| 0.6 | `flow_match.py` | signatures → `MatchedFlow[]` (evidence) |
| 1 | `modeling.py` | inventory + graph → `BehaviorModel` |
| 2 | `hypotheses/` | model + inventory → `Hypothesis[]` |
| 3 | `engine.py` | hypotheses → `Observation[]` |
| 4 | `oracles/` | observations → `Finding[]` (flagged → confirmed) |
| 5 | `scoring.py` | findings → `report.{json,md,html}` |

---

## 3. Detector → Oracle pairing

Each vuln class has one detector (builds hypotheses) and one oracle (confirms).
Both are **target-agnostic** — no endpoint is hardcoded.

```mermaid
flowchart LR
    subgraph DET["Detectors · Phase 2"]
        d1["bola"]
        d2["write_idor"]
        d3["logic_param"]
        d4["mass_assignment"]
        d5["flow_logic"]
    end
    subgraph ORA["Oracles · Phase 4"]
        o1["DifferentialOracle"]
        o2["WriteIdorOracle"]
        o3["InvariantOracle"]
        o4["PrivilegeOracle"]
        o5["LogicOracle"]
    end
    d1 -->|"attacker token receives<br/>victim-owned object"| o1
    d2 -->|"read-write-read:<br/>attacker alters another's object"| o2
    d3 -->|"valid-typed value that<br/>breaks a rule (qty ≤ 0)"| o3
    d4 -->|"unsolicited field<br/>(role=admin) accepted"| o4
    d5 -->|"tampered mutable field in a<br/>stateful order flow"| o5

    o1 --> R["confirmed_findings[]"]
    o2 --> R
    o3 --> R
    o4 --> R
    o5 --> R
```

| Class | Attack name | Detector | Oracle | How it confirms |
|---|---|---|---|---|
| `bola` | BOLA / IDOR (read) | BolaDetector | DifferentialOracle | attacker & victim read the same id → identical body |
| `write_idor` | IDOR (write / modify) | WriteIdorDetector | WriteIdorOracle | victim-read → attacker-write → victim-read changed |
| `logic_param` | Business-logic parameter tampering | LogicParamDetector | InvariantOracle | server accepts an invariant-violating value (qty < 1 / money < 0) |
| `mass_assignment` | Mass assignment | MassAssignmentDetector | PrivilegeOracle | new/updated object honors an unsolicited privilege field |
| `flow_logic` | Stateful business-flow abuse (total integrity) | FlowLogicDetector | LogicOracle | honest vs. tampered order replay; server-computed total breaks or goes negative |

> **"Valid-typed but rule-breaking"** (`logic_param`): a value that passes a naive
> type check yet violates a business invariant. `quantity = -1` is a valid number
> but breaks `quantity ≥ 1`; if the server only checks the type, the order total
> can go negative. Not injection garbage (`'; DROP TABLE`) — a plausible value
> that bends the logic.

---

## 4. The externalized dictionaries

Vuln *shapes* and injection fields live as data in `fuzzer/dictionaries/`, not in
the detectors — adding one is a YAML edit, not a code change. Both the flow-match
front-end and the detectors read the same tables.

**`flow_patterns.yaml`** — target-agnostic vuln-flow shapes. A canonicalized
`FlowSignature` is matched against these; a hit is logged to `flow_matches.json`
as evidence of "which vuln classes are in play on which endpoints".

| Pattern id | Class | Match shape |
|---|---|---|
| `object_ref_read` | bola | `GET` + object id in path |
| `object_ref_write` | write_idor | `PUT/PATCH/DELETE` + object id in path |
| `mass_assignment_create` | mass_assignment | `POST` + body |
| `mass_assignment_update` | mass_assignment | `PUT/PATCH` + body |
| `logic_param_mutation` | logic_param | write + a `quantity`/`monetary` field |
| `stateful_total_integrity` | flow_logic | write + a `quantity`/`monetary` field inside a multi-step money flow |

Supported `match` keys: `method`, `path_has_object_id`, `has_body`, `returns`,
`has_param_role`.

**`privilege_fields.yaml`** — 35 priority-ordered unsolicited fields a naive
mass-assignment may honor, grouped: direct admin/role → framework conventions
(`ROLE_ADMIN`, `authorities`, `scope`…) → trust flags (`verified`, `enabled`,
`active`…) → account tier (`premium`, `plan`, `tier`…). The detector injects the
top `_MAX_FIELDS = 15` per endpoint, which keeps live requests bounded.

---

## 5. LLM touchpoints & ablation

```mermaid
flowchart TD
    L0["config: llm.provider<br/>anthropic | ollama | venice | kimi | openai | custom | none"] --> SW{"--no-llm ?"}
    SW -->|"yes → NoLLMClient"| H["HEURISTIC PATH · baseline<br/>• canonicalize: roles from regex + vocab<br/>• model: template rules<br/>• mutate: fixed fallback values"]
    SW -->|"no → configured provider"| S["SEMANTIC PATH · LLM-on<br/>① canonicalize surface (0.5)<br/>② infer business rules (1)<br/>③ propose payloads/mutations (2)<br/>④ steer the next mutation (loop, 3)"]
    H --> V["Oracle verify() — IDENTICAL for both<br/>(a real request decides, not the LLM)"]
    S --> V
```

- One abstraction: `LLMClient.complete(system, user, *, temperature, json_schema)`.
- Output is **schema-validated**; malformed → heuristic fallback (coverage never
  drops below the baseline).
- Every prompt + raw response is logged to
  `reports/<target>/<run_id>/artifacts/llm/`.

---

## 6. The pluggable boundary

```mermaid
flowchart LR
    subgraph CORE["Target-agnostic core · UNCHANGED across targets"]
        c1["engine"]
        c2["5 detectors"]
        c3["5 oracles"]
        c4["canonicalize + dictionaries"]
    end
    subgraph TGT["targets/&lt;name&gt;/ · the ONLY target-specific part"]
        t1["profile.yaml<br/>base_url, identities, hints"]
    end
    TGT -->|"load_target()"| CORE
    CORE --> OUT["per-target report +<br/>cross-target summary"]
```

Adding a target = adding a `targets/<name>/` folder with one `profile.yaml`,
**not** editing the engine. The tool runs **fully black-box** — there is no
ground-truth provider and no answer key. Each finding is confirmed by a live
re-run (a real, reproducible effect); the report lists discoveries with evidence
and computes no precision/recall.

---

## 7. Folder layout

```
fuzzer/
├── orchestrator.py        # deterministic driver; wires all phases together
├── recon/                 # Phase 0: capture.py, probe.py, normalize.py
├── canonicalize.py        # Phase 0.5 (LLM/heuristic → FlowSignature)
├── flow_match.py          # Phase 0.6 (match against dictionaries/)
├── dictionaries/          # externalized vuln-flow patterns + privilege fields
├── modeling.py            # Phase 1 (LLM → BehaviorModel)
├── hypotheses/            # Phase 2: bola, write_idor, logic_param, mass_assignment, flow_logic
├── engine.py              # Phase 3: executor + LLM feedback loop
├── oracles/               # Phase 4: differential, write_idor, invariant, privilege, logic
├── llm/                   # LLMClient: anthropic, ollama, openai-compatible, NoLLM
├── scoring.py             # Phase 5: black-box report .json/.md/.html
└── models.py              # every contract dataclass
targets/<name>/            # profile.yaml — the only target-specific part
```
