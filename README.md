# Black-Box Business-Logic Fuzzer

An LLM-assisted, black-box fuzzer for **business-logic flaws** in web applications
(broken object-level authorization, write-IDOR, mass assignment, parameter-tampering
logic bugs, and multi-step flow/total-integrity bugs).

Design rule: **the LLM proposes, code disposes.**

- A deterministic orchestrator owns every request, every verdict and the report.
- The LLM is optional (`--no-llm` runs the whole pipeline with heuristics only) and
  only *suggests* things: field meanings, hypotheses, mutations.
- A finding is reported only after an **oracle** confirms it and a **live re-request**
  reproduces it. The LLM never decides that something is a vulnerability.

Only run this against applications you own or are explicitly authorized to test
(local Docker copies, CTF/lab targets).

---

## 1. Usage

### 1.1 Requirements

- Python 3.10+
- `pip install -r requirements.txt`
  - required: `requests`, `PyYAML`
  - optional: `anthropic` (provider `anthropic`), `mitmproxy` (live capture),
    `beautifulsoup4` + `lxml` (HTML crawling), `pytest` (tests)

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

### 1.2 API key (only needed for `--llm`)

`run.py` reads `.env` from the repository root automatically (no `export` needed;
variables already set in the shell win).

```bash
cp .env.bak .env          # .env.bak contains dummy values only
# edit .env and put your real key(s) in it
```

`.env` is never committed. Do not put keys in `config.yaml`; it only stores the
*name* of the environment variable (`api_key_env`).

### 1.3 Choose the LLM (`config.yaml`)

```yaml
llm:
  provider: "anthropic"      # anthropic | ollama | venice | kimi | openai | custom | none
  model: "claude-opus-4-8"
  temperature: 0.1           # keep low: re-runs should be reproducible
  timeout_s: 90              # on timeout the pipeline falls back to heuristics
```

| provider | key variable (in `.env`) | notes |
|---|---|---|
| `anthropic` | `ANTHROPIC_API_KEY` | needs `pip install anthropic` |
| `venice` / `kimi` / `openai` | `VENICE_API_KEY` / `MOONSHOT_API_KEY` / `OPENAI_API_KEY` | OpenAI-compatible presets |
| `custom` | name set in `api_key_env` | any OpenAI-compatible API: set `base_url`, `model`, `api_key_env` |
| `ollama` | none | local server, set `ollama_host` |
| `none` | none | no LLM (the baseline) |

Other sections: `engine:` (loop budget, request delay, timeout), `recon.probe:`
(bounded active discovery; `allow_writes` is **off** by default), `run:` (seed, trials).

### 1.4 Run

Start the target application first (for example a local Docker copy), then:

```bash
# Baseline: whole pipeline, no LLM calls
python run.py --target tomiwa-ecommerce --no-llm

# LLM-assisted run (uses llm.provider from config.yaml)
python run.py --target tomiwa-ecommerce --llm

# Same, with a per-phase / per-request / per-LLM-call trace
python run.py --target tomiwa-ecommerce --llm -v

# Point a profile at a different host/port without editing it
python run.py --target tomiwa-ecommerce --no-llm --base-url http://127.0.0.1:8081

# Baseline vs LLM over N trials for one target
python run.py --target tomiwa-ecommerce --ablation --trials 3

# Cross-target ablation summary
python run.py --ablation --targets tomiwa-ecommerce samnabi-shopkit

# Seed recon from a recorded session (HAR or mitm JSONL)
python run.py --target tomiwa-ecommerce --no-llm --capture session.har
```

| flag | meaning |
|---|---|
| `--target NAME` | profile under `targets/NAME/` |
| `--targets A B ...` | several targets, produces a cross-target summary |
| `--llm` / `--no-llm` | force LLM-assisted / baseline (mutually exclusive) |
| `--ablation`, `--trials N` | run baseline and LLM mode `N` times each and aggregate |
| `--base-url URL` | override `base_url` of the profile |
| `--capture FILE` | HAR or mitm JSONL used for recon Phase 0 |
| `--config FILE` | alternative config (default `config.yaml`) |
| `-v` | verbose, colored trace per pipeline phase |

Live capture with mitmproxy (optional): `mitmdump -s mitm_addon.py`, browse the app
through the proxy as the attacker/victim, then pass the produced JSONL to `--capture`.

### 1.5 Output

Each run writes `reports/<target>/<run-id>/`:

| file | content |
|---|---|
| `report.md` | headline report: confirmed findings with evidence |
| `artifacts/report.html`, `report.json` | same report as HTML / JSON |
| `artifacts/confirmed_findings.json` | oracle-confirmed and live-reverified findings (with `locus`) |
| `artifacts/endpoint_inventory.json`, `behavior_model.json`, `workflow_graph.json` | recon and modeling results |
| `artifacts/hypotheses.json`, `flow_matches.json`, `flow_signatures.json` | what was tried and why |
| `artifacts/events.jsonl`, `run.log` | full request/verdict trace |
| `artifacts/llm/` | every LLM prompt and response (empty in `--no-llm`) |

### 1.6 Add a new target

```bash
cp -r targets/_template targets/my-target
$EDITOR targets/my-target/profile.yaml
python run.py --target my-target --no-llm
```

Required in `profile.yaml`:

- `name` (must equal the folder name) and `base_url`
- `identities`: an `attacker` and a `victim` account (two ordinary users)
- `hints.auth`: `login_path`, `method`, `body_template`, `body_format` (`json`|`form`),
  `session` (`bearer`|`cookie`), `token_path`, `user_id_path`

Optional: `hints.whoami`, and `hints.flows` (`reject_markers`, `register`,
`object_ref`, `order` with `mutable_field` and `observe/totals`) which enable the
multi-step flow detector. The template contains commented examples for every field.
Only the login/identity hints are needed; endpoints and objects are discovered by recon.

### 1.7 Tests

```bash
python -m pytest tests/ -q
```

### 1.8 Campaign tooling

- `local_targets/RUN_LLM_CAMPAIGN.md` and `local_targets/run_llm_campaign.py`: run the
  19 local Docker merchants with the LLM enabled (dry-run, pilot, resume).
- `analysis/compare_campaigns.py`: validates and summarizes the paired baseline/LLM
  campaign; output is in `reports/paired_19_20261205.md`.

---

## 2. Architecture and workflow

> The diagrams render on GitHub and in the VS Code preview. The full set (detector
> to oracle pairing, dictionaries, LLM/ablation paths, the pluggable boundary) is in
> **[ARCHITECTURE.md](ARCHITECTURE.md)**. Source of truth: `fuzzer/orchestrator.py`
> (`run_once()`).

### Design principles

1. **The orchestrator is deterministic; the LLM is a component, not the engine.**
2. **LLM proposes, code disposes.** Every finding is re-confirmed by a deterministic
   check with a live request, never reported on the LLM's word.
3. **Reproducible.** Low temperature, seeded RNG, every prompt and response logged.
4. **Ablation is first-class.** `--no-llm` runs the same pipeline with zero API calls.
5. **Target-agnostic core.** Detectors and oracles only touch the generic contracts in
   `fuzzer/models.py`; everything target-specific lives in `targets/<name>/`.

### Pipeline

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

The LLM is called at four optional, schema-validated points: canonicalize (0.5),
modeling (1), hypothesis/payload proposal inside each detector (2), and the
mutation-steering loop (3). Recon (0), the oracle's flag-then-verify step (4) and the
report (5) never call the LLM.

| Phase | Module | In → Out |
|---|---|---|
| 0 | `recon/` | target → `EndpointInventory`, `WorkflowGraph` |
| 0.5 | `canonicalize.py` | inventory → `FlowSignature[]` (LLM ①) |
| 0.6 | `flow_match.py` | signatures → `MatchedFlow[]` (evidence) |
| 1 | `modeling.py` | inventory + graph → `BehaviorModel` (LLM ②) |
| 2 | `hypotheses/` | model + inventory → `Hypothesis[]` (LLM ③) |
| 3 | `engine.py` | hypotheses → `Observation[]` (LLM ④ feedback loop) |
| 4 | `oracles/` | observations → `Finding[]` (flagged → confirmed) |
| 5 | `scoring.py` | findings → `report.{json,md,html}` |

### Detectors and oracles

Each vulnerability class has one detector (builds hypotheses) and one oracle (decides).

| Class | Attack name | Oracle | How it confirms |
|---|---|---|---|
| `bola` | BOLA / IDOR (read) | `differential` | attacker's token receives the victim's object |
| `write_idor` | IDOR (write / modify) | `write_idor` | victim-read, attacker-write, victim-read: value changed |
| `logic_param` | Business-logic parameter tampering | `invariant` | server accepts a value that breaks a rule (`quantity < 1`, `price < 0`) |
| `mass_assignment` | Mass assignment | `privilege` | an unsolicited privilege field (`role=admin`) is honored |
| `flow_logic` | Stateful business-flow abuse (total integrity) | `logic` | honest vs. tampered order replay; server total no longer equals `subtotal + tax + shipping - discount` or goes negative |

### Stage details

1. **Recon** (`fuzzer/recon/`): logs in as the two identities, optionally ingests a
   capture (`capture.py`), and runs a bounded active probe (`probe.py`, GET only,
   same origin, capped by `recon.probe.max_requests`/`max_depth`). Output is fed
   through `normalize.py` so captured and probed traffic look the same.
2. **Canonicalize** (`canonicalize.py`): turns raw traffic into an endpoint inventory.
   Heuristics run first; the LLM only assigns semantic labels (LLM ①).
3. **Flow match** (`flow_match.py`): tests each endpoint signature against the catalog of vulnerable-flow
   patterns in `fuzzer/dictionaries/flow_patterns.yaml`. A match means the endpoint has
   the *shape* of a known logic flaw; matches are logged to `flow_matches.json`.
4. **Modeling** (`modeling.py`): builds the behavior model and workflow graph (LLM ②).
5. **Hypotheses** (`fuzzer/hypotheses/`): five detectors, each producing concrete
   test cases (LLM ③ ranks or proposes values; without LLM a fixed dictionary is used):

   | detector | what it looks for |
   |---|---|
   | `bola` | victim's object readable by the attacker |
   | `write_idor` | victim's object modifiable/deletable by the attacker |
   | `mass_assignment` | privileged/server-owned fields accepted from the client |
   | `logic_param` | price/quantity/discount/amount tampering (negative, zero, fractional, overflow, ...) |
   | `flow_logic` | multi-step flows whose totals or state break integrity |

6. **Engine** (`engine.py`): sends the requests with the correct identity, throttled
   by `engine.request_delay_ms`, and runs the feedback loop (LLM ④ suggests the
   next mutation from the last response, up to `engine.loop_budget` iterations).
7. **Oracles** (`fuzzer/oracles/`): pure code that decides whether the observed
   behavior is a violation: `differential` (attacker sees victim data), `write_idor`
   (state changed after attacker write), `privilege` (mass assignment: injected privilege field is honored), `invariant` (e.g. total no
   longer equals items x price), `logic` (server accepted an invalid value).
8. **Re-verify + report** (`orchestrator.py`, `scoring.py`): each confirmed finding
   is replayed live; only reproducible findings are written to the report.

### LLM on/off

| | `--no-llm` (baseline) | `--llm` |
|---|---|---|
| field labeling | heuristics | LLM ① + heuristics as fallback |
| business rules | template rules | LLM ② infers rules from the inventory |
| hypotheses | fixed dictionaries | LLM ③ adds target-specific hypotheses |
| mutation loop | none: planned mutations only | LLM ④ adapts the next mutation from responses |
| verdicts | oracles | **same oracles** |
| reproducibility | deterministic | `temperature: 0.1`, every prompt stored in `artifacts/llm/` |

If an LLM call fails or times out, that step falls back to the heuristic path and the
run continues (the log records the fallback).

All prompts live next to the code that uses them (`canonicalize.py`, `modeling.py`,
`hypotheses/*.py`, `engine.py`); clients are in `fuzzer/llm/`.

### Safety rules

- No LLM output is ever treated as a finding without an oracle plus a live replay.
- Recon is read-only (GET). Controlled writes (`recon.probe.allow_writes`) are off by
  default and only replay values the server itself returned.
- Origin-locked, rate-limited (`request_delay_ms`), and bounded by hard caps.
- The fuzzer talks to the target only over HTTP; it never reads target source code.

---

## 3. Repository layout

```
run.py                 CLI entry point
config.yaml            global config (LLM, engine, recon, run)
.env.bak               template for .env (dummy values)
ARCHITECTURE.md        full architecture diagrams (pipeline, detector-oracle, LLM, boundary)
mitm_addon.py          mitmproxy addon for live capture
fuzzer/
  orchestrator.py      pipeline driver + report
  recon/               capture.py, probe.py, normalize.py
  canonicalize.py, flow_match.py, modeling.py
  hypotheses/          bola, write_idor, mass_assignment, logic_param, flow_logic
  engine.py            request execution + feedback loop
  oracles/             differential, write_idor, privilege, invariant, logic
  llm/                 anthropic, openai-compatible, ollama clients
  dictionaries/        flow_patterns.yaml, privilege_fields.yaml
targets/               one folder per target (profile.yaml); _template to copy
tests/                 pytest suite
reports/               run output and evaluation summaries
local_targets/         campaign runner for the local Docker merchants
analysis/              campaign comparison script
```
