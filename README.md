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

## 2. Workflow

```
 target app (black box, HTTP only)
        │
        ▼
 ┌──────────────┐   login as attacker + victim, passive capture (HAR/mitm)
 │ 1. Recon     │   and bounded active GET crawl (origin-locked, read-only)
 └──────┬───────┘
        ▼
 ┌──────────────┐   raw requests → endpoint inventory (path templates,
 │ 2. Canonical │   parameters, object ids, roles)          ── LLM ① names fields
 │    -ize      │   deterministic normalization first, LLM only labels
 └──────┬───────┘
        ▼
 ┌──────────────┐   match endpoint signatures against the catalog
 │ 3. Flow match│   of known vulnerable-flow patterns
 └──────┬───────┘
        ▼
 ┌──────────────┐   behavior model + workflow graph                ── LLM ② enriches
 │ 4. Modeling  │   (which objects, which owner, which mutable fields)
 └──────┬───────┘
        ▼
 ┌──────────────┐   bola · write_idor · mass_assignment ·          ── LLM ③ proposes
 │ 5. Hypotheses│   logic_param · flow_logic                          hypotheses
 └──────┬───────┘
        ▼
 ┌──────────────┐   executes each hypothesis with the right identity,
 │ 6. Engine    │   mutation loop with feedback                    ── LLM ④ next mutation
 └──────┬───────┘   (budget: engine.loop_budget)
        ▼
 ┌──────────────┐   differential · write_idor · privilege ·
 │ 7. Oracles   │   invariant · logic         (deterministic code, no LLM)
 └──────┬───────┘
        ▼
 ┌──────────────┐   every candidate is re-requested live and must
 │ 8. Re-verify │   reproduce, otherwise it is dropped
 └──────┬───────┘
        ▼
   report.md / .html / .json  +  full LLM and request trace
```

### 2.1 Stages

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

### 2.2 LLM on/off

| | `--no-llm` (baseline) | `--llm` |
|---|---|---|
| field labeling | heuristics | LLM ① + heuristics as fallback |
| hypotheses | fixed dictionaries | LLM ③ adds target-specific hypotheses |
| mutation loop | fixed list | LLM ④ adapts from responses |
| verdicts | oracles | **same oracles** |
| reproducibility | deterministic | `temperature: 0.1`, every prompt stored in `artifacts/llm/` |

If an LLM call fails or times out, that step falls back to the heuristic path and the
run continues (the log records the fallback).

All prompts live next to the code that uses them (`canonicalize.py`, `modeling.py`,
`hypotheses/*.py`, `engine.py`); clients are in `fuzzer/llm/`.

### 2.3 Safety rules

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
