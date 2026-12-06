"""Deterministic orchestrator — wires the six phases (§4).

The orchestrator is plain code: it manages sessions, drives phases in order,
logs everything and confirms findings. The LLM is only ever a component passed
into Phases 1, 2 and 3. `run_once` is one pipeline pass; `run_trials` repeats it
for variance and runs the LLM-vs-baseline ablation.
"""
from __future__ import annotations

import hashlib
import statistics
from pathlib import Path
from typing import Optional

from . import hypotheses as hyp_pkg
from .canonicalize import canonicalize
from .engine import Engine
from .flow_match import classes_in_play, match_flows
from .identities import IdentityManager
from .llm.client import build_client
from .logging_conf import RunLogger
from .modeling import build_behavior_model
from .models import (Endpoint, EndpointInventory, Report, TargetProfile,
                     WorkflowGraph)
from .oracles import ORACLE_FOR_CLASS, VerifyContext
from .recon import active_probe, load_flows, merge_inventories, normalize
from .scoring import report_html, report_markdown, score
from .targets import load_target


# --------------------------------------------------------------------------- #
# Recon input: a real capture if given, else a hint-derived bootstrap surface.
# --------------------------------------------------------------------------- #
def recon(profile: TargetProfile, capture: Optional[str], logger: RunLogger,
          *, identities=None, config: Optional[dict] = None
          ) -> tuple[EndpointInventory, WorkflowGraph]:
    if capture:
        flows = load_flows(capture)
        inv, graph = normalize(flows, profile.name)
        logger.info(f"recon: {len(flows)} flows -> {len(inv.endpoints)} endpoints "
                    f"from capture {capture}")
    else:
        inv, graph = bootstrap_from_hints(profile)
        logger.info(f"recon: no capture; bootstrapped {len(inv.endpoints)} "
                    f"endpoints from profile hints")
        # Third source: active discovery. From a minimal profile (login +
        # identities) the probe exercises the target and follows the ids/links
        # its responses reveal, feeding the SAME normalize(). Purely additive to
        # the hint surface, read-only, budget-bounded. Opt out via config.
        pcfg = ((config or {}).get("recon") or {}).get("probe") or {}
        if identities is not None and pcfg.get("enabled", True):
            eng_cfg = (config or {}).get("engine", {})
            flows = active_probe(
                profile, identities,
                max_requests=int(pcfg.get("max_requests", 40)),
                max_depth=int(pcfg.get("max_depth", 3)),
                seed_paths=pcfg.get("seed_paths") or [],
                allow_writes=bool(pcfg.get("allow_writes", False)),
                max_writes=int(pcfg.get("max_writes", 0)),
                delay_ms=int(eng_cfg.get("request_delay_ms", 50)),
                timeout_s=int(eng_cfg.get("timeout_s", 15)),
                logger=logger)
            if flows:
                p_inv, p_graph = normalize(flows, profile.name)
                before = len(inv.endpoints)
                inv = merge_inventories(inv, p_inv)
                if p_graph.steps and not graph.steps:
                    graph = p_graph
                logger.info(f"recon: active probe added "
                            f"{len(inv.endpoints) - before} endpoint(s); "
                            f"{len(inv.object_ref_endpoints())} object-ref total")
    logger.write_json("endpoint_inventory.json", inv)
    logger.write_json("workflow_graph.json", graph)
    return inv, graph


def bootstrap_from_hints(profile: TargetProfile
                         ) -> tuple[EndpointInventory, WorkflowGraph]:
    eps: dict[str, Endpoint] = {}

    def add(method: str, path: str, body=None, object_ref=False):
        key = f"{method.upper()} {path}"
        ep = eps.get(key) or Endpoint(method=method.upper(), path=path,
                                      is_object_ref=object_ref)
        if isinstance(body, dict):
            for k in body:
                if k not in ep.body_fields:
                    ep.body_fields.append(k)
        ep.is_object_ref = ep.is_object_ref or object_ref
        eps[key] = ep

    flows = profile.hints.get("flows") or {}
    obj = flows.get("object_ref")
    if obj and obj.get("endpoint"):
        method, _, path = obj["endpoint"].partition(" ")
        add(method, path, object_ref=True)
    for step in flows.get("order", []) or []:
        add(step.get("method", "GET"), step["path"], step.get("body"))
    reg = flows.get("register")
    if reg:
        add(reg.get("method", "POST"), reg["path"], reg.get("body"))

    inv = EndpointInventory(target=profile.name, endpoints=list(eps.values()))
    return inv, WorkflowGraph(target=profile.name)


# --------------------------------------------------------------------------- #
# One full pipeline pass
# --------------------------------------------------------------------------- #
def run_once(target: str, *, llm_enabled: bool, config: dict,
             capture: Optional[str] = None, run_id: Optional[str] = None,
             targets_dir: Optional[Path] = None,
             base_url: Optional[str] = None, verbose: bool = False) -> Report:
    logger = RunLogger(run_id=run_id, target=target, verbose=verbose)
    seed = int(config.get("run", {}).get("seed", 1337))
    logger.info(f"=== run {logger.run_id} target={target} "
                f"llm={'on' if llm_enabled else 'off'} seed={seed} ===")

    profile = load_target(target, targets_dir, base_url=base_url)
    logger.info(f"target base_url={profile.base_url} (black-box)")

    llm = build_client(config.get("llm", {}), seed=seed,
                       force_no_llm=not llm_enabled)
    logger.info(f"llm client: {llm.name} (enabled={llm.enabled})")
    # The report must reflect what actually ran, not just the flag: a run asked
    # with the LLM on but configured with provider=none is effectively baseline.
    effective_llm = bool(getattr(llm, "enabled", False))
    if llm_enabled and not effective_llm:
        logger.warning("llm requested but provider yields no live client; "
                       "scoring this run as the no-LLM baseline")

    # identities — logged in before recon so the active probe can exercise the
    # target as a real principal (Phase 0 discovery from a minimal profile).
    ids = IdentityManager(profile,
                          timeout_s=int(config.get("engine", {}).get("timeout_s", 15)),
                          logger=logger)
    ids.login_all()
    if not ids.identities:
        logger.warning("no identities logged in; findings will be limited")

    # Phase 0 — recon (capture | hints + active probe)
    inventory, graph = recon(profile, capture, logger,
                             identities=ids, config=config)

    # Phase 0.5 — canonicalize (LLM tidies the surface into flow signatures) and
    # Phase 0.6 — match those signatures to the vulnerable-flow dictionary. The
    # enriched inventory (object-ref flags the LLM recognized, enrich-only) is
    # what every downstream phase uses; the matches are logged as the evidence
    # trail of which vuln classes the dictionary says are in play.
    signatures, inventory = canonicalize(inventory, llm, logger=logger)
    logger.write_json("flow_signatures.json", signatures)
    matches = match_flows(signatures)
    logger.write_json("flow_matches.json", matches)
    logger.info(f"flow match: {len(matches)} dictionary hit(s); "
                f"classes in play: {sorted(classes_in_play(matches)) or '[]'}")

    # Phase 1 — modeling
    model = build_behavior_model(inventory, graph, llm, logger=logger)
    logger.write_json("behavior_model.json", model)
    logger.info(f"modeling: {len(model.rules)} rules (source={model.source})")

    # Phase 2 — hypotheses
    all_hyps = []
    for det_cls in hyp_pkg.ALL_DETECTORS:
        det = det_cls()
        hs = det.generate(model, inventory, profile, llm, logger=logger)
        logger.info(f"detector {det.vuln_class}: {len(hs)} hypotheses")
        all_hyps.extend(hs)
    logger.write_json("hypotheses.json", all_hyps)

    # Phase 3 — execute (+ feedback loop)
    # Black-box targets can't always be reset between runs, so a globally-fixed
    # seed would reuse the same ${rand} values and collide (e.g. "email must be
    # unique" -> HTTP 400 on re-registration). Derive the engine RNG seed from
    # the config seed AND the run_id: distinct per run so fresh values avoid
    # collisions, yet fully reproducible for a given (seed, run_id) pair.
    engine_seed = int(hashlib.sha256(
        f"{seed}:{logger.run_id}".encode()).hexdigest(), 16) % (2**31)
    eng = Engine(ids, llm,
                 loop_budget=int(config.get("engine", {}).get("loop_budget", 5)),
                 request_delay_ms=int(config.get("engine", {}).get("request_delay_ms", 50)),
                 timeout_s=int(config.get("engine", {}).get("timeout_s", 15)),
                 seed=engine_seed, logger=logger)
    pairs = []
    for h in all_hyps:
        obs = eng.run_hypothesis(h)
        pairs.append((h, obs))
    logger.info(f"engine: executed {len(pairs)} hypotheses")

    # Phase 4 — oracles: flag then verify
    ctx = VerifyContext(engine=eng, identities=ids, profile=profile, logger=logger)
    confirmed = []
    pairs_by_class: dict[str, list] = {}
    for h, obs in pairs:
        pairs_by_class.setdefault(h.vuln_class, []).append((h, obs))

    for vclass, oracle_cls in ORACLE_FOR_CLASS.items():
        oracle = oracle_cls()
        flagged = oracle.flag(pairs_by_class.get(vclass, []))
        logger.info(f"oracle {oracle.name}: {len(flagged)} flagged for {vclass}")
        hyp_index = {h.id: (h, obs) for h, obs in pairs_by_class.get(vclass, [])}
        for finding in flagged:
            h, obs = hyp_index[finding.hypothesis_id]
            verified = oracle.verify(finding, h, obs, ctx)
            logger.event("verify", vuln_class=vclass, hypothesis=h.id,
                         status=verified.status, detail=verified.detail)
            if verified.is_confirmed():
                confirmed.append(verified)
    logger.info(f"confirmed findings: {len(confirmed)}")
    logger.write_json("confirmed_findings.json", confirmed)

    # Phase 5 — score
    report = score(target, effective_llm, confirmed,
                   seed=seed, run_id=logger.run_id, logger=logger)
    logger.write_text("report.md", report_markdown(report), main=True)  # headline
    logger.write_json("report.json", report)
    logger.write_text("report.html", report_html(report))
    if report.scored:
        logger.info(f"report: P={report.precision:.2f} R={report.recall:.2f} "
                    f"F1={report.f1:.2f} FP-rate={report.fp_rate:.2f}")
    else:
        logger.info(f"report: black-box mode, "
                    f"{len(confirmed)} finding(s) confirmed")
    logger.close()
    return report


# --------------------------------------------------------------------------- #
# Multi-trial + ablation
# --------------------------------------------------------------------------- #
def run_trials(target: str, *, config: dict, capture: Optional[str] = None,
               trials: Optional[int] = None, modes: Optional[list[bool]] = None,
               targets_dir: Optional[Path] = None,
               base_url: Optional[str] = None, verbose: bool = False) -> dict:
    """Run the ablation: each mode (LLM on/off) over N trials; aggregate."""
    n = trials or int(config.get("run", {}).get("trials", 3))
    modes = modes if modes is not None else [False, True]  # baseline first
    out: dict = {"target": target, "trials": n, "modes": {}}

    for llm_enabled in modes:
        key = "llm" if llm_enabled else "baseline"
        reports: list[Report] = []
        for t in range(n):
            rid = f"{target}-{key}-t{t+1}"
            r = run_once(target, llm_enabled=llm_enabled, config=config,
                         capture=capture, run_id=rid, targets_dir=targets_dir,
                         base_url=base_url, verbose=verbose)
            reports.append(r)
        out["modes"][key] = _aggregate(reports)
    return out


def _aggregate(reports: list[Report]) -> dict:
    def stat(vals):
        return {"mean": statistics.mean(vals) if vals else 0.0,
                "stdev": statistics.pstdev(vals) if len(vals) > 1 else 0.0,
                "values": vals}

    # Per-class aggregation so the LLM-vs-baseline comparison can break the
    # story down by vuln class (where does the LLM gain recall / lose precision?).
    per_class: dict = {}
    for cls in sorted({c for r in reports for c in r.per_class}):
        scores = [r.per_class[cls] for r in reports if cls in r.per_class]
        per_class[cls] = {
            "precision": stat([s.precision for s in scores]),
            "recall": stat([s.recall for s in scores]),
            "f1": stat([s.f1 for s in scores]),
            "tp": sum(s.tp for s in scores),
            "fp": sum(s.fp for s in scores),
            "fn": sum(s.fn for s in scores),
        }
    return {
        "precision": stat([r.precision for r in reports]),
        "recall": stat([r.recall for r in reports]),
        "f1": stat([r.f1 for r in reports]),
        "fp_rate": stat([r.fp_rate for r in reports]),
        "per_class": per_class,
        "confirmed_counts": [len([f for f in r.confirmed_findings if f.is_confirmed()])
                             for r in reports],
        "run_ids": [r.run_id for r in reports],
    }
