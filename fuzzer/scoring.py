"""Phase 5 — black-box scoring (§9).

The tool runs fully black-box: there is no answer key. Scoring therefore does
not fabricate precision/recall/FP against nothing — it records how many findings
each oracle *confirmed* per class (each one a real, reproducible effect proven by
a live re-run) and lists them with evidence. The report is always flagged
unscored so every renderer shows discoveries instead of metrics.
"""
from __future__ import annotations

import html

from .models import ClassScore, Finding, Report


def score(target: str, llm_enabled: bool, confirmed: list[Finding],
          *, seed: int = 0, run_id: str = "", logger=None) -> Report:
    classes = sorted({f.vuln_class for f in confirmed})
    per_class: dict[str, ClassScore] = {}
    for c in classes:
        confirmed_c = [f for f in confirmed
                       if f.vuln_class == c and f.is_confirmed()]
        # tp carries the confirmed count; fp/fn stay 0 — there is nothing to
        # compare against. `scored=False` makes renderers read tp as a count.
        per_class[c] = ClassScore(tp=len(confirmed_c), fp=0, fn=0)
        if logger:
            logger.event("score_class", vuln_class=c,
                         confirmed=len(confirmed_c), scored=False)

    return Report(target=target, llm_enabled=llm_enabled, per_class=per_class,
                  confirmed_findings=confirmed, seed=seed, run_id=run_id,
                  scored=False)


def _loci(findings: list[Finding]) -> list[tuple[str, str, str, str, str]]:
    """Per confirmed finding: (class, endpoint, parameter/field, abusive value, oracle).

    Falls back to the finding's request evidence when an oracle left no locus,
    so the table is never empty for a confirmed vuln.
    """
    rows = []
    for f in findings:
        loc = f.locus or {}
        endpoint = loc.get("endpoint") or ""
        if not endpoint:  # derive from whatever request evidence exists
            req = (f.evidence.get("request") or f.evidence.get("attacker_request")
                   or f.evidence.get("mutating_request") or {})
            endpoint = f"{req.get('method','')} {req.get('url','')}".strip()
        param = str(loc.get("param") or "—")
        value = "" if loc.get("value") is None else str(loc.get("value"))
        rows.append((f.vuln_class, endpoint, param, value, f.oracle))
    return rows


def _snippet(obj, n: int = 220) -> str:
    s = str(obj)
    return s if len(s) <= n else s[:n] + "…"


def report_markdown(report: Report) -> str:
    lines = [
        f"# Fuzzer report — {report.target}",
        "",
        f"- Run id: `{report.run_id}`",
        f"- LLM: **{'enabled' if report.llm_enabled else 'disabled (baseline)'}**",
        f"- Seed: `{report.seed}`",
        "",
    ]
    conf = [f for f in report.confirmed_findings if f.is_confirmed()]
    if not report.scored:
        # Black-box mode: no answer key → no P/R/FP, just confirmed findings.
        lines += [
            "> **Black-box mode.** No answer key was supplied, "
            "so precision/recall/FP are not computed. Below are the findings the "
            "oracles confirmed with a live re-run — each is a real, reproducible "
            "effect, not a labelled hit.",
            "",
            "## Confirmed findings per class",
            "",
            "| class | confirmed |",
            "|---|---|",
        ]
        for c, s in sorted(report.per_class.items()):
            lines.append(f"| {c} | {s.tp} |")
        lines.append(f"| **total** | {len(conf)} |")
        lines.append("")
    else:
        lines += [
            "## Metrics per vuln class",
            "",
            "| class | TP | FP | FN | precision | recall | F1 |",
            "|---|---|---|---|---|---|---|",
        ]
        for c, s in sorted(report.per_class.items()):
            lines.append(f"| {c} | {s.tp} | {s.fp} | {s.fn} | "
                         f"{s.precision:.2f} | {s.recall:.2f} | {s.f1:.2f} |")
        t = report.totals
        lines += [
            f"| **total** | {t.tp} | {t.fp} | {t.fn} | "
            f"{report.precision:.2f} | {report.recall:.2f} | {report.f1:.2f} |",
            "",
            f"Overall FP-rate: {report.fp_rate:.2f}",
            "",
        ]

    # --- vulnerable surface: endpoints + candidate parameters/fields --------- #
    lines += ["## Vulnerable endpoints & candidate parameters", ""]
    if not conf:
        lines += ["_No vulnerable endpoint confirmed._", ""]
    else:
        lines += ["| class | endpoint | parameter / field | abusive value | oracle |",
                  "|---|---|---|---|---|"]
        for cls, ep, param, val, oracle in _loci(conf):
            lines.append(f"| {cls} | `{ep}` | `{param}` | `{val}` | {oracle} |")
        lines.append("")

    # --- confirmed findings with attached evidence --------------------------- #
    lines += ["## Confirmed findings (with evidence)", ""]
    if not conf:
        lines.append("_None confirmed._")
    for f in conf:
        loc = f.locus or {}
        lines.append(f"### {f.vuln_class} — {f.hypothesis_id}")
        lines.append(f"- oracle: `{f.oracle}`")
        if loc.get("endpoint"):
            lines.append(f"- endpoint: `{loc['endpoint']}`")
        if loc.get("param"):
            lines.append(f"- candidate parameter/field: `{loc['param']}`"
                         + (f" = `{loc.get('value')}`" if loc.get("value") is not None else ""))
        lines.append(f"- detail: {f.detail}")
        if f.repro_steps:
            lines.append("- repro:")
            lines += [f"  {i+1}. {s}" for i, s in enumerate(f.repro_steps)]
        if f.evidence:
            lines.append("- evidence:")
            lines.append("")
            lines.append("  ```json")
            for k, v in f.evidence.items():
                lines.append(f"  {k}: {_snippet(v, 400)}")
            lines.append("  ```")
        lines.append("")
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Terminal rendering — the same findings, colored & boxed for the console (§9).
# --------------------------------------------------------------------------- #
_T = {"reset": "\033[0m", "head": "\033[1;36m", "ok": "\033[1;32m",
      "ep": "\033[94m", "param": "\033[33m", "dim": "\033[90m",
      "warn": "\033[33m", "bad": "\033[31m"}


def report_terminal(report: Report, color: bool = True) -> str:
    def c(key, s):
        return f"{_T[key]}{s}{_T['reset']}" if color else s

    conf = [f for f in report.confirmed_findings if f.is_confirmed()]
    t = report.totals
    out = [
        "",
        c("head", f"╔══ Findings — {report.target} "
                  f"({'LLM' if report.llm_enabled else 'baseline'}) ══"),
        c("head", f"║ run {report.run_id}  seed {report.seed}"),
    ]
    if not report.scored:
        out.append(c("head", f"║ black-box mode — "
                             f"{len(conf)} finding(s) confirmed, not scored"))
    else:
        out.append(c("head", f"║ P={report.precision:.2f}  R={report.recall:.2f}  "
                            f"F1={report.f1:.2f}  FP-rate={report.fp_rate:.2f}  "
                            f"(TP={t.tp} FP={t.fp} FN={t.fn})"))
    out.append(c("head", "╚" + "═" * 46))

    # Per-class line
    for cls, s in sorted(report.per_class.items()):
        if not report.scored:
            mark = c("ok", "●") if s.tp else c("dim", "·")
            out.append(f"  {mark} {cls:16s} confirmed={s.tp}")
            continue
        mark = c("ok", "✔") if s.tp else (c("bad", "✗") if s.fn else c("dim", "·"))
        out.append(f"  {mark} {cls:16s} TP={s.tp} FP={s.fp} FN={s.fn}  "
                   f"P={s.precision:.2f} R={s.recall:.2f}")

    # Vulnerable surface
    out.append("")
    out.append(c("head", "Vulnerable endpoints & candidate parameters"))
    if not conf:
        out.append(c("warn", "  (none confirmed)"))
    else:
        for cls, ep, param, val, oracle in _loci(conf):
            valtxt = f" = {c('param', val)}" if val else ""
            out.append(f"  {c('ok','●')} {cls:14s} {c('ep', ep)}")
            out.append(f"      param/field: {c('param', param)}{valtxt}"
                       f"   {c('dim', '[oracle: ' + oracle + ']')}")

    # Evidence per finding (first repro line + key evidence snippet)
    out.append("")
    out.append(c("head", "Confirmed findings (evidence)"))
    if not conf:
        out.append(c("dim", "  none"))
    for f in conf:
        out.append(f"  {c('ok','▸')} {f.vuln_class} / {f.hypothesis_id}: {f.detail}")
        for step in f.repro_steps:
            out.append(c("dim", f"      ↳ {step}"))
    out.append("")
    return "\n".join(out)


# --------------------------------------------------------------------------- #
# HTML rendering — a self-contained, offline report.html (same data as .md).
# --------------------------------------------------------------------------- #
_HTML_CSS = """
:root{--bg:#ffffff;--fg:#1a1a1a;--muted:#6b7280;--line:#e5e7eb;
  --card:#f9fafb;--accent:#2563eb;--ok:#16a34a;--bad:#dc2626;--warn:#d97706;
  --code:#f3f4f6;--codefg:#111827;--chip:#eef2ff;--chipfg:#3730a3;}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){
  --bg:#0f1115;--fg:#e5e7eb;--muted:#9ca3af;--line:#272b33;--card:#161a21;
  --accent:#60a5fa;--ok:#4ade80;--bad:#f87171;--warn:#fbbf24;
  --code:#1b2027;--codefg:#e5e7eb;--chip:#1e293b;--chipfg:#93c5fd;}}
:root[data-theme=dark]{--bg:#0f1115;--fg:#e5e7eb;--muted:#9ca3af;--line:#272b33;
  --card:#161a21;--accent:#60a5fa;--ok:#4ade80;--bad:#f87171;--warn:#fbbf24;
  --code:#1b2027;--codefg:#e5e7eb;--chip:#1e293b;--chipfg:#93c5fd;}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);
  font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;}
.wrap{max-width:900px;margin:0 auto;padding:32px 16px 64px;}
h1{font-size:1.6rem;margin:0 0 4px;}
h2{font-size:1.2rem;margin:36px 0 12px;border-bottom:1px solid var(--line);padding-bottom:6px;}
h3{font-size:1.02rem;margin:22px 0 6px;}
.meta{color:var(--muted);font-size:.9rem;margin-bottom:8px;}
.meta code{background:var(--code);color:var(--codefg);padding:1px 6px;border-radius:5px;}
.note{background:var(--card);border:1px solid var(--line);border-left:4px solid var(--warn);
  padding:12px 16px;border-radius:8px;margin:16px 0;color:var(--fg);}
table{border-collapse:collapse;width:100%;margin:10px 0;font-size:.92rem;}
th,td{border:1px solid var(--line);padding:7px 10px;text-align:left;vertical-align:top;}
th{background:var(--card);font-weight:600;}
tr.total td{font-weight:700;background:var(--card);}
code,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;}
td code{background:var(--code);color:var(--codefg);padding:1px 6px;border-radius:5px;}
.chip{display:inline-block;background:var(--chip);color:var(--chipfg);
  padding:1px 8px;border-radius:999px;font-size:.8rem;font-weight:600;}
.finding{background:var(--card);border:1px solid var(--line);border-radius:10px;
  padding:14px 18px;margin:14px 0;}
.finding .kv{color:var(--muted);font-size:.9rem;margin:2px 0;}
.repro{margin:8px 0 0;padding-left:20px;}
.repro li{margin:2px 0;}
pre{background:var(--code);color:var(--codefg);padding:12px 14px;border-radius:8px;
  overflow:auto;font-size:.85rem;margin:8px 0 0;white-space:pre-wrap;word-break:break-word;}
.ok{color:var(--ok)}.bad{color:var(--bad)}.muted{color:var(--muted)}
.empty{color:var(--muted);font-style:italic;}
"""


def _esc(x) -> str:
    return html.escape(str(x), quote=True)


def report_html(report: Report) -> str:
    """A standalone HTML report: no external assets, same content as report.md."""
    conf = [f for f in report.confirmed_findings if f.is_confirmed()]
    mode = "LLM-assisted" if report.llm_enabled else "baseline (no LLM)"
    p: list[str] = []
    p.append("<!doctype html><html lang='en'><head><meta charset='utf-8'>")
    p.append("<meta name='viewport' content='width=device-width,initial-scale=1'>")
    p.append(f"<title>Fuzzer report — {_esc(report.target)}</title>")
    p.append(f"<style>{_HTML_CSS}</style></head><body><div class='wrap'>")

    p.append(f"<h1>Fuzzer report — {_esc(report.target)}</h1>")
    p.append(
        f"<div class='meta'>Run <code>{_esc(report.run_id)}</code> · "
        f"LLM <strong>{'enabled' if report.llm_enabled else 'disabled'}</strong> "
        f"({_esc(mode)}) · seed <code>{_esc(report.seed)}</code></div>"
    )

    # --- metrics block or black-box note ------------------------------------- #
    if not report.scored:
        p.append(
            "<div class='note'><strong>Black-box mode.</strong> "
            "No answer key was supplied, so precision/recall/FP are not computed. "
            "The findings below were each confirmed by a live re-run — real, "
            "reproducible effects, not labelled hits.</div>"
        )
        p.append("<h2>Confirmed findings per class</h2>")
        p.append("<table><tr><th>class</th><th>confirmed</th></tr>")
        for c, s in sorted(report.per_class.items()):
            p.append(f"<tr><td>{_esc(c)}</td><td>{s.tp}</td></tr>")
        p.append(f"<tr class='total'><td>total</td><td>{len(conf)}</td></tr></table>")
    else:
        p.append("<h2>Metrics per vuln class</h2>")
        p.append("<table><tr><th>class</th><th>TP</th><th>FP</th><th>FN</th>"
                 "<th>precision</th><th>recall</th><th>F1</th></tr>")
        for c, s in sorted(report.per_class.items()):
            p.append(f"<tr><td>{_esc(c)}</td><td>{s.tp}</td><td>{s.fp}</td>"
                     f"<td>{s.fn}</td><td>{s.precision:.2f}</td>"
                     f"<td>{s.recall:.2f}</td><td>{s.f1:.2f}</td></tr>")
        t = report.totals
        p.append(f"<tr class='total'><td>total</td><td>{t.tp}</td><td>{t.fp}</td>"
                 f"<td>{t.fn}</td><td>{report.precision:.2f}</td>"
                 f"<td>{report.recall:.2f}</td><td>{report.f1:.2f}</td></tr></table>")
        p.append(f"<div class='meta'>Overall FP-rate: {report.fp_rate:.2f}</div>")

    # --- vulnerable surface -------------------------------------------------- #
    p.append("<h2>Vulnerable endpoints &amp; candidate parameters</h2>")
    if not conf:
        p.append("<p class='empty'>No vulnerable endpoint confirmed.</p>")
    else:
        p.append("<table><tr><th>class</th><th>endpoint</th>"
                 "<th>parameter / field</th><th>abusive value</th><th>oracle</th></tr>")
        for cls, ep, param, val, oracle in _loci(conf):
            p.append(f"<tr><td><span class='chip'>{_esc(cls)}</span></td>"
                     f"<td><code>{_esc(ep)}</code></td>"
                     f"<td><code>{_esc(param)}</code></td>"
                     f"<td><code>{_esc(val)}</code></td>"
                     f"<td>{_esc(oracle)}</td></tr>")
        p.append("</table>")

    # --- confirmed findings with evidence ------------------------------------ #
    p.append("<h2>Confirmed findings (with evidence)</h2>")
    if not conf:
        p.append("<p class='empty'>None confirmed.</p>")
    for f in conf:
        loc = f.locus or {}
        p.append("<div class='finding'>")
        p.append(f"<h3><span class='chip'>{_esc(f.vuln_class)}</span> "
                 f"{_esc(f.hypothesis_id)}</h3>")
        p.append(f"<div class='kv'>oracle: <code>{_esc(f.oracle)}</code></div>")
        if loc.get("endpoint"):
            p.append(f"<div class='kv'>endpoint: <code>{_esc(loc['endpoint'])}</code></div>")
        if loc.get("param"):
            valtxt = (f" = <code>{_esc(loc.get('value'))}</code>"
                      if loc.get("value") is not None else "")
            p.append(f"<div class='kv'>candidate parameter/field: "
                     f"<code>{_esc(loc['param'])}</code>{valtxt}</div>")
        if f.detail:
            p.append(f"<div class='kv'>detail: {_esc(f.detail)}</div>")
        if f.repro_steps:
            p.append("<ol class='repro'>")
            for s in f.repro_steps:
                p.append(f"<li>{_esc(s)}</li>")
            p.append("</ol>")
        if f.evidence:
            ev = "\n".join(f"{_esc(k)}: {_esc(_snippet(v, 600))}"
                           for k, v in f.evidence.items())
            p.append(f"<pre>{ev}</pre>")
        p.append("</div>")

    p.append("</div></body></html>")
    return "\n".join(p)
