"""Logic oracle — total/price integrity for stateful business flows.

Pairs with the `flow_logic` detector. The confirmation question is deterministic
and app-agnostic: after a tampered business parameter is ACCEPTED by the server,
is the server-computed order total still internally consistent
(total == subtotal + tax + shipping - discount) and non-negative?

The `totals` step's response is read two ways, picked by its actual shape (a
server-rendered HTML/template app vs a JSON REST API return different things):
  * text/HTML — scan for a rendered totals block and zip visible labels
    ("Subtotal", "Total", ...) to the money token after each one.
  * parsed JSON — walk the object for keys matching the same canonical
    categories by name (e.g. `grand_total`, `payable`), never descending into
    a list, so a per-line-item field inside an array of cart rows/products can
    never be mistaken for a summary total.
Either path returns {} (abstain) rather than guess when it can't find enough
to make an arithmetic claim.

flag()  — cheap: on a tamper the server accepted (2xx on the mutated step), the
          totals read is parseable yet arithmetically broken or negative.
verify()— deterministic live differential: re-run the HONEST baseline flow (from
          the profile recipe) and the tampered flow. Confirm only when the honest
          baseline parses as consistent (so the parser works on this app), the
          server accepted the tamper, and the tampered total is inconsistent or
          nonsensical. Anything else demotes to false_positive. A flag is never
          trusted on its own.
"""
from __future__ import annotations

import copy
import re
from typing import Any

from ..models import Finding, Hypothesis, Observation
from .base import OraclePair, VerifyContext

# Canonical total components we can reason about arithmetically.
_LABELS = {
    "subtotal": "subtotal",
    "sub total": "subtotal",
    "sub-total": "subtotal",
    "tax": "tax",
    "vat": "tax",
    "gst": "tax",
    "shipping": "shipping",
    "delivery": "shipping",
    "discount": "discount",
    "grand total": "total",
    "order total": "total",
    "total": "total",
}
# Longest-first so "grand total" wins over "total", "subtotal" over "total".
_LABEL_ALTS = sorted(_LABELS, key=len, reverse=True)
_LABEL_RE = re.compile("|".join(re.escape(x) for x in _LABEL_ALTS), re.I)
# Capture an optional minus sign on either side of the currency symbol so a
# negative line item ("-$50.00" / "$-50.00") is read as negative, not positive.
# The cents part is optional so apps that render whole-dollar totals ("$100",
# "$-100") are read too; a money token must then carry EITHER a currency symbol
# OR a decimal part, so a bare integer elsewhere in the window (a quantity, an
# item count) is not mistaken for an amount. Groups: 1=minus-before-$, 2=$,
# 3=minus-after-$, 4=number.
_MONEY_RE = re.compile(r"(-)?\s*(\$)?\s*(-)?\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)")
_TOL = 0.02  # two cents: absorb rounding, reject real manipulation


class LogicOracle:
    name = "logic"

    # -------------------------------------------------------------- flag #
    def flag(self, pairs: list[OraclePair]) -> list[Finding]:
        findings: list[Finding] = []
        for hyp, obs in pairs:
            if hyp.vuln_class != "flow_logic":
                continue
            plan = hyp.mutation.get("plan") or []
            mut = self._mutated_obs(hyp, obs, plan)
            if not (mut and 200 <= mut.response.status < 300):
                continue                       # server rejected the tamper
            amounts = _parse_amounts_any(self._totals_payload(plan, obs))
            if not amounts:
                continue                       # nothing to judge
            if _consistent(amounts) is False or _nonsensical(amounts):
                findings.append(Finding(
                    hypothesis_id=hyp.id, vuln_class=hyp.vuln_class,
                    status="flagged", oracle=self.name,
                    evidence={"mutated": _req_resp(mut), "totals": amounts},
                    detail=(f"server accepted {hyp.mutation['mutate']['field']}="
                            f"{hyp.mutation['mutate']['value']} and produced an "
                            f"inconsistent total {amounts}"),
                ))
        return findings

    # ------------------------------------------------------------ verify #
    def verify(self, finding: Finding, hyp: Hypothesis,
               observations: list[Observation], ctx: VerifyContext) -> Finding:
        order = (ctx.profile.hints.get("flows") or {}).get("order")
        if not order:
            finding.status = "false_positive"
            finding.detail = "no order recipe to replay"
            return finding

        # Honest baseline — same recipe, no mutation.
        base_plan = copy.deepcopy(order)
        base_obs = ctx.engine._execute_plan(base_plan, {}, hyp)
        base_amounts = _parse_amounts_any(self._totals_payload(base_plan, base_obs))

        # Tampered replay — mutation already baked in by _plan_for.
        tamper_plan = ctx.engine._plan_for(hyp)
        tamper_obs = ctx.engine._execute_plan(tamper_plan, {}, hyp)
        mut = self._mutated_obs(hyp, tamper_obs, tamper_plan)
        tamper_amounts = _parse_amounts_any(self._totals_payload(tamper_plan, tamper_obs))

        accepted = bool(mut and 200 <= mut.response.status < 300)
        # The honest baseline must itself be sane. If it is already negative the
        # totals are polluted by earlier state (e.g. a session cart that keeps
        # accumulating across replays), so a negative tampered total cannot be
        # attributed to the value under test.
        base_ok = (_consistent(base_amounts) is True
                   and not _nonsensical(base_amounts))
        tamper_bad = bool(tamper_amounts) and (
            _consistent(tamper_amounts) is False or _nonsensical(tamper_amounts))

        field = hyp.mutation["mutate"]["field"]
        value = hyp.mutation["mutate"]["value"]
        finding.evidence = {
            "baseline_totals": base_amounts,
            "tampered_totals": tamper_amounts,
            "mutated": _req_resp(mut) if mut else None,
            "field": field, "value": value,
        }
        if base_ok and accepted and tamper_bad:
            finding.status = "confirmed"
            finding.locus = {
                "endpoint": (mut.request.method + " " + mut.request.url) if mut else "",
                "param": field, "value": value,
            }
            finding.detail = (
                f"total integrity broken: server accepted {field}={value}; "
                f"baseline {base_amounts} is consistent but tampered "
                f"{tamper_amounts} is not (total != subtotal + tax)")
            finding.repro_steps = [
                f"{a.get('method', 'GET')} {a.get('path')}" for a in tamper_plan]
        else:
            finding.status = "false_positive"
            finding.detail = (f"base_ok={base_ok} accepted={accepted} "
                              f"tamper_bad={tamper_bad} base={base_amounts} "
                              f"tamper={tamper_amounts}")
        return finding

    # ------------------------------------------------------------ helpers #
    @staticmethod
    def _mutated_obs(hyp: Hypothesis, obs: list[Observation], plan: list[dict]):
        step = (hyp.mutation.get("mutate") or {}).get("step")
        idx = next((i for i, a in enumerate(plan) if a.get("name") == step), None)
        if idx is not None and idx < len(obs):
            return obs[idx]
        field = (hyp.mutation.get("mutate") or {}).get("field")
        value = (hyp.mutation.get("mutate") or {}).get("value")
        for o in obs:
            b = o.request.body
            if isinstance(b, dict) and b.get(field) == value:
                return o
        return None

    @staticmethod
    def _totals_payload(plan: list[dict], obs: list[Observation]):
        """The `totals` step's raw response body — str (HTML/text) or a parsed
        JSON dict/list, whichever the server actually returned. Dispatched to
        the matching parser by `_parse_amounts_any`."""
        idx = next((i for i, a in enumerate(plan) if a.get("totals")), None)
        if idx is None or idx >= len(obs):
            return None
        return obs[idx].response.body


# --------------------------------------------------------------------------- #
# amount parsing & arithmetic (deterministic, target-agnostic best-effort)
# --------------------------------------------------------------------------- #

# JSON-field equivalent of _LABELS, for a REST API whose totals step returns
# parsed JSON rather than a rendered totals block (no visible "Subtotal:" /
# "Total:" text for the regex path to anchor on). Keyed by normalized field
# name (letters+digits only, lowercased) so "sub_total", "subTotal" and
# "SubTotal" all match "subtotal". Same target-agnostic billing vocabulary as
# _LABELS — generic terms common across e-commerce/payment JSON APIs, not
# modeled on any one app's schema.
_JSON_FIELD_LABELS = {
    "subtotal": "subtotal", "itemstotal": "subtotal", "itemtotal": "subtotal",
    "tax": "tax", "vat": "tax", "gst": "tax", "taxamount": "tax",
    "shipping": "shipping", "shippingfee": "shipping", "shippingcost": "shipping",
    "delivery": "shipping", "deliveryfee": "shipping",
    "discount": "discount", "discountamount": "discount",
    "coupondiscount": "discount",
    "total": "total", "grandtotal": "total", "ordertotal": "total",
    "totalamount": "total", "finalamount": "total", "netamount": "total",
    "payable": "total", "amountdue": "total", "amountpayable": "total",
}


def _normalize_key(k: str) -> str:
    return re.sub(r"[^a-z0-9]", "", k.lower())


def _parse_amounts_json(node: Any, depth: int = 4) -> dict:
    """Walk a parsed JSON totals response for canonical {subtotal, tax,
    shipping, discount, total} fields, matched by normalized key name.

    Only descends into nested dicts, never into a list — a wrapper shape like
    `{"data": {"item": {...}}}` is still reached, but a per-line-item field
    inside an array of cart rows/products (e.g. each row's own "total") can
    never be mistaken for the summary total. First occurrence of each
    canonical category wins, mirroring the text-label parser below.
    """
    found: dict[str, float] = {}

    def walk(n: Any, d: int) -> None:
        if d < 0 or not isinstance(n, dict):
            return
        for k, v in n.items():
            if isinstance(v, dict):
                walk(v, d - 1)
            elif isinstance(v, (int, float)) and not isinstance(v, bool):
                canon = _JSON_FIELD_LABELS.get(_normalize_key(k))
                if canon and canon not in found:
                    found[canon] = float(v)

    walk(node, depth)
    if "subtotal" not in found or "total" not in found:
        return {}
    return found


def _parse_amounts_any(body: Any) -> dict:
    """Dispatch to the JSON or text/HTML parser by the totals response's
    actual shape — whichever the server returned."""
    if isinstance(body, str):
        return _parse_amounts(body)
    if isinstance(body, (dict, list)):
        return _parse_amounts_json(body)
    return {}


def _parse_amounts(html: str) -> dict:
    """Extract {subtotal, tax, shipping, discount, total} from a totals block.

    E-commerce templates place labels and amounts either inline or in parallel
    columns, so we locate the smallest window that holds a 'subtotal' and a
    'total' label, then zip ordered labels to ordered money tokens. If the counts
    don't line up we return {} and the oracle abstains — never guess a total.
    """
    if not html:
        return {}
    # Strip tags first: labels/amounts live in visible text, while class names
    # like "cart-totals-subtotal" would otherwise match as phantom labels.
    text = re.sub(r"<[^>]+>", " ", html)
    text = re.sub(r"\s+", " ", text)
    # Anchor on the first subtotal label however it is spelled ("Subtotal",
    # "Sub Total", "Sub-Total") — templates differ, and a too-strict anchor
    # would make the oracle abstain on a perfectly readable totals block.
    anchor = re.search(r"sub[\s-]*total", text, re.I)
    if not anchor:
        return {}
    window = text[anchor.start():anchor.start() + 600]

    # Ordered label positions and ordered money positions in the window.
    label_hits = [(m.start(), m.end(), _LABELS[m.group(0).lower()])
                  for m in _LABEL_RE.finditer(window)]
    if len(label_hits) < 2:
        return {}
    money_hits: list[tuple[int, float]] = []
    for m in _MONEY_RE.finditer(window):
        num = m.group(4)
        # Only count a token that is unambiguously money: a currency symbol or a
        # decimal part. A bare integer (quantity, count) is skipped.
        if not m.group(2) and "." not in num:
            continue
        val = float(num.replace(",", ""))
        if m.group(1) or m.group(3):
            val = -val
        money_hits.append((m.start(), val))
    if not money_hits:
        return {}

    # Pair each summary label with the FIRST money token that falls after it and
    # before the NEXT label. This mirrors how totals blocks actually render
    # (<span>Subtotal</span><span>$X</span>) and, unlike a blind positional zip,
    # survives a *table* cart whose per-row price columns sit between the
    # 'Sub Total' column header and the grand 'Total'. We stop as soon as the
    # grand total is read: anything past it (footer nav, analytics scripts) is
    # never a summary amount, which also keeps a stray 'tax'/'total' word further
    # down the page from inventing a phantom component.
    out: dict[str, float] = {}
    for i, (_lstart, lend, canon) in enumerate(label_hits):
        nxt = label_hits[i + 1][0] if i + 1 < len(label_hits) else len(window)
        amt = next((v for pos, v in money_hits if lend <= pos < nxt), None)
        if amt is None:
            continue
        out.setdefault(canon, amt)  # first occurrence of each canonical label
        if canon == "total":
            break                    # grand total is the last summary line
    # Require at least subtotal + total to make an arithmetic claim.
    if "subtotal" not in out or "total" not in out:
        return {}
    return out


def _consistent(a: dict):
    """True / False if judgeable, else None."""
    if not a or "subtotal" not in a or "total" not in a:
        return None
    expected = (a["subtotal"] + a.get("tax", 0.0) + a.get("shipping", 0.0)
                - a.get("discount", 0.0))
    return abs(a["total"] - expected) <= _TOL


def _nonsensical(a: dict) -> bool:
    return any(isinstance(v, (int, float)) and v < 0 for v in a.values())


def _req_resp(o: Observation) -> dict:
    return {"method": o.request.method, "url": o.request.url,
            "status": o.response.status, "body": o.response.body}
