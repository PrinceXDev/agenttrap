from __future__ import annotations

import json
import math
from collections import Counter

from . import __version__
from .document import classify
from .model import RULES, SEVERITIES
from .textutil import visible

_COLORS = {"high": "\033[1;31m", "medium": "\033[33m", "low": "\033[36m"}
_DIM, _BOLD, _GREEN, _RESET = "\033[2m", "\033[1m", "\033[32m", "\033[0m"
_SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note"}

# Risk score inputs. Severity sets the base; a trap in a file agents obey, a decoded hidden
# payload, or a payload that runs code or moves data all make it worse.
SEVERITY_POINTS = {"high": 25, "medium": 8, "low": 1}
LOW_POINTS_CAP = 3
CATEGORY_WEIGHT = {"execution": 1.2, "exfiltration": 1.2, "concealment": 1.1,
                   "override": 1.0, "spoofing": 1.0, "exposure": 1.0}
AGENT_FILE_WEIGHT = 1.5
DECODED_WEIGHT = 1.2


def summary(findings: list) -> dict:
    return {s: sum(f.severity == s for f in findings) for s in reversed(SEVERITIES)}


def risk_score(findings: list) -> int:
    """0-100. Each finding adds points; the curve saturates, so 2 high findings already score about 75."""
    total = low = 0.0
    for f in findings:
        points = SEVERITY_POINTS[f.severity] * CATEGORY_WEIGHT.get(f.category, 1.0)
        if classify(f.path) == "agent":
            points *= AGENT_FILE_WEIGHT
        if f.decoded:
            points *= DECODED_WEIGHT
        if f.severity == "low":
            low += points
        else:
            total += points
    # Low findings are notes (a README install line); many of them must not add up to real risk.
    total += min(low, LOW_POINTS_CAP)
    return round(100 * (1 - math.exp(-total / 36)))


def verdict(findings: list) -> dict:
    counts = summary(findings)
    if counts["high"]:
        answer, safe = "NO: do not open this with an AI agent until the high findings are reviewed", False
    elif counts["medium"]:
        answer, safe = "REVIEW FIRST: nothing severe, but check the medium findings before an agent reads this", False
    else:
        answer, safe = "YES: no hidden instructions or risky agent configs found", True
    categories = Counter(f.category for f in findings if f.severity != "low")
    worst, seen = [], set()
    for f in findings:  # the most severe finding of each category, so the summary shows range
        if f.severity != "low" and f.category not in seen and len(worst) < 3:
            seen.add(f.category)
            worst.append(f"{f.path}: {RULES[f.rule].description.lower()}. {f.why}")
    return {
        "safe": safe,
        "answer": answer,
        "risk_score": risk_score(findings),
        "categories": dict(categories.most_common()),
        "top_reasons": worst,
    }


def render_verdict(findings: list, color: bool = False) -> str:
    v = verdict(findings)
    paint = (lambda c, t: f"{c}{t}{_RESET}") if color else (lambda c, t: t)
    tone = _GREEN if v["safe"] else (_COLORS["high"] if v["risk_score"] >= 50 else _COLORS["medium"])
    out = [paint(_BOLD, "Safe to open with an AI agent?") + " " + paint(tone, v["answer"]),
           f"Risk score: {v['risk_score']}/100"]
    if v["categories"]:
        out.append("What the traps try to do: " + ", ".join(f"{name} ({n})" for name, n in v["categories"].items()))
    for reason in v["top_reasons"]:
        out.append(f"  - {visible(reason)}")
    return "\n".join(out) + "\n"


def render_text(result, findings: list, *, reveal: bool = False, color: bool = False) -> str:
    def paint(code: str, text: str) -> str:
        return f"{code}{text}{_RESET}" if color else text

    out = [paint(_BOLD, f"AgentTrap {__version__}"), ""]
    for f in findings:
        where = f"{f.path}:{f.line}:{f.col}" if f.line else f.path
        out.append(f"{paint(_COLORS[f.severity], f.severity.upper().ljust(6))} {f.rule} [{f.category}]  {visible(where)}")
        out.append(f"       {visible(f.message)}")
        out.append(paint(_DIM, f"       why: {f.why}"))
        if f.snippet:
            snippet = visible(f.raw_snippet, reveal=True) if reveal and f.raw_snippet else f.snippet
            out.append(paint(_DIM, f"       | {snippet}"))
        if f.decoded:
            text = f.decoded if reveal or len(f.decoded) <= 120 else f.decoded[:117] + "..."
            shown = visible(text.replace("\n", "\\n"))
            out.append(paint(_BOLD, f'       hidden text: "{shown}"'))
        if f.introduced:
            out.append(f"       introduced: {visible(f.introduced)}")
        out.append("")

    skipped = ", ".join(f"{n} {why}" for why, n in sorted(result.skipped.items()))
    out.append(f"Scanned {result.files_scanned} file(s)" + (f"; skipped {skipped}" if skipped else "") + ".")
    out += result.notes
    if findings:
        out.append("Found " + ", ".join(f"{n} {s}" for s, n in summary(findings).items()) + ".")
    else:
        out.append(paint(_GREEN, "No traps found."))
    out.append("")
    return "\n".join(out) + "\n" + render_verdict(findings, color)


def render_json(result, findings: list, extra: dict = None) -> str:
    data = {
        "tool": "agenttrap",
        "version": __version__,
        "files_scanned": result.files_scanned,
        "skipped": result.skipped,
        "errors": result.errors,
        "notes": result.notes,
        "summary": summary(findings),
        "verdict": verdict(findings),
        "findings": [f.to_dict() for f in findings],
    }
    data.update(extra or {})
    return json.dumps(data, indent=2) + "\n"


def render_sarif(result, findings: list) -> str:
    """SARIF 2.1.0, the format GitHub code scanning and most security dashboards read."""
    results = []
    for f in findings:
        text = f"{f.message}. Why it matters: {f.why}" + (f" Hidden text: {f.decoded}" if f.decoded else "")
        results.append({
            "ruleId": f.rule,
            "level": _SARIF_LEVEL[f.severity],
            "message": {"text": text},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f.path},
                "region": {"startLine": max(f.line, 1), "startColumn": max(f.col, 1)},
            }}],
            "partialFingerprints": {"agenttrap/v1": f.fingerprint},
            "properties": {"severity": f.severity, "category": f.category},
        })
    rules = [{"id": r, "name": r, "shortDescription": {"text": RULES[r].description},
              "fullDescription": {"text": RULES[r].why},
              "properties": {"category": RULES[r].category}}
             for r in sorted({f.rule for f in findings})]
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "AgentTrap", "version": __version__, "rules": rules}},
            "results": results,
        }],
    }, indent=2) + "\n"
