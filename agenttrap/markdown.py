"""--format markdown: a short report that reads well as a pull request comment."""
from __future__ import annotations

from . import __version__
from .explain import DETAILS
from .report import summary, verdict
from .textutil import visible

_ICON = {"high": "🔴", "medium": "🟠", "low": "🔵"}
MAX_ROWS = 50  # keeps the comment under GitHub's size limit on noisy repos


def _cell(text: str, limit: int = 160) -> str:
    text = visible(text).replace("\n", " ").replace("`", "'").replace("|", "\\|")
    return text if len(text) <= limit else text[:limit - 3] + "..."


def _table(rows: list) -> list:
    out = ["| Severity | Rule | Location | What |", "|---|---|---|---|"]
    for f in rows:
        where = f"{f.path}:{f.line}" if f.line else f.path
        out.append(f"| {_ICON[f.severity]} {f.severity} | `{f.rule}` | `{_cell(where, 80)}` | {_cell(f.message)} |")
    return out


def render_markdown(result, findings: list) -> str:
    v = verdict(findings)
    counts = summary(findings)
    out = [f"## AgentTrap {'✅' if v['safe'] else '🚨'} {_cell(v['answer'], 200)}", "",
           f"Risk score **{v['risk_score']}/100** · {result.files_scanned} file(s) scanned · "
           + (", ".join(f"{n} {s}" for s, n in counts.items() if n) or "no findings"), ""]
    serious = [f for f in findings if f.severity != "low"]
    notes = [f for f in findings if f.severity == "low"]
    if serious:
        out += _table(serious[:MAX_ROWS])
        if len(serious) > MAX_ROWS:
            out += ["", f"_{len(serious) - MAX_ROWS} more finding(s) not shown. Run with `--format text` for all._"]
        out.append("")
    if notes:  # low findings are notes; keep them out of the way
        out += [f"<details><summary>{len(notes)} low finding(s)</summary>", ""] + _table(notes[:MAX_ROWS]) + ["", "</details>", ""]
    fixes = list(dict.fromkeys(f.rule for f in serious))
    if fixes:
        out += ["**How to fix**", ""] + [f"- `{r}`: {_cell(DETAILS[r][2], 300)}" for r in fixes] + [""]
    out.append(f"<sub>AgentTrap {__version__}. Static analysis; nothing in the scanned files was run.</sub>")
    return "\n".join(out) + "\n"
