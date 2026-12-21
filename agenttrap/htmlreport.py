"""One self-contained HTML page: verdict, risk score, categories and every finding.

No scripts, no external files, no network. Every piece of scanned text goes through
html.escape after invisible characters are made visible, and a Content-Security-Policy
blocks scripts even if that ever failed, so a hostile repo can't use the report against its reader.
"""
from __future__ import annotations

import html
from collections import defaultdict

from . import __version__
from .model import CATEGORIES, RULES
from .report import summary, verdict
from .textutil import visible

_CSS = """
:root{--bg:#f6f7f9;--card:#fff;--text:#1b1f24;--muted:#5b6470;--line:#e1e5ea;--high:#b42318;--high-bg:#fdecea;
--medium:#92580a;--medium-bg:#fff3dc;--low:#1d5f8a;--low-bg:#e6f2fb;--ok:#1a7f45;--ok-bg:#e4f5ea;--mono:ui-monospace,Consolas,monospace}
@media(prefers-color-scheme:dark){:root{--bg:#111418;--card:#1a1f26;--text:#e8ebef;--muted:#9aa4b1;--line:#2b323c;
--high:#ff8a80;--high-bg:#3a1c1a;--medium:#f2b862;--medium-bg:#3a2c12;--low:#7cc0ee;--low-bg:#14293a;--ok:#6fd49a;--ok-bg:#13301f}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 system-ui,Segoe UI,sans-serif}
main{max-width:960px;margin:0 auto;padding:24px 16px 48px}h1{font-size:20px;margin:0 0 16px}h2{font-size:16px;margin:28px 0 10px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px}
.verdict{display:flex;gap:20px;align-items:center;border-left:6px solid var(--c)}
.verdict.no{--c:var(--high)}.verdict.review{--c:var(--medium)}.verdict.yes{--c:var(--ok)}
.score{font-size:40px;font-weight:700;color:var(--c);min-width:96px;text-align:center;line-height:1}
.score small{display:block;font-size:12px;font-weight:400;color:var(--muted)}
.answer{font-size:17px;font-weight:600;margin:0 0 4px}.muted{color:var(--muted)}
.counts{display:flex;gap:10px;flex-wrap:wrap;margin-top:12px}
.pill{padding:2px 10px;border-radius:99px;font-size:13px;font-weight:600}
.pill.high{color:var(--high);background:var(--high-bg)}.pill.medium{color:var(--medium);background:var(--medium-bg)}
.pill.low{color:var(--low);background:var(--low-bg)}
.bar{display:grid;grid-template-columns:120px 1fr 32px;gap:10px;align-items:center;margin:6px 0;font-size:14px}
.bar i{display:block;height:10px;border-radius:5px;background:var(--high)}.bar span.t{background:var(--line);border-radius:5px}
.bar em{font-style:normal;color:var(--muted)}
details{border:1px solid var(--line);border-radius:10px;background:var(--card);margin:8px 0}
summary{cursor:pointer;padding:10px 14px;font-weight:600;font-family:var(--mono);font-size:14px}
.finding{padding:12px 14px;border-top:1px solid var(--line)}.finding h3{font-size:14px;margin:0 0 4px}
.rule{font-family:var(--mono)}pre{margin:8px 0 0;padding:8px 10px;background:var(--bg);border-radius:6px;overflow-x:auto;
font:13px/1.4 var(--mono);white-space:pre-wrap;word-break:break-word}
.hidden{border-left:4px solid var(--high);color:var(--high)}
footer{margin-top:28px;font-size:13px;color:var(--muted)}
@media print{body{background:#fff}details{break-inside:avoid}}
"""


def _e(text: str, reveal: bool = False) -> str:
    return html.escape(visible(text, reveal=reveal), quote=True)


def _finding(f) -> str:
    where = f"line {f.line}, column {f.col}" if f.line else "whole file"
    parts = [f'<div class="finding"><h3><span class="pill {f.severity}">{f.severity.upper()}</span> '
             f'<span class="rule">{_e(f.rule)}</span> <span class="muted">· {_e(f.category)} · {where}</span></h3>',
             f"<div>{_e(f.message)}</div>", f'<div class="muted">Why it matters: {_e(f.why)}</div>']
    if f.snippet:
        parts.append(f"<pre>{_e(f.raw_snippet or f.snippet, reveal=True)}</pre>")
    if f.decoded:
        parts.append(f'<pre class="hidden">Hidden text the agent reads: {_e(f.decoded.replace(chr(10), " / "))}</pre>')
    if f.introduced:
        parts.append(f'<div class="muted">Introduced: {_e(f.introduced)}</div>')
    return "".join(parts) + "</div>"


def render_html(result, findings: list) -> str:
    v, counts = verdict(findings), summary(findings)
    tone = "yes" if v["safe"] else ("no" if counts["high"] else "review")
    by_file = defaultdict(list)
    for f in findings:
        by_file[f.path].append(f)

    skipped = ", ".join(f"{n} {why}" for why, n in sorted(result.skipped.items()))
    out = [f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
           f'<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">'
           f'<meta name="viewport" content="width=device-width,initial-scale=1"><title>AgentTrap report</title>'
           f"<style>{_CSS}</style></head><body><main><h1>AgentTrap report</h1>",
           f'<section class="card verdict {tone}"><div class="score">{v["risk_score"]}<small>risk of 100</small></div><div>'
           f'<p class="answer">Safe to open with an AI agent? {_e(v["answer"])}</p>'
           f'<div class="muted">Scanned {result.files_scanned} file(s)' + (f"; skipped {_e(skipped)}" if skipped else "") + ".</div>"
           f'<div class="counts">' + "".join(f'<span class="pill {s}">{n} {s}</span>' for s, n in counts.items()) +
           "</div></div></section>"]

    if v["categories"]:
        top = max(v["categories"].values())
        out.append("<h2>What the traps try to do</h2><section class=\"card\">")
        for name, n in v["categories"].items():
            out.append(f'<div class="bar"><span title="{_e(CATEGORIES[name])}">{_e(name)}</span>'
                       f'<span class="t"><i style="width:{round(100 * n / top)}%"></i></span><em>{n}</em></div>')
        out.append("</section>")
    if v["top_reasons"]:
        out.append("<h2>Top reasons</h2><section class=\"card\"><ul>" +
                   "".join(f"<li>{_e(r)}</li>" for r in v["top_reasons"]) + "</ul></section>")

    out.append(f"<h2>Findings ({len(findings)})</h2>")
    if not findings:
        out.append('<section class="card">No traps found.</section>')
    for path, items in by_file.items():
        worst = items[0].severity
        out.append(f'<details{" open" if worst == "high" else ""}><summary>{_e(path)} '
                   f'<span class="pill {worst}">{len(items)}</span></summary>' + "".join(_finding(f) for f in items) + "</details>")

    notes = "".join(f"<div>{_e(n)}</div>" for n in result.notes)
    out.append(f"<footer>{notes}Generated by AgentTrap {__version__}. Static scan; nothing in the scanned folder was run or changed. "
               f"A clean result does not prove a repo is safe: see Known limits in the README.</footer></main></body></html>")
    return "".join(out) + "\n"
