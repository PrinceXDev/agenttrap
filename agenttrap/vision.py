"""Compare visual and decoded representations of each flagged source excerpt."""
import re

from .textutil import INVISIBLE_RE, visible

_COMMENT = re.compile(r"<!--.*?(?:-->|$)")


def render_vision(findings):
    rows = []
    for finding in findings:
        raw = finding.raw_snippet or finding.snippet
        projected = INVISIBLE_RE.sub("", raw)
        if finding.path.lower().endswith((".md", ".html", ".htm")):
            projected = _COMMENT.sub("", projected)
        location = visible(finding.path).replace("\n", r"\n")
        rows.extend([f"{location}:{finding.line}  {finding.rule} ({finding.severity})",
                     "  Human preview    " + (visible(projected).strip() or "[empty]"),
                     "  Source revealed  " + (visible(raw, reveal=True) or "[empty]")])
        if finding.decoded:
            rows.append("  Decoded evidence " + visible(finding.decoded).replace("\n", r"\n"))
        rows.append("")
    return "\n".join(rows) + "\n" if rows else "No matching findings.\n"
