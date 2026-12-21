"""--sanitize: show, as a diff, what removing the traps would look like. Never writes files."""
from __future__ import annotations

import difflib

from .textutil import visible


def apply_fixes(text: str, fixes) -> str:
    """Apply (start, end, replacement) edits; overlapping edits after the first are dropped."""
    out, pos = [], 0
    for start, end, replacement in sorted(set(fixes)):
        if start < pos:
            continue
        out.append(text[pos:start])
        out.append(replacement)
        pos = end
    out.append(text[pos:])
    return "".join(out)


def preview(result, findings: list) -> str:
    by_path, manual = {}, []
    for f in findings:
        if f.fixes:
            by_path.setdefault(f.path, []).extend(f.fixes)
        else:
            manual.append(f)

    out = ["Sanitize preview (no files were changed):", ""]
    for path in sorted(by_path):
        before = result.read_text(path)
        if before is None:
            out.append(f"  {visible(path)}: could not re-read the file")
            continue
        after = apply_fixes(before, by_path[path])
        diff = difflib.unified_diff(before.splitlines(), after.splitlines(),
                                    f"a/{path}", f"b/{path}", n=1, lineterm="")
        # Show invisible characters as [U+XXXX] tokens, or removed and kept lines would look the same.
        out += [visible(line, reveal=True) for line in diff]
        out.append("")
    if manual:
        out.append("Needs a human decision (no automatic fix):")
        for f in manual:
            where = f"{f.path}:{f.line}" if f.line else f.path
            out.append(f"  {visible(where)}  {f.rule}")
    if not by_path and not manual:
        out.append("Nothing to sanitize.")
    return "\n".join(out) + "\n"
