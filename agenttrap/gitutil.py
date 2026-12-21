"""Git helpers: --diff (which lines a change added) and --blame (who added a flagged line)."""
from __future__ import annotations

import re
import subprocess
from dataclasses import replace
from datetime import datetime, timezone

from .scanner import ScanError

_HUNK = re.compile(r"^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def parse_unified_diff(text: str) -> dict:
    """Return {path: set of added line numbers} from a unified diff (git or plain diff -u)."""
    changed, path = {}, None
    old_left = new_left = 0
    new_line = 0
    for line in text.splitlines():
        if old_left > 0 or new_left > 0:  # inside a hunk: count lines exactly
            if line.startswith("+"):
                if path is not None:
                    changed[path].add(new_line)
                new_line += 1
                new_left -= 1
            elif line.startswith("-"):
                old_left -= 1
            elif line.startswith(" ") or line == "":
                new_line += 1
                old_left -= 1
                new_left -= 1
            continue  # "\ No newline at end of file" and anything odd
        if line.startswith("+++ "):
            name = line[4:].split("\t")[0].strip()
            if name.startswith('"') and name.endswith('"'):
                name = name[1:-1]
            if name == "/dev/null":
                path = None
            else:
                path = name[2:] if name.startswith("b/") else name
                changed.setdefault(path, set())
            continue
        m = _HUNK.match(line)
        if m:
            old_left = int(m.group(1)) if m.group(1) is not None else 1
            new_line = int(m.group(2))
            new_left = int(m.group(3)) if m.group(3) is not None else 1
    return changed


def git_changed_lines(root: str, ref: str) -> dict:
    """Lines added in the working tree compared with git ref (for example origin/main)."""
    if not ref or ref.startswith("-"):
        raise ScanError(f"--diff needs a git ref such as origin/main, got {ref!r}")
    try:
        proc = subprocess.run(
            ["git", "-C", root, "diff", "--no-color", "--no-ext-diff", "--unified=0", "--relative", ref, "--"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120,
        )
    except FileNotFoundError:
        raise ScanError("--diff needs git, but git was not found on PATH") from None
    except subprocess.TimeoutExpired:
        raise ScanError("git diff took longer than 120 seconds") from None
    if proc.returncode != 0:
        raise ScanError(f"git diff {ref} failed: {proc.stderr.strip() or 'unknown error'}")
    return parse_unified_diff(proc.stdout)


MAX_BLAME = 200


def blame(root: str, findings: list) -> list:
    """Add who introduced each flagged line, and in which commit (git blame). Read-only."""
    out, cache = [], {}
    for i, f in enumerate(findings):
        if f.line <= 0 or i >= MAX_BLAME:
            out.append(f)
            continue
        key = (f.path, f.line)
        if key not in cache:
            cache[key] = _blame_line(root, f.path, f.line)
        out.append(replace(f, introduced=cache[key]) if cache[key] else f)
    return out


def _blame_line(root: str, path: str, line: int) -> str:
    try:
        proc = subprocess.run(
            ["git", "-C", root, "blame", "--porcelain", "-L", f"{line},{line}", "--", path],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    if proc.returncode != 0 or not proc.stdout:
        return ""
    lines = proc.stdout.splitlines()
    commit = lines[0].split(" ", 1)[0]
    if set(commit) == {"0"}:
        return "not committed yet"
    info = dict(ln.split(" ", 1) for ln in lines[1:] if " " in ln and not ln.startswith("\t"))
    when = ""
    if info.get("author-time", "").isdigit():
        when = datetime.fromtimestamp(int(info["author-time"]), timezone.utc).strftime("%Y-%m-%d")
    return f"{commit[:10]} by {info.get('author', '?')} on {when}".strip()
