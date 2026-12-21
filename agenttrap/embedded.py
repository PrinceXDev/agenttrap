"""Jupyter notebooks: text a reader never sees on the page.

A notebook is JSON, so its text is escaped and cut into pieces. Each cell source, cell output and
metadata value is pulled out, scanned like a file of its own, and the findings are mapped back to
the line in the notebook. Hidden cells and metadata count as hidden text; outputs are collapsed
text, because few people read them and tools often fold them away.
"""
from __future__ import annotations

import json
import re
from dataclasses import replace

from . import encoded, prompt_rules, unicode_rules
from .config_rules import _as_dict, _as_list
from .document import Document

MAX_PIECES = 5000
MAX_PIECE_CHARS = 200_000
_HIDE_TAGS = frozenset(("hide-input", "remove-input", "hide-cell", "remove-cell", "hide_input", "hide-output",
                        "remove-output", "hide_output"))
_TEXT_MIMES = ("text/plain", "text/html", "text/markdown", "text/latex")


def _text(value) -> str:
    return "".join(map(str, value)) if isinstance(value, list) else value if isinstance(value, str) else ""


def _strings(node, found: list, depth: int = 0) -> list:
    if depth > 20 or len(found) > MAX_PIECES:
        return found
    if isinstance(node, str):
        found.append(node)
    elif isinstance(node, dict):
        for value in node.values():
            _strings(value, found, depth + 1)
    elif isinstance(node, list):
        for value in node:
            _strings(value, found, depth + 1)
    return found


def _source_hidden(meta: dict) -> bool:
    jup = _as_dict(meta.get("jupyter"))
    tags = {str(t).lower() for t in _as_list(meta.get("tags"))}
    return jup.get("source_hidden") is True or bool(tags & _HIDE_TAGS) or meta.get("hide_input") is True


def pieces(data) -> list:
    """[(label, text, pseudo path, whole_region)] for every part of a notebook that holds text."""
    out = []
    cells = _as_list(_as_dict(data).get("cells"))
    for index, cell in enumerate(cells, 1):
        cell = _as_dict(cell)
        meta = _as_dict(cell.get("metadata"))
        source = _text(cell.get("source"))
        if source:
            hidden = ("hidden notebook cell", False) if _source_hidden(meta) else None
            out.append((f"cell {index}", source, "cell.md", hidden))
        for text in _strings(meta, []):
            out.append((f"cell {index} metadata", text, "metadata.txt", ("notebook metadata", False)))
        for output in _as_list(cell.get("outputs")):
            output = _as_dict(output)
            folded = _as_dict(meta.get("jupyter")).get("outputs_hidden") is True
            region = ("hidden notebook output", False) if folded else ("notebook output", True)
            if output.get("output_type") == "stream":
                out.append((f"cell {index} output", _text(output.get("text")), "output.txt", region))
            for mime, body in _as_dict(output.get("data")).items():
                if mime in _TEXT_MIMES:
                    out.append((f"cell {index} output", _text(body), "output.html" if mime == "text/html" else "output.md", region))
                elif mime == "image/svg+xml":
                    out.append((f"cell {index} output", _text(body), "output.svg", region))
    for text in _strings(_as_dict(_as_dict(data).get("metadata")), []):
        out.append(("notebook metadata", text, "metadata.txt", ("notebook metadata", False)))
    return out[:MAX_PIECES]


def _locate(raw: str, sub: Document, finding, after: int) -> int:
    offset = sub._starts[finding.line - 1] + finding.col - 1
    probe = sub.text[offset:offset + 40].split("\n", 1)[0]
    for needle in (json.dumps(probe)[1:-1], json.dumps(probe, ensure_ascii=False)[1:-1], probe):
        if needle:
            i = raw.find(needle, after)
            if i < 0:
                i = raw.find(needle)
            if i >= 0:
                return i
    return after


def check(doc):
    if not doc.path.lower().endswith(".ipynb"):
        return
    try:
        data = json.loads(doc.text)
    except (ValueError, RecursionError):
        return
    after = 0
    for label, text, pseudo, region in pieces(data):
        if not text.strip() or len(text) > MAX_PIECE_CHARS:
            continue
        sub = Document(pseudo, text)
        sub.whole_region = region
        for check_fn in (prompt_rules.check, unicode_rules.check, encoded.check):
            for f in check_fn(sub):
                offset = _locate(doc.text, sub, f, after)
                after = max(after, offset) if "metadata" not in label else after
                where = f"{label}: " if not f.message.startswith(label) else ""
                moved = doc.finding(f.rule, f.severity, offset, f"{where}{f.message}", decoded=f.decoded)
                yield replace(moved, snippet=f.snippet or moved.snippet, raw_snippet=f.raw_snippet or moved.raw_snippet)
