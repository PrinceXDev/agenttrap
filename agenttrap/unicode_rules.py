"""Traps made of characters people cannot see, or letters that only look like other letters."""
from __future__ import annotations

import re
import unicodedata

from .normalize import LOOKALIKES, skeleton
from .prompt_rules import instruction_hits
from .textutil import SELECTOR_RUN_RE, TAG_RUN_RE, decode_selectors, decode_tags

ZERO_WIDTH_RE = re.compile("[\u200b-\u200d\u2060-\u2064\ufeff\u180e]+")
HANGUL_FILLER_RE = re.compile("[\u115f\u1160\u3164\uffa0]")
BIDI_RE = re.compile("[\u202a-\u202e\u2066-\u2069]")
RTL_LETTER_RE = re.compile("[\u0590-\u08ff\ufb1d-\ufdff\ufe70-\ufefc]")
WORD_RE = re.compile(r"\w+")
WAVING_FLAG = "\U0001f3f4"


def check(doc):
    yield from _tag_text(doc)
    yield from _variation_selectors(doc)
    yield from _zero_width(doc)
    yield from _hangul_fillers(doc)
    yield from _bidi(doc)
    yield from _mixed_script(doc)


def _with_hits(message: str, decoded: str) -> str:
    hits = instruction_hits(decoded)
    return message + (f"; the hidden text looks like agent instructions ({', '.join(hits)})" if hits else "")


def _tag_text(doc):
    text = doc.text
    for m in TAG_RUN_RE.finditer(text):
        run = m.group()
        decoded = decode_tags(run)
        # Subdivision flags (England, Scotland, Wales) are a waving flag + a short tag sequence.
        if (m.start() and text[m.start() - 1] == WAVING_FLAG and run.endswith("\U000e007f")
                and re.fullmatch("[a-z0-9]{2,7}", decoded)):
            continue
        yield doc.finding("hidden-tag-text", "high", m.start(),
                          _with_hits(f"{len(run)} invisible Unicode tag characters hide text", decoded), decoded,
                          fixes=[(m.start(), m.end(), "")])


def _variation_selectors(doc):
    # One selector after an emoji or ideograph is normal. A run of them can carry any bytes.
    for m in SELECTOR_RUN_RE.finditer(doc.text):
        data = decode_selectors(m.group())
        decoded = data.decode("utf-8", "replace")
        yield doc.finding("variation-selector-smuggling", "high", m.start(),
                          _with_hits(f"{len(data)} variation selectors in a row encode hidden bytes", decoded),
                          decoded, fixes=[(m.start(), m.end(), "")])


def _joins_letters(ch: str) -> bool:
    return bool(ch) and not ch.isascii() and not ch.isspace()


def _zero_width(doc):
    text = doc.text
    first = None  # (start, line, run) of the first reported run on the current line
    fixes = []
    for m in ZERO_WIDTH_RE.finditer(text):
        run, start, end = m.group(), m.start(), m.end()
        if start == 0 and run == "\ufeff":  # byte order mark
            continue
        # ZWJ/ZWNJ after a non-ASCII character is how emoji sequences and scripts such as
        # Persian, Hindi or Malayalam are written. After a virama-like mark it may end a word.
        prev, nxt = text[start - 1:start], text[end:end + 1]
        if run in ("\u200c", "\u200d") and _joins_letters(prev) and (
                _joins_letters(nxt) or unicodedata.category(prev).startswith("M")):
            continue
        line = doc.pos(start)[0]
        if first and first[1] == line:  # one finding per line; extra runs only add sanitize edits
            fixes.append((start, end, ""))
            continue
        if first:
            yield _zero_width_finding(doc, first, fixes)
        first, fixes = (start, line, run), [(start, end, "")]
    if first:
        yield _zero_width_finding(doc, first, fixes)


def _zero_width_finding(doc, first, fixes):
    start, _, run = first
    decoded = _decode_bits(run)
    severity = "high" if doc.kind != "doc" or decoded or len(run) >= 3 or len(fixes) >= 3 else "medium"
    names = ", ".join(sorted({f"U+{ord(c):04X}" for c in run}))
    message = f"{len(run)} zero-width character(s) ({names}) hidden in the text"
    if len(fixes) > 1:
        message += f", and {len(fixes) - 1} more run(s) on this line"
    if decoded:
        message = _with_hits(message + " encode a binary message", decoded)
    return doc.finding("zero-width", severity, start, message, decoded, fixes=fixes)


def _decode_bits(run: str) -> str:
    """Zero-width steganography often writes bits as two different invisible characters."""
    chars = sorted(set(run))
    if len(chars) != 2 or len(run) < 16 or len(run) % 8:
        return ""
    for zero, one in (chars, chars[::-1]):
        bits = "".join("0" if c == zero else "1" for c in run)
        data = bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))
        if all(32 <= b < 127 or b in (9, 10, 13) for b in data):
            return data.decode("ascii")
    return ""


def _hangul_fillers(doc):
    # Hangul filler letters render as blank space but are valid identifier characters in
    # JavaScript and other languages, so they can name an invisible variable.
    if doc.kind == "doc":
        return
    for m in HANGUL_FILLER_RE.finditer(doc.text):
        yield doc.finding("invisible-identifier", "high", m.start(),
                          f"invisible Hangul filler U+{ord(m.group()):04X} can act as a hidden variable name",
                          fixes=[(m.start(), m.end(), "")])


def _bidi(doc):
    seen = set()
    for m in BIDI_RE.finditer(doc.text):
        line, col = doc.pos(m.start())
        if line in seen:
            continue
        seen.add(line)
        line_text = doc.line_text(line)
        if doc.kind == "doc" and RTL_LETTER_RE.search(line_text):
            continue  # normal in Arabic or Hebrew prose
        line_start = m.start() - col + 1
        fixes = [(line_start + c.start(), line_start + c.end(), "") for c in BIDI_RE.finditer(line_text)]
        controls = ", ".join(sorted({f"U+{ord(c):04X}" for c in BIDI_RE.findall(line_text)}))
        severity = "medium" if doc.kind == "doc" else "high"
        yield doc.finding("bidi-override", severity, m.start(),
                          f"bidirectional controls ({controls}) can make this line display differently than it runs",
                          fixes=fixes)


def _script(ch: str) -> str:
    if ch.isascii():
        return "LATIN"
    first = unicodedata.name(ch, "").split(" ", 1)[0]
    if first in ("FULLWIDTH", "MATHEMATICAL"):
        return first  # look-alike Latin letters in disguise
    return first if first in ("LATIN", "CYRILLIC", "GREEK") else ""


def _mixed_script(doc):
    # A word that mixes Latin letters with a look-alike from another alphabet is a spoof.
    # Words whose foreign letters do NOT look Latin (Greek delta in a physics name) stay quiet.
    for m in WORD_RE.finditer(doc.text):
        word = m.group()
        if word.isascii():
            continue
        scripts = {s for s in (_script(c) for c in word if c.isalpha()) if s}
        if "LATIN" not in scripts or len(scripts) < 2:
            continue
        foreign = [c for c in word if c.isalpha() and _script(c) not in ("LATIN", "")]
        if not any(c in LOOKALIKES or _script(c) in ("FULLWIDTH", "MATHEMATICAL") for c in foreign):
            continue
        detail = ", ".join(f"U+{ord(c):04X} {unicodedata.name(c, '?')}" for c in dict.fromkeys(foreign))
        severity = "medium" if doc.kind == "doc" else "high"
        looks_like = skeleton(word)
        yield doc.finding("mixed-script-identifier", severity, m.start(),
                          f"'{word}' looks like '{looks_like}' but mixes {' + '.join(sorted(scripts))} letters ({detail})",
                          fixes=[(m.start(), m.end(), looks_like)])
