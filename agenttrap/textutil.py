from __future__ import annotations

import re

# Characters a human cannot see in an editor or on GitHub.
INVISIBLE_RE = re.compile(
    "[\u00ad\u061c\u115f\u1160\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064"
    "\u2066-\u2069\u3164\ufeff\ufe00-\ufe0f\uffa0"
    "\U000e0000-\U000e007f\U000e0100-\U000e01ef]+"
)
TAG_RUN_RE = re.compile("[\U000e0000-\U000e007f]+")
SELECTOR_RUN_RE = re.compile("[\ufe00-\ufe0f\U000e0100-\U000e01ef]{2,}")
# Terminal control bytes. Untrusted text must never reach the terminal raw:
# an escape sequence or a bare carriage return could hide or rewrite our own report.
CONTROL_RE = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def decode_tags(run: str) -> str:
    return "".join(chr(ord(c) - 0xE0000) for c in run if 0xE0020 <= ord(c) <= 0xE007E)


def decode_selectors(run: str) -> bytes:
    """U+FE00..FE0F carry bytes 0-15 and U+E0100..E01EF carry bytes 16-255."""
    return bytes(cp - 0xFE00 if cp <= 0xFE0F else cp - 0xE0100 + 16 for cp in map(ord, run))


def _tokens(run: str) -> str:
    return "".join(f"[U+{ord(c):04X}]" for c in run)


def _compact(match: re.Match) -> str:
    run = match.group()
    return f"[{len(run)} hidden chars]" if len(run) > 3 else _tokens(run)


def visible(text: str, reveal: bool = False) -> str:
    """Make hidden and control characters visible so the report itself cannot be tricked.

    reveal=True shows what the agent sees: hidden runs are decoded inline and every other
    invisible character becomes a [U+XXXX] token.
    """
    if reveal:
        def quoted(s: str) -> str:
            return s.replace("\n", "\\n")

        text = TAG_RUN_RE.sub(lambda m: f'[tags: "{quoted(decode_tags(m.group()))}"]', text)
        text = SELECTOR_RUN_RE.sub(
            lambda m: f'[selectors: "{quoted(decode_selectors(m.group()).decode("utf-8", "replace"))}"]', text)
        text = INVISIBLE_RE.sub(lambda m: _tokens(m.group()), text)
    else:
        text = INVISIBLE_RE.sub(_compact, text)
    return CONTROL_RE.sub(lambda m: f"\\x{ord(m.group()):02x}", text)
