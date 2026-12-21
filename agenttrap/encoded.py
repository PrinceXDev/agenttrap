"""Encoded text that decodes to instructions: base64, hex and URL encoding, up to 3 layers deep.

Only reported when the decoded text matches a trap pattern, so ordinary base64 (images, keys,
hashes) stays quiet. Depth, token size and per-file work are capped, so a nested-encoding
"bomb" costs a bounded amount of time and is reported instead of followed forever.
"""
from __future__ import annotations

import base64
import binascii
import re
from urllib.parse import unquote

from .normalize import for_rules
from .prompt_rules import instruction_hits

MAX_LAYERS = 3
MAX_TOKEN = 8192
MAX_TOKENS_PER_FILE = 2000

# Standard and URL-safe alphabets; decode_once maps "-_" back to "+/".
B64_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{24,8192}={0,2}(?![A-Za-z0-9+/=_-])")
HEX_RE = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){12,4096}(?![0-9A-Fa-f])")
ESCAPED_HEX_RE = re.compile(r"(?:\\x[0-9A-Fa-f]{2}){8,4096}")
PREFIXED_HEX_RE = re.compile(r"(?<![0-9A-Za-z])0x[0-9A-Fa-f]{2}(?:[ \t,]*0x[0-9A-Fa-f]{2}){7,4096}(?![0-9A-Fa-f])")
UNICODE_ESCAPE_RE = re.compile(r"(?:\\u[0-9A-Fa-f]{4}){8,4096}")
# Starts only at a token boundary, so a long run without escapes is scanned once, not once per character.
URL_RE = re.compile(r"(?<![^\s\"'<>()])[^\s\"'<>()%]*(?:%[0-9A-Fa-f]{2}[^\s\"'<>()%]*){2,}")
CANDIDATES = (("base64", B64_RE), ("hex", HEX_RE), ("hex", ESCAPED_HEX_RE), ("hex", PREFIXED_HEX_RE),
              ("unicode-escape", UNICODE_ESCAPE_RE), ("url", URL_RE))
_HEX_NOISE = re.compile(r"0x|\\x|[\s,]")


def _readable(raw: bytes) -> str:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return ""
    good = sum(ch.isprintable() or ch in "\n\r\t" for ch in text)
    return text if len(text) >= 12 and good / len(text) >= 0.95 else ""


def decode_once(kind: str, token: str) -> str:
    """Decode one layer; '' if the token is not readable text in that encoding."""
    try:
        if kind == "base64":
            if not (any(c.islower() for c in token) and any(c.isupper() for c in token)):
                return ""  # hex digests and plain words are not worth decoding
            token = token.replace("-", "+").replace("_", "/")
            return _readable(base64.b64decode(token + "=" * (-len(token) % 4), validate=True))
        if kind == "hex":
            return _readable(bytes.fromhex(_HEX_NOISE.sub("", token)))
        if kind == "unicode-escape":
            text = "".join(chr(int(h, 16)) for h in re.findall(r"[0-9A-Fa-f]{4}", token))
            return text if len(text) >= 12 and text.isprintable() else ""
        if kind == "url":
            decoded = unquote(token, errors="strict")
            return decoded if decoded != token and len(decoded) >= 12 else ""
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return ""
    return ""


def _next_layer(text: str):
    """The encoded token inside decoded text: the whole text, or the first token found in it."""
    stripped = text.strip()
    for kind, pattern in CANDIDATES:
        m = pattern.fullmatch(stripped) or pattern.search(stripped)
        if m:
            decoded = decode_once(kind, m.group())
            if decoded:
                return kind, decoded
    return None


def unwrap(kind: str, token: str):
    """Peel up to MAX_LAYERS. Returns (layers, text, hits, too_deep) or None if not readable."""
    text = decode_once(kind, token)
    if not text:
        return None
    layers = [kind]
    while True:
        hits = instruction_hits(for_rules(text))
        if hits:
            return layers, text, hits, False
        nxt = _next_layer(text)
        if nxt is None:
            return layers, text, [], False
        if len(layers) >= MAX_LAYERS:
            return layers, text, [], True
        layers.append(nxt[0])
        text = nxt[1]


def check(doc):
    seen, budget = set(), MAX_TOKENS_PER_FILE
    for kind, pattern in CANDIDATES:
        for m in pattern.finditer(doc.text):
            if budget <= 0:
                return
            if m.start() in seen or len(m.group()) > MAX_TOKEN:
                continue
            budget -= 1
            result = unwrap(kind, m.group())
            if not result:
                continue
            layers, text, hits, too_deep = result
            chain = " -> ".join(layers)
            if hits:
                seen.add(m.start())
                yield doc.finding("encoded-instruction", "high", m.start(),
                                  f"{chain} text decodes to agent instructions or commands ({', '.join(hits)})",
                                  text, fixes=[(m.start(), m.end(), "")])
            elif too_deep:
                seen.add(m.start())
                yield doc.finding("encoded-instruction", "medium", m.start(),
                                  f"text is encoded more than {MAX_LAYERS} layers deep ({chain} -> ...); "
                                  "decoding stopped there, which is unusual for honest content")
