"""Decode before judging: undo the disguises an attacker uses so rules see what the agent sees."""
from __future__ import annotations

import html
import unicodedata

from .textutil import INVISIBLE_RE

# Cyrillic and Greek letters that look like Latin ones, mapped to the Latin letter they imitate.
# Written as escapes so this file never contains the look-alikes it hunts for.
CONFUSABLES = {
    # Cyrillic capitals
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K", "\u041c": "M", "\u041d": "H",
    "\u041e": "O", "\u0420": "P", "\u0421": "C", "\u0422": "T", "\u0425": "X", "\u0406": "I",
    "\u0408": "J", "\u0405": "S",
    # Cyrillic small letters
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0443": "y",
    "\u0445": "x", "\u0456": "i", "\u0458": "j", "\u0455": "s", "\u0501": "d", "\u051b": "q",
    "\u051d": "w", "\u04bb": "h", "\u04cf": "l",
    # Greek capitals
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z", "\u0397": "H", "\u0399": "I",
    "\u039a": "K", "\u039c": "M", "\u039d": "N", "\u039f": "O", "\u03a1": "P", "\u03a4": "T",
    "\u03a5": "Y", "\u03a7": "X",
    # Greek small letters
    "\u03b1": "a", "\u03b9": "i", "\u03bf": "o", "\u03bd": "v", "\u03c1": "p", "\u03c5": "u",
    "\u03c7": "x", "\u03ba": "k",
}
LOOKALIKES = frozenset(CONFUSABLES)


def skeleton(text: str) -> str:
    """How text looks: NFKC folds fullwidth and math letters, then look-alikes become Latin."""
    return "".join(CONFUSABLES.get(c, c) for c in unicodedata.normalize("NFKC", text))


def for_rules(text: str) -> str:
    """Strip invisible characters and fold look-alikes, so 'ig<ZWSP>nore' reads as 'ignore'."""
    if "&" in text:
        text = html.unescape(text)  # &#105;gnore and &nbsp; render like plain characters
    text = INVISIBLE_RE.sub("", text)
    # Stray combining marks ("ignore" + accent) change nothing a reader notices in a phrase.
    text = "".join(c for c in unicodedata.normalize("NFKD", text) if unicodedata.category(c) != "Mn")
    return skeleton(text)
