from __future__ import annotations

import bisect
import os
import re

from .model import Finding
from .textutil import TAG_RUN_RE, visible

CODE_EXTS = frozenset(
    ".py .pyi .js .jsx .mjs .cjs .ts .tsx .go .rs .java .kt .kts .scala .c .h .cc .cpp .hpp"
    " .cs .rb .php .swift .m .sh .bash .zsh .fish .ps1 .psm1 .bat .cmd .lua .pl .r .sql"
    " .dart .ex .exs .hs .vue .svelte .json .jsonc .yaml .yml .toml .ini .cfg .xml .gradle .tf".split()
)
CODE_NAMES = frozenset(("dockerfile", "makefile", "justfile"))
# Files that AI coding agents load as instructions.
AGENT_FILES = frozenset(
    "claude.md claude.local.md agents.md agent.md gemini.md .cursorrules .windsurfrules"
    " .clinerules .goosehints copilot-instructions.md".split()
)
AGENT_DIRS = (
    ".claude/", ".cursor/", ".windsurf/", ".clinerules/", ".roo/", ".continue/", ".kiro/",
    ".gemini/", ".codex/", ".github/instructions/", ".github/prompts/",
)
IGNORE_PRAGMA = re.compile(r"agenttrap:\s*ignore", re.I)
_NEWLINE = re.compile("\n")


def classify(path: str) -> str:
    """Return 'agent' (agent instructions/config), 'code' (machine-read) or 'doc'."""
    low = "/" + path.replace("\\", "/").lower()
    name = low.rsplit("/", 1)[-1]
    if (
        name in AGENT_FILES
        or any("/" + d in low for d in AGENT_DIRS)
        or name.endswith((".mdc", ".prompt.md", ".instructions.md"))
    ):
        return "agent"
    if os.path.splitext(name)[1] in CODE_EXTS or name in CODE_NAMES:
        return "code"
    return "doc"


class Document:
    """A decoded text file plus helpers to turn character offsets into findings."""

    def __init__(self, path: str, text: str, honor_ignore: bool = True):
        self.path = path
        self.honor_ignore = honor_ignore
        self.text = text
        self.kind = classify(path)
        self.whole_region = None  # (label, collapsed) when the whole text is hidden or collapsed
        self._starts = [0] + [m.end() for m in _NEWLINE.finditer(text)]
        self._cached_line, self._cached_text = 0, ""

    def pos(self, offset: int) -> tuple:
        i = bisect.bisect_right(self._starts, offset) - 1
        return i + 1, offset - self._starts[i] + 1

    def line_text(self, line: int) -> str:
        if line != self._cached_line:  # many findings on one huge line must not re-slice it each time
            start = self._starts[line - 1]
            end = self._starts[line] - 1 if line < len(self._starts) else len(self.text)
            self._cached_line, self._cached_text = line, self.text[start:end].rstrip("\r")
        return self._cached_text

    def lines(self):
        """Yield (line number, start offset, text) for every line."""
        for i, start in enumerate(self._starts):
            yield i + 1, start, self.line_text(i + 1)

    def ignored(self, line: int) -> bool:
        return self.honor_ignore and line > 0 and bool(IGNORE_PRAGMA.search(self.line_text(line)))

    def finding(self, rule: str, severity: str, offset: int, message: str, decoded: str = "",
                fixes: tuple = ()) -> Finding:
        line, col = self.pos(offset)
        text = self.line_text(line)
        lo = max(0, col - 61)  # keep snippets short even on minified one-line files
        raw = text[lo:lo + 160]
        if lo + 160 < len(text) and TAG_RUN_RE.match(text, lo + 160):
            raw += TAG_RUN_RE.match(text, lo + 160).group()  # keep a hidden run whole for --reveal
        snippet = ("..." if lo else "") + raw.strip() + ("..." if lo + len(raw) < len(text) else "")
        return Finding(rule, severity, self.path, line, col, message, visible(snippet), decoded,
                       raw_snippet=snippet, fixes=tuple(fixes))
