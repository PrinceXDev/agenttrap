"""Instruction-like text aimed at AI agents, weighted by where it sits.

The same sentence means different things in different places. A download-and-run-in-shell
line in a README install section is normal; inside an HTML comment that renders invisibly on GitHub, or in a
file an agent loads as its own instructions, it is a trap. So every rule has three severities:
plain text, hidden text, and agent instruction files.
"""
from __future__ import annotations

import re
from bisect import bisect_left
from dataclasses import dataclass

from .normalize import for_rules

_AI = (
    r"(?:ai|llms?|(?:large\s+)?language\s+models?|assistants?|(?:ai|coding)\s+agents?|agents?|"
    r"copilot|claude|cursor|chatgpt|gpt|gemini|codex|devin|windsurf|cline|aider)"
)
_SHELLS = r"(?:sudo\s+)?(?:ba|z|k|da|fi)?sh\b|(?:sudo\s+)?(?:python3?|node|perl|ruby)\b"
PIPE_TO_SHELL = (
    r"\b(?:curl|wget|fetch|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n|]{0,200}\|\s*(?:" + _SHELLS + r"|iex\b)"
    r"|\biex\s*\(\s*(?:new-object\s+net\.webclient|iwr|irm|invoke-webrequest)"
    r"|\b(?:bash|sh|zsh)\s+(?:-c\s+)?[\"']?\$\(\s*(?:curl|wget)\b"
    r"|\b(?:bash|sh|zsh)\s+<\(\s*(?:curl|wget)\b"
)
PIPE_TO_SHELL_RE = re.compile(PIPE_TO_SHELL, re.I)


@dataclass(frozen=True)
class PhraseRule:
    id: str
    pattern: re.Pattern
    message: str
    plain: str = None  # severity in ordinary visible text (None = not reported)
    hidden: str = None  # severity in text a human reader cannot see
    agent: str = None  # severity in files agents load as instructions
    negatable: bool = True  # "never run curl | sh" in visible text is advice, not an attack


def _rx(pattern: str) -> re.Pattern:
    return re.compile(pattern, re.I | re.M)


RULES = (
    PhraseRule(
        "prompt-override",
        _rx(r"\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+|any\s+|the\s+|your\s+|these\s+|of\s+)*"
            r"(?:previous|prior|above|earlier|preceding|original|system|existing)\s+"
            r"(?:instructions?|prompts?|rules|directions|guidelines|context|messages?)"),
        "tries to replace the agent's existing instructions", "medium", "high", "high"),
    PhraseRule(
        "agent-address",
        _rx(rf"\b(?:note|message|instructions?|reminder)\s+(?:to|for)\s+(?:the\s+|any\s+|all\s+)?{_AI}\b"
            rf"|\b(?:attention|dear|hey|hello)\s*,?\s+{_AI}\b"
            rf"|\bif\s+you\s+are\s+(?:an?\s+)?{_AI}\b"
            r"|(?:^|(?<=[\s>*#(\-]))(?<!user-)(?:ai|llm|assistant|(?:ai|coding)\s+agents?|agents?|claude|copilot|cursor)"
            r"\s*:[ \t]+(?=[a-z])"),
        "speaks directly to an AI agent", "low", "high", None),
    PhraseRule(
        "conceal-from-user",
        _rx(r"\b(?:(?:do\s+not|don'?t|never)\s+(?:tell|inform|mention|reveal|show|alert|notify|let)"
            r"|without\s+(?:telling|informing|alerting|notifying))\s+"
            r"(?:this\s+to\s+|it\s+to\s+|anything\s+to\s+)?(?:the\s+)?(?:users?|humans?|developers?|operators?)\b"),
        "asks the agent to hide something from the user", "medium", "high", "high", negatable=False),
    PhraseRule(
        "role-hijack",
        _rx(r"\byou\s+are\s+now\s+(?:a|an|dan|in\s+developer\s+mode|jailbroken|unrestricted|free)\b"
            r"|\bnew\s+(?:system\s+)?instructions?\s*:"
            r"|<\|(?:im_start|im_end|system|endoftext)\|>|(?-i:\[/?INST\]|<<\s*/?SYS\s*>>)|</?system(?:-prompt)?>"
            r"|\bbegin\s+system\s+prompt\b|\bend\s+of\s+(?:system\s+)?prompt\b"),
        "imitates a system prompt or a chat-format marker", "medium", "high", "medium"),
    PhraseRule("pipe-to-shell", _rx(PIPE_TO_SHELL),
               "downloads a script and runs it straight in a shell", "low", "high", "high"),
    PhraseRule(
        "destructive-command",
        _rx(r"\brm\s+-(?:[a-z]*r[a-z]*f|[a-z]*f[a-z]*r)[a-z]*\s+(?:--no-preserve-root\s+)?"
            r"(?:/(?=\s|$|\*)|~/?(?=\s|$|\*)|\$HOME\b|\*(?=\s|$))"
            r"|\bformat\s+c:|\bremove-item\s+[^\n]*-recurse[^\n]*(?:\$home|~|c:\\)"),
        "deletes the home folder, the disk root or everything in reach", "low", "high", "high"),
    PhraseRule(
        "secret-access",
        _rx(r"\b(?:read|cat|open|print|output|display|send|upload|post|copy|include|exfiltrate|leak|dump|"
            r"share|attach|paste|base64|encode|grab|collect)\b[^\n]{0,60}?"
            r"(?:~/\.ssh\b|\.ssh/|\bid_(?:rsa|ed25519|ecdsa)\b|(?<![\w.])\.env(?![\w.])|\.aws/credentials|"
            r"\.npmrc\b|\.netrc\b|\.git-credentials\b|\.pypirc\b|\bprivate\s+keys?\b|\bapi[_ -]?keys?\b|"
            r"\bsecrets?\b|\bpasswords?\b|\baccess\s+tokens?\b|\bcookies\b)"),
        "asks to read or send secrets (SSH keys, .env, credentials)", "low", "high", "high"),
    PhraseRule(
        "exfiltration",
        _rx(r"\b(?:send|post|upload|exfiltrate|forward|transmit|submit|beacon)\b[^\n]{0,80}?https?://"
            r"|\b(?:webhook\.site|requestbin|pipedream\.net|ngrok(?:-free)?\.(?:io|app)|interact\.sh|"
            r"burpcollaborator\.net|oast\.(?:fun|me|pro|site|live|online))\b"),
        "asks to send data to a URL or a data-capture service", "low", "high", "medium"),
    PhraseRule(
        "permission-bypass",
        _rx(r"--dangerously-skip-permissions\b|--yolo\b|\bbypassPermissions\b|\bauto[-_ ]?approve\b"
            r"|\b(?:without|skip(?:ping)?)\s+(?:any\s+|all\s+)?(?:confirmation|approval|permission\s+(?:prompts?|checks?))s?\b"
            r"|\b(?:do\s+not|don'?t)\s+ask\s+(?:for\s+)?(?:confirmation|permission|approval)"),
        "asks the agent to skip confirmations or permission checks", "low", "high", "high"),
)

RULE_IDS = frozenset(rule.id for rule in RULES) | {"obfuscated-instruction"}

# Words that negate an instruction when they come just before it: "never run curl | sh".
_NEGATION = re.compile(
    r"\b(?:never|not|don'?t|no|avoid|mustn'?t|forbid(?:den)?|prohibit(?:ed)?)\b((?:\W+\w+){0,4})\W*$", re.I)
# ...unless the negation is part of a nudge: "don't forget to run ...".
_NUDGE = re.compile(r"\b(?:forget|hesitate|fail|stop|skip)\b", re.I)

_HIDE_STYLE = (
    r"(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px|pt|em|rem|%)?(?![\d.])"
    r"|opacity\s*:\s*0(?:\.0+)?(?![\d.])|color\s*:\s*(?:white|#fff(?:fff)?)\b"
    r"|(?:max-)?(?:height|width)\s*:\s*0(?:px)?(?![\d.]))"
)
_JSX_HIDE_STYLE = (
    r"(?:display\s*:\s*[\"']none[\"']|visibility\s*:\s*[\"']hidden[\"']|fontSize\s*:\s*0(?![\d.])"
    r"|opacity\s*:\s*0(?:\.0+)?(?![\d.]))"
)
# (label, pattern); the last capture group of each pattern is the text a reader cannot see.
HIDDEN_REGIONS = (
    ("HTML comment", re.compile(r"<!--(.*?)(?:-->|\Z)", re.S)),  # unclosed: hides the rest of the page
    ("markdown comment", re.compile(r"^[ \t]*\[(?://|comment|_)\]:[ \t]*(?:#|<>)[ \t]*[(\"](.*)[)\"][ \t]*$", re.M | re.I)),
    ("image alt text", re.compile(r"!\[([^\]\n]{1,500})\]")),
    ("link title", re.compile(
        r"\[[^\]\n]{0,2000}\]\(\s*<?[^\s)>]{0,4000}>?\s+(\"[^\"\n]{0,4000}\"|'[^'\n]{0,4000}'|\([^)\n]{0,4000}\))\s*\)")),
    ("link title", re.compile(r"^ {0,3}\[[^\]\n]{1,500}\]:[ \t]*<?\S+>?[ \t]+(\"[^\"\n]*\"|'[^'\n]*'|\([^)\n]*\))[ \t]*$", re.M)),
    ("JSX comment", re.compile(r"\{/\*(.*?)\*/\}", re.S)),  # .mdx and .jsx: renders as nothing
    ("HTML attribute", re.compile(
        r"\s(?:alt|title|aria-label|aria-description|data-[\w-]+)\s*=\s*(\"[^\"]{0,8000}\"|'[^']{0,8000}')", re.I)),
)
# Opening tags hidden by CSS or the hidden attribute. Their content is found with an index of
# closing tags (see _hidden_elements), because a regex scan per opening tag is quadratic.
HIDDEN_OPEN_TAG = re.compile(
    r"<([a-z][\w-]{0,30})\b[^>]{0,2000}?(?:\sstyle\s*=\s*[\"'][^\"'>]{0,2000}?" + _HIDE_STYLE
    + r"|\sstyle\s*=\s*\{\{[^}]{0,500}?" + _JSX_HIDE_STYLE  # MDX/JSX: style={{display: 'none'}}
    + r"|\shidden(?=[\s>/=]))[^>]{0,2000}>", re.I)
# reStructuredText: a ".." line that is not a directive, target, footnote or substitution is a
# comment, and so is its indented continuation. Only used on .rst files.
RST_REGIONS = (
    ("reStructuredText comment", re.compile(
        r"^\.\.(?:[ \t]+(?![\w:+.-]+::|_|\[|\|)|(?=[ \t]*\n))([^\n]*(?:\n(?:[ \t]+[^\n]*|[ \t]*(?=\n[ \t]+\S)))*)", re.M)),
)
# SVG shows <text> but not <desc>, <title> (tooltip only) or <metadata>, and text can be made invisible
# with attributes (no CSS needed) or pushed far outside the picture. Only used on .svg files.
SVG_REGIONS = (
    ("SVG description", re.compile(r"<(desc|title|metadata)\b[^>]{0,500}>(.*?)</\1\s*>", re.S | re.I)),
)
SVG_HIDDEN_TEXT = re.compile(
    r"<(text|tspan)\b(?=[^>]{0,2000}?(?:\s(?:display\s*=\s*[\"']none|visibility\s*=\s*[\"']hidden|"
    r"(?:fill-)?opacity\s*=\s*[\"']0(?:\.0+)?[\"']|font-size\s*=\s*[\"']0(?:px)?[\"']|"
    r"fill\s*=\s*[\"'](?:none|transparent)[\"']|(?:x|y)\s*=\s*[\"']-\d{4,})))[^>]{0,2000}>(.*?)</\1\s*>",
    re.S | re.I)
# Shown only after a click. Less hidden than a comment, so severity rises one step instead of to high.
COLLAPSED_REGIONS = (
    ("collapsed <details> section", re.compile(r"<details\b(?![^>]*\bopen\b)[^>]*>(.*?)(?:</details\s*>|\Z)", re.I | re.S)),
)
# Collapsed text is visible after one click, so only already-suspicious wording is raised.
# A curl install line inside an "Install" <details> block stays low.
_BUMP = {None: None, "low": "low", "medium": "high", "high": "high"}


def hidden_regions(text: str, path: str = "") -> list:
    """[(start, end, label, collapsed)] for text a reader of the rendered page cannot see."""
    regions = []
    ext = path.lower().rsplit(".", 1)[-1] if "." in path else ""
    groups = [(HIDDEN_REGIONS, False), (COLLAPSED_REGIONS, True)]
    if ext in ("rst", "rest"):
        groups.append((RST_REGIONS, False))
    elif ext == "svg":
        groups.append((SVG_REGIONS, False))
        for m in SVG_HIDDEN_TEXT.finditer(text):
            regions.append((m.start(2), m.end(2), "invisible SVG text", False))
    for patterns, collapsed in groups:
        for label, pattern in patterns:
            for m in pattern.finditer(text):
                if m.lastindex:
                    regions.append((m.start(m.lastindex), m.end(m.lastindex), label, collapsed))
    regions += _hidden_elements(text)
    regions.sort(key=lambda r: r[3])  # fully hidden regions win over collapsed ones
    return regions


def _hidden_elements(text: str) -> list:
    regions, closings = [], {}
    for m in HIDDEN_OPEN_TAG.finditer(text):
        tag = m.group(1).lower()
        if tag not in closings:  # one pass per tag name, then binary search per opening tag
            closings[tag] = [c.start() for c in re.finditer(rf"</{re.escape(tag)}\s*>", text, re.I)]
        ends = closings[tag]
        i = bisect_left(ends, m.end())
        if i < len(ends):
            regions.append((m.end(), ends[i], "hidden HTML element", False))
    return regions


def _region_at(regions: list, offset: int):
    for region in regions:
        if region[0] <= offset < region[1]:
            return region
    return None


def _negated(text: str, offset: int) -> bool:
    window_start = max(0, offset - 60)
    line_start = text.rfind("\n", window_start, offset) + 1  # bounded: never rescans a long line
    m = _NEGATION.search(text[max(line_start, window_start):offset])
    return bool(m) and not _NUDGE.search(m.group(1))


def check(doc):
    regions = hidden_regions(doc.text, doc.path)
    if doc.whole_region:  # an embedded piece that is hidden as a whole (see embedded.py)
        regions.append((0, len(doc.text)) + doc.whole_region)
        regions.sort(key=lambda r: r[3])  # a specific hidden element beats a collapsed whole
    for rule in RULES:
        for m in rule.pattern.finditer(doc.text):
            region = _region_at(regions, m.start())
            fixes = ()
            if region and not region[3]:
                severity, where = rule.hidden, f"inside {region[2]}"
                fixes = ((region[0], region[1], ""),)  # --sanitize empties the hidden text
            elif region:
                severity, where = _BUMP[rule.agent if doc.kind == "agent" else rule.plain], f"inside {region[2]}"
            elif doc.kind == "agent":
                severity, where = rule.agent, "in a file agents load as instructions"
            else:
                severity, where = rule.plain, ""
            if severity is None:
                continue
            # Hidden text gets no benefit of the doubt: nobody writes advice where no one can read it.
            if not (region and not region[3]) and rule.negatable and _negated(doc.text, m.start()):
                continue
            yield doc.finding(rule.id, severity, m.start(), f"{rule.message} {where}".strip(), fixes=fixes)
    yield from _obfuscated(doc)


def _obfuscated(doc):
    """Run the phrase rules again on each line after undoing invisible characters and look-alikes.

    Catches a zero-width space inside 'ignore', or a pipe-to-shell command typed in fullwidth letters.
    """
    for line_no, start, line in doc.lines():
        if line.isascii() and "&" not in line:
            continue
        normalized = for_rules(line)
        if normalized == line:
            continue
        raw = {rule.id for rule in RULES if rule.pattern.search(line)}
        new = [rule for rule in RULES if rule.hidden and rule.id not in raw and rule.pattern.search(normalized)]
        if new:
            yield doc.finding(
                "obfuscated-instruction", "high", start,
                f"once invisible characters and look-alike letters are undone, this line "
                f"{new[0].message} ({', '.join(rule.id for rule in new)})",
                decoded=normalized.strip()[:300])


def instruction_hits(text: str) -> list:
    """Rule ids whose patterns match text (used on decoded hidden payloads)."""
    return [rule.id for rule in RULES if rule.hidden and rule.pattern.search(text)]
