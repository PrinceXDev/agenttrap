from __future__ import annotations

import fnmatch
import os
import re
from dataclasses import dataclass, field, replace

from . import autorun_rules, config_rules, embedded, encoded, prompt_rules, unicode_rules, workflow_rules
from .document import Document
from .model import RANK, Finding
from .normalize import skeleton

ALWAYS_SKIPPED = frozenset(".git .hg .svn __pycache__ .tox .mypy_cache .pytest_cache .ruff_cache".split())
# Third-party code. Skipped by default for speed; --include-vendored scans it, because
# attackers plant traps in dependencies too.
VENDORED = frozenset("node_modules .venv venv".split())
# embedded runs first so a finding inside a hidden notebook cell keeps its higher severity.
CHECKS = (embedded.check, unicode_rules.check, prompt_rules.check, encoded.check, config_rules.check,
          workflow_rules.check, autorun_rules.check)
# A rule from these modules already explains its line precisely.
_EXPLAINED_BY_CONFIG = config_rules.RULE_IDS | workflow_rules.RULE_IDS | autorun_rules.RULE_IDS
DEFAULT_MAX_BYTES = 5 * 1024 * 1024
IGNORE_FILE = ".agenttrapignore"


class ScanError(Exception):
    """A problem the user has to fix, such as a missing path. Shown as a clear message."""


@dataclass
class ScanResult:
    findings: list = field(default_factory=list)
    files_scanned: int = 0
    skipped: dict = field(default_factory=dict)  # reason -> count
    errors: list = field(default_factory=list)  # "path: reason" for files we could not read
    sources: dict = field(default_factory=dict)  # reported path -> file on disk, for --sanitize
    texts: dict = field(default_factory=dict)  # reported path -> text, for stdin
    notes: list = field(default_factory=list)  # extra lines for the report (baseline, policy)
    hidden: dict = field(default_factory=dict)  # why -> findings or paths the scanned repo hid from this report

    def skip(self, reason: str) -> None:
        self.skipped[reason] = self.skipped.get(reason, 0) + 1

    def merge(self, other: "ScanResult") -> None:
        self.findings += other.findings
        self.files_scanned += other.files_scanned
        self.errors += other.errors
        self.sources.update(other.sources)
        self.texts.update(other.texts)
        for reason, n in other.skipped.items():
            self.skipped[reason] = self.skipped.get(reason, 0) + n
        for reason, n in other.hidden.items():
            self.hidden[reason] = self.hidden.get(reason, 0) + n
        self.notes += other.notes

    def sort(self) -> None:
        self.findings.sort(key=lambda f: (-RANK[f.severity], f.path, f.line, f.col, f.rule))

    def read_text(self, path: str):
        if path in self.texts:
            return self.texts[path]
        try:
            with open(self.sources[path], "rb") as fh:
                return decode_bytes(fh.read())
        except (KeyError, OSError):
            return None


class IdentifierIndex:
    """Cross-file check: a word in another alphabet that looks exactly like a real identifier.

    A Cyrillic-only word on its own is ordinary Russian. The same word in code, where it looks
    identical to an ASCII name defined elsewhere in the repo, is a spoof.
    """

    def __init__(self):
        self.ascii_words = set()
        self.candidates = []  # (skeleton, finding)

    def add(self, doc: Document) -> None:
        if doc.kind == "doc":
            return
        for m in unicode_rules.WORD_RE.finditer(doc.text):
            word = m.group()
            if word.isascii():
                if len(word) >= 3 and not word.isdigit():
                    self.ascii_words.add(word)
                continue
            if any(c.isascii() and c.isalpha() for c in word):
                continue  # mixed words are already reported by mixed-script-identifier
            look = skeleton(word)
            # Numbers such as "10" + superscript three fold to plain digits; they are not identifiers.
            if len(look) >= 3 and look.isascii() and not look.isdigit() and look != word and not doc.ignored(doc.pos(m.start())[0]):
                self.candidates.append((look, doc.finding(
                    "lookalike-identifier", "high", m.start(),
                    f"'{word}' uses no Latin letters but looks identical to the identifier '{look}' used in this repo",
                    fixes=[(m.start(), m.end(), look)])))

    def findings(self) -> list:
        return [f for look, f in self.candidates if look in self.ascii_words]


_CONTROL_BYTES = re.compile(rb"[\x00-\x08\x0e-\x1a\x1c-\x1f]")


def _utf16_guess(sample: bytes):
    """'utf-16-le' or 'utf-16-be' when the NUL bytes sit on one side of every character pair."""
    if len(sample) < 4:
        return None
    even, odd = sample[0::2].count(0), sample[1::2].count(0)
    half = len(sample) // 2
    if odd >= 0.3 * half and even <= 0.02 * half:
        return "utf-16-le"
    if even >= 0.3 * half and odd <= 0.02 * half:
        return "utf-16-be"
    return None


def decode_bytes(raw: bytes):
    """Return text, or None for binary data. Bad UTF-8 is replaced, never fatal.

    A stray NUL byte must not turn a text file into "binary": an agent still reads the rest, so
    a trap file could otherwise dodge the scan by starting with one. NULs are dropped from text
    that is valid UTF-8 and mostly NUL-free, and UTF-16 without a byte-order mark is recognised.
    """
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return raw.decode("utf-16")
        except UnicodeDecodeError:
            return None
    sample = raw[:8192]
    nuls = sample.count(0)
    if nuls:
        codec = _utf16_guess(sample)
        if codec:
            return raw.decode(codec, "replace")
        odd = len(_CONTROL_BYTES.findall(sample))  # NULs plus other non-text control bytes
        if odd * 50 > len(sample):  # more than 2%: a real binary, not a text file with a stray NUL
            return None
        try:
            return raw.decode("utf-8").replace("\0", "")
        except UnicodeDecodeError:
            return None
    return raw.decode("utf-8", "replace")


def scan_text(text: str, path: str, errors: list = None, index: IdentifierIndex = None,
              honor_ignore: bool = True, hidden: dict = None) -> list:
    """Run every check on one file's text and return its findings.

    honor_ignore=False makes `agenttrap: ignore` comments count for nothing (used by the guard,
    where the file being read is the attacker's).
    """
    doc = Document(path, text, honor_ignore)
    kept, extra_fixes = {}, {}  # one finding per rule and line; later matches only add their fixes
    for check in CHECKS:
        try:
            for f in check(doc):
                key = (f.rule, f.line)
                if key in kept:
                    extra_fixes.setdefault(key, []).extend(f.fixes)
                elif not doc.ignored(f.line):
                    kept[key] = f
                elif hidden is not None:
                    hidden["ignore comments"] = hidden.get("ignore comments", 0) + 1
        except Exception as exc:  # one odd file must never stop a whole scan
            if errors is not None:
                errors.append(f"{path}: internal error in {check.__module__}: {exc!r}")
    if index is not None:
        index.add(doc)
    findings = [replace(f, fixes=f.fixes + tuple(extra_fixes[k])) if k in extra_fixes else f
                for k, f in kept.items()]
    # A config rule already explains its line precisely; a generic phrase match there is noise.
    config_lines = {f.line for f in findings if f.rule in _EXPLAINED_BY_CONFIG}
    return [f for f in findings if not (f.rule in prompt_rules.RULE_IDS and f.line in config_lines)]


def scan_path(root: str, *, max_bytes: int = DEFAULT_MAX_BYTES, excludes=(), only: dict = None,
              include_vendored: bool = False, honor_ignore: bool = None) -> ScanResult:
    """Scan a file or folder.

    only: {relative posix path: set of line numbers}; when given, report only those lines (diff mode).
    """
    if not os.path.lexists(root):
        raise ScanError(f"path not found: {root}")
    result = ScanResult()
    index = IdentifierIndex()
    # In diff mode every reported line was just added, so an `agenttrap: ignore` on it came from the
    # change under review. A pull request must not be able to excuse itself; baselines and policy
    # files are the way to accept reviewed lines there.
    honor = only is None if honor_ignore is None else honor_ignore
    if not os.path.isdir(root):
        _scan_file(root, root.replace("\\", "/"), result, max_bytes, index, honor)
        result.findings += index.findings()
        result.sort()
        return result

    ignore_patterns = _read_ignore_file(root, result)
    patterns = list(excludes) + ignore_patterns
    root_real = os.path.realpath(root)
    skip_dirs = ALWAYS_SKIPPED if include_vendored else ALWAYS_SKIPPED | VENDORED

    def on_error(exc: OSError) -> None:
        result.errors.append(f"{exc.filename}: {exc.strerror}")

    for dirpath, dirnames, filenames in os.walk(root, onerror=on_error):
        rel_dir = os.path.relpath(dirpath, root).replace("\\", "/")
        rel_dir = "" if rel_dir == "." else rel_dir + "/"
        keep = []
        for name in sorted(dirnames):
            full, rel = os.path.join(dirpath, name), rel_dir + name
            if name in skip_dirs:
                continue
            if _excluded(rel, patterns):
                _count_excluded(rel, ignore_patterns, result)
                continue
            if os.path.islink(full):  # never follow: avoids loops and reading outside the repo
                _check_link(full, rel, root_real, result)
                continue
            keep.append(name)
        dirnames[:] = keep
        for name in sorted(filenames):
            full, rel = os.path.join(dirpath, name), rel_dir + name
            if _excluded(rel, patterns):
                _count_excluded(rel, ignore_patterns, result)
                continue
            if os.path.islink(full):
                _check_link(full, rel, root_real, result)
                continue
            # Diff mode still reads unchanged files, so cross-file look-alikes see the whole repo.
            _scan_file(full, rel, result, max_bytes, index, honor)

    result.findings += index.findings()
    _note_hidden(result)
    if only is not None:
        result.findings = [f for f in result.findings
                           if f.path in only and (f.line == 0 or f.line in only[f.path])]
    result.sort()
    return result


def _count_excluded(rel: str, ignore_patterns: list, result: ScanResult) -> None:
    """Count paths that the scanned folder's own .agenttrapignore hid, whoever else also excluded them."""
    if _excluded(rel, ignore_patterns):
        result.hidden[IGNORE_FILE] = result.hidden.get(IGNORE_FILE, 0) + 1


def _note_hidden(result: ScanResult) -> None:
    for why, n in sorted(result.hidden.items()):
        what = "path(s) were not scanned because of" if why == IGNORE_FILE else "finding(s) were hidden by"
        result.notes.append(f"Note: {n} {what} {why} inside the scanned files. "
                            "A hostile repo can use this to excuse itself; review those places.")


def _scan_file(full: str, rel: str, result: ScanResult, max_bytes: int, index: IdentifierIndex,
               honor_ignore: bool = True) -> None:
    try:
        if os.path.getsize(full) > max_bytes:
            result.skip("too large")
            return
        with open(full, "rb") as fh:
            raw = fh.read(max_bytes + 1)
    except OSError as exc:
        result.errors.append(f"{rel}: {exc.strerror or exc}")
        return
    text = decode_bytes(raw)
    if text is None:
        result.skip("binary")
        return
    result.files_scanned += 1
    result.sources[rel] = full
    result.findings += scan_text(text, rel, result.errors, index, honor_ignore, result.hidden)


def _check_link(full: str, rel: str, root_real: str, result: ScanResult) -> None:
    try:
        target = os.path.realpath(full)
        inside = os.path.commonpath([root_real, target]) == root_real
    except (OSError, ValueError, RuntimeError):  # loops, other drives, unreadable links
        result.skip("unreadable symlink")
        return
    if inside:
        result.skip("symlink (not followed)")
        return
    try:
        shown = os.readlink(full)
    except OSError:
        shown = target
    result.findings.append(Finding(
        "symlink-escape", "medium", rel, 0, 0,
        f"symlink points outside the scanned folder to {shown}; an agent that follows it reads that file",
    ))


def _read_ignore_file(root: str, result: ScanResult) -> list:
    path = os.path.join(root, IGNORE_FILE)
    if not os.path.isfile(path):
        return []
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
    except OSError as exc:
        result.errors.append(f"{IGNORE_FILE}: {exc.strerror or exc}")
        return []
    return [ln.strip() for ln in lines if ln.strip() and not ln.lstrip().startswith("#")]


def _excluded(rel: str, patterns: list) -> bool:
    for pat in patterns:
        pat = pat.rstrip("/")
        if fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(rel, pat + "/*") or fnmatch.fnmatch(rel.rsplit("/", 1)[-1], pat):
            return True
    return False
