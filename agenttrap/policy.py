"""Team policy from .agenttrap.toml: thresholds, allowed paths and approved phrases.

Example:
    fail_on = "medium"
    exclude = ["docs/examples/*"]
    allow_phrases = ["curl -sSf https://sh.rustup.rs | sh"]
    disable = ["agent-address"]
    include_vendored = true
    [severity]
    mcp-server = "high"
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field, replace

from .model import RULES, SEVERITIES
from .scanner import ScanError

POLICY_FILE = ".agenttrap.toml"


@dataclass
class Policy:
    path: str = ""
    fail_on: str = None
    min_severity: str = None
    exclude: list = field(default_factory=list)
    allow_phrases: list = field(default_factory=list)
    disable: list = field(default_factory=list)
    severity: dict = field(default_factory=dict)  # rule -> severity override
    include_vendored: bool = None
    max_size_mb: float = None

    def apply(self, findings: list) -> tuple:
        """Return (kept findings, number removed by the policy)."""
        kept = []
        for f in findings:
            if f.rule in self.disable:
                continue
            text = f"{f.raw_snippet}\n{f.decoded}"
            if any(phrase in text for phrase in self.allow_phrases):
                continue
            if f.rule in self.severity:
                f = replace(f, severity=self.severity[f.rule])
            kept.append(f)
        return kept, len(findings) - len(kept)


def find_policy(paths: list):
    """The policy file in the first scanned folder, if there is one."""
    for path in paths:
        candidate = os.path.join(path, POLICY_FILE)
        if path != "-" and os.path.isdir(path) and os.path.isfile(candidate):
            return candidate
    return None


def load_policy(path: str) -> Policy:
    try:
        import tomllib
    except ImportError:  # Python 3.9 and 3.10
        raise ScanError(f"reading {POLICY_FILE} needs Python 3.11 or newer (tomllib)") from None
    try:
        with open(path, "rb") as fh:
            data = tomllib.load(fh)
    except OSError as exc:
        raise ScanError(f"cannot read policy {path}: {exc.strerror or exc}") from None
    except tomllib.TOMLDecodeError as exc:
        raise ScanError(f"policy {path} is not valid TOML: {exc}") from None
    return _validate(path, data)


def _validate(path: str, data: dict) -> Policy:
    def fail(message: str):
        raise ScanError(f"policy {path}: {message}")

    def str_list(key: str) -> list:
        value = data.get(key, [])
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            fail(f"'{key}' must be a list of strings")
        return value

    def severity(key: str, value):
        if value is not None and value not in SEVERITIES + (("never",) if key == "fail_on" else ()):
            fail(f"'{key}' must be one of {', '.join(SEVERITIES)}" + (" or never" if key == "fail_on" else ""))
        return value

    known = {"fail_on", "min_severity", "exclude", "allow_phrases", "disable", "severity",
             "include_vendored", "max_size_mb"}
    unknown = sorted(set(data) - known)
    if unknown:
        fail(f"unknown setting(s): {', '.join(unknown)}")  # a typo must not silently weaken the policy
    disable = str_list("disable")
    overrides = data.get("severity", {})
    if not isinstance(overrides, dict):
        fail("[severity] must be a table of rule = severity")
    for rule in disable + list(overrides):
        if rule not in RULES:
            fail(f"unknown rule '{rule}'")
    for rule, value in overrides.items():
        severity(f"severity.{rule}", value)
    vendored = data.get("include_vendored")
    if vendored is not None and not isinstance(vendored, bool):
        fail("'include_vendored' must be true or false")
    size = data.get("max_size_mb")
    if size is not None and (not isinstance(size, (int, float)) or isinstance(size, bool) or size <= 0):
        fail("'max_size_mb' must be a number greater than 0")
    phrases = str_list("allow_phrases")
    if any(len(p.strip()) < 8 for p in phrases):
        fail("each 'allow_phrases' entry must be at least 8 characters, so it cannot allow everything")
    return Policy(path, severity("fail_on", data.get("fail_on")), severity("min_severity", data.get("min_severity")),
                  str_list("exclude"), phrases, disable, dict(overrides), vendored, size)
