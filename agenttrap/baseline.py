"""Baseline mode: record today's findings, then fail only on new ones.

A fingerprint is the rule, the file and the text of the flagged line (not its number), so
findings stay matched when lines above them move.
"""
from __future__ import annotations

import json
from collections import Counter

from .scanner import ScanError


def write_baseline(path: str, findings: list) -> None:
    data = {"tool": "agenttrap", "baseline": 1, "fingerprints": sorted(f.fingerprint for f in findings)}
    try:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
            fh.write("\n")
    except OSError as exc:
        raise ScanError(f"cannot write baseline {path}: {exc.strerror or exc}") from None


def load_baseline(path: str) -> Counter:
    """Read a baseline file, or the JSON output of an earlier scan."""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except OSError as exc:
        raise ScanError(f"cannot read baseline {path}: {exc.strerror or exc}") from None
    except ValueError:
        raise ScanError(f"baseline {path} is not valid JSON") from None
    if isinstance(data, dict) and isinstance(data.get("fingerprints"), list):
        prints = data["fingerprints"]
    elif isinstance(data, dict) and isinstance(data.get("findings"), list):
        prints = [f.get("fingerprint") for f in data["findings"] if isinstance(f, dict)]
    else:
        raise ScanError(f"baseline {path} has no 'fingerprints' or 'findings' list")
    return Counter(p for p in prints if isinstance(p, str))


def filter_new(findings: list, known: Counter) -> tuple:
    """Return (new findings, number matched by the baseline). Counts matter: a second copy of a
    known trap is new."""
    remaining, new = Counter(known), []
    for f in findings:
        fp = f.fingerprint
        if remaining[fp] > 0:
            remaining[fp] -= 1
        else:
            new.append(f)
    return new, len(findings) - len(new)
