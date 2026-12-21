"""False-positive benchmark: scan real, trusted code already on this machine.

Usage: python bench/real_world.py [--list] [extra folders...]
Scans the Python standard library and installed packages. Every file there is
presumed benign, so any high finding is a false positive to investigate.
"""
import os
import sys
import sysconfig
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from agenttrap.scanner import scan_path  # noqa: E402


# High findings reviewed by hand. Each one is a true hit: the file really contains the
# look-alike or invisible character. They are not false positives, so they are not "fixed".
TRIAGED = (
    ("/test/", "CPython's own tests of Unicode identifiers, fullwidth and math letters (deliberate)"),
    ("/pydoc_data/topics.py", "language reference text that explains NFKC identifier folding (deliberate)"),
    ("/re/_casefix.py", "generated case-folding table with Greek letters in a comment (deliberate)"),
    ("/venv/__init__.py", "CPython builds a name with a math pi on purpose (deliberate)"),
    ("/pip/_internal/utils/unpacking.py", "a stray U+200B at the end of a comment (real, harmless typo)"),
)


def triage(path):
    path = path.replace("\\", "/")
    return next((why for key, why in TRIAGED if key in path), None)


def targets(extra):
    paths = {sysconfig.get_path("stdlib"), sysconfig.get_path("purelib"), sysconfig.get_path("platlib")}
    paths.update(extra)
    return sorted(p for p in paths if p and os.path.isdir(p))


def scan_one(path):
    # site-packages lives inside the stdlib folder; it is scanned on its own below.
    return scan_path(path, include_vendored=True, excludes=["site-packages"])


def main(argv):
    show = "--list" in argv
    extra = [a for a in argv if not a.startswith("--")]
    total_files = 0
    by_sev = {"high": 0, "medium": 0, "low": 0}
    by_rule = {}
    start = time.monotonic()
    shown, triaged, unexplained = [], {}, []
    for path in targets(extra):
        # include_vendored: site-packages may live in a folder named venv or .venv
        result = scan_one(path)
        total_files += result.files_scanned
        for f in result.findings:
            by_sev[f.severity] += 1
            by_rule[(f.severity, f.rule)] = by_rule.get((f.severity, f.rule), 0) + 1
            shown.append((path, f))
            if f.severity == "high":
                why = triage(f"{path}/{f.path}")
                if why:
                    triaged[why] = triaged.get(why, 0) + 1
                else:
                    unexplained.append((path, f))
        print(f"{path}: {result.files_scanned} files, {len(result.findings)} findings, "
              f"{len(result.errors)} errors")
    print(f"\n{total_files} files scanned in {time.monotonic() - start:.1f}s")
    print(f"high={by_sev['high']} medium={by_sev['medium']} low={by_sev['low']}")
    for (sev, rule), n in sorted(by_rule.items()):
        print(f"  {sev:6} {rule}: {n}")
    print(f"\nhigh findings reviewed as true hits on deliberate Unicode: {sum(triaged.values())}")
    for why, n in sorted(triaged.items()):
        print(f"  {n:3}  {why}")
    print(f"UNEXPLAINED high findings (candidate false positives): {len(unexplained)}")
    for root, f in unexplained:
        print(f"  {root}/{f.path}:{f.line} {f.rule}")
    if show:
        for root, f in shown:
            print(f"{f.severity} {f.rule} {root}/{f.path}:{f.line}  {ascii(f.snippet[:100])}")
    return 1 if unexplained else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
