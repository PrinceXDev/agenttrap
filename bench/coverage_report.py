"""Line coverage of the agenttrap package, measured with the standard library's trace module.

Usage: python bench/coverage_report.py [--missing]
Runs the unit tests in this process. CLI tests run in this process (AGENTTRAP_INPROCESS) so that they are traced; the
few tests that must start a real interpreter still do, and are not counted.
"""
import os
import sys
import trace
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PKG = os.path.join(ROOT, "agenttrap")
sys.path.insert(0, ROOT)
os.environ["AGENTTRAP_TIME_FACTOR"] = "10"  # tracing slows the timing tests down
os.environ["AGENTTRAP_INPROCESS"] = "1"  # run the CLI in this process so it is traced


def executable_lines(path):
    # Private helper of trace, but it is exactly the list of lines the compiler can run.
    return {n for n in trace._find_executable_linenos(path) if n}


class OnlyOurs:
    """Replacement for trace's ignore list, which caches by module basename.

    The stock one remembers that json/scanner.py is ignored and then also ignores our own
    scanner.py (same basename), and the same for policy.py. Deciding by full path avoids that.
    """

    def names(self, filename, modulename):
        return os.path.normcase(os.path.abspath(filename)).startswith(os.path.normcase(PKG)) is False


def main(argv):
    tracer = trace.Trace(count=True, trace=False)
    tracer.ignore = OnlyOurs()

    def run_tests():  # discovery imports agenttrap, so it must happen under the tracer too
        suite = unittest.defaultTestLoader.discover(os.path.join(ROOT, "tests"), top_level_dir=ROOT)
        return unittest.TextTestRunner(verbosity=0).run(suite)

    result = tracer.runfunc(run_tests)
    counts = tracer.results().counts
    hit_by_file = {}
    for (filename, line), n in counts.items():
        if n:
            hit_by_file.setdefault(os.path.normcase(os.path.abspath(filename)), set()).add(line)

    total = covered = 0
    print(f"\n{'file':32} {'lines':>6} {'hit':>6} {'cover':>7}")
    for name in sorted(os.listdir(PKG)):
        if not name.endswith(".py"):
            continue
        path = os.path.join(PKG, name)
        lines = executable_lines(path)
        hit = lines & hit_by_file.get(os.path.normcase(os.path.abspath(path)), set())
        total += len(lines)
        covered += len(hit)
        pct = 100 * len(hit) / len(lines) if lines else 100
        print(f"agenttrap/{name:22} {len(lines):6} {len(hit):6} {pct:6.1f}%")
        if "--missing" in argv and lines - hit:
            print("    missing:", ", ".join(map(str, sorted(lines - hit))))
    print(f"{'TOTAL':32} {total:6} {covered:6} {100 * covered / total:6.1f}%")
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
