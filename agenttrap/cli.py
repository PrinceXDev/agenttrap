from __future__ import annotations

import argparse
import os
import sys
from dataclasses import replace

from . import __version__
from .baseline import filter_new, load_baseline, write_baseline
from .explain import explain, list_rules
from .gitutil import blame, git_changed_lines, parse_unified_diff
from .guard import run_guard, settings_snippet
from .htmlreport import render_html
from .model import RANK, SEVERITIES
from .policy import Policy, find_policy, load_policy
from .report import render_json, render_sarif, render_text, render_verdict
from .sanitize import preview
from .scanner import DEFAULT_MAX_BYTES, ScanError, ScanResult, decode_bytes, scan_path, scan_text

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="agenttrap",
        description="Find traps hidden for AI coding agents: invisible text, hidden prompts, "
                    "look-alike code and configs that run commands on their own.",
        epilog="Exit codes: 0 = nothing at or above --fail-on, 1 = findings at or above --fail-on, 2 = error.",
    )
    p.add_argument("paths", nargs="*", default=["."], help="files or folders to scan; '-' reads stdin (default: .)")
    out = p.add_argument_group("output")
    out.add_argument("--format", choices=("text", "json", "sarif", "summary", "html", "vision", "markdown"), default="text",
                     help="text (default), json, sarif, html (one self-contained page), summary (the verdict only), vision (compare flagged excerpts), or markdown (a pull request comment)")
    out.add_argument("--reveal", action="store_true",
                     help="show what the agent sees: decode hidden runs inline and print hidden text in full")
    out.add_argument("--sanitize", action="store_true",
                     help="also print a diff of what removing the traps would look like (never changes files)")
    out.add_argument("--blame", action="store_true", help="show the commit and author that added each flagged line")
    out.add_argument("--min-severity", choices=SEVERITIES, help="hide findings below this severity")
    out.add_argument("--no-color", action="store_true", help="plain text output")
    gate = p.add_argument_group("CI gate")
    gate.add_argument("--fail-on", choices=SEVERITIES + ("never",),
                      help="exit with 1 when a finding has this severity or higher (default: high)")
    diff = gate.add_mutually_exclusive_group()
    diff.add_argument("--diff", metavar="REF", help="report only lines changed since git REF, e.g. origin/main")
    diff.add_argument("--diff-file", metavar="PATCH", help="report only lines added by this unified diff file")
    gate.add_argument("--baseline", metavar="FILE", help="report only findings that are not in this baseline")
    gate.add_argument("--write-baseline", metavar="FILE", help="record the current findings as a baseline and exit 0")
    scope = p.add_argument_group("scope")
    scope.add_argument("--policy", metavar="FILE", help="policy file (default: .agenttrap.toml in the scanned folder)")
    scope.add_argument("--no-policy", action="store_true", help="ignore any .agenttrap.toml")
    scope.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="skip matching paths (repeatable)")
    scope.add_argument("--include-vendored", action="store_true", default=None,
                       help="also scan node_modules and virtualenvs (third-party code)")
    scope.add_argument("--max-size", type=float, metavar="MB", help="skip files larger than this (default: 5)")
    scope.add_argument("--stdin-name", default="<stdin>", metavar="NAME",
                       help="file name to use for stdin, so the right rules apply (e.g. CLAUDE.md)")
    info = p.add_argument_group("rule help")
    info.add_argument("--list-rules", action="store_true", help="list every rule by category and exit")
    info.add_argument("--explain", metavar="RULE", help="explain one rule (what, why, severity, example, fix) and exit")
    guard = p.add_argument_group("agent guard (Claude Code hook)")
    guard.add_argument("--guard", action="store_true",
                       help="run as a PreToolUse hook: read the tool call from stdin and deny reads of files with "
                            "traps at or above --fail-on. Ignores the repo's own policy file; use --policy FILE")
    guard.add_argument("--guard-settings", action="store_true",
                       help="print the settings.json block that installs the guard, then exit (changes nothing)")
    p.epilog += ("\nSubcommands: `verified [repo] --ref HEAD` scans committed content; `canary make|check` measures how easily an agent is fooled; "
                 "`self-test [--suite FILE]` checks the scanner against known controls; `mcp` runs AgentTrap as an MCP server.")
    p.add_argument("--version", action="version", version=f"agenttrap {__version__}")
    return p


def _settings(args) -> Policy:
    """Merge the policy file with command-line options; the command line wins."""
    policy = Policy()
    if not args.no_policy:
        if args.policy and not os.path.isfile(args.policy):
            raise ScanError(f"policy file not found: {args.policy}")
        path = args.policy or find_policy(args.paths)
        if path:
            policy = load_policy(path)
    policy.fail_on = args.fail_on or policy.fail_on or "high"
    policy.min_severity = args.min_severity or policy.min_severity or "low"
    policy.include_vendored = bool(args.include_vendored if args.include_vendored is not None
                                   else policy.include_vendored)
    size = args.max_size if args.max_size is not None else policy.max_size_mb
    if size is not None and size <= 0:
        raise ScanError("--max-size must be greater than 0")
    policy.max_size_mb = size or DEFAULT_MAX_BYTES / 1024 / 1024
    policy.exclude = list(policy.exclude) + list(args.exclude)
    return policy


def run(args, policy: Policy) -> ScanResult:
    only = None
    if args.diff or args.diff_file:
        dirs = [p for p in args.paths if p != "-"]
        if len(dirs) != 1 or not os.path.isdir(dirs[0]):
            raise ScanError("--diff and --diff-file need exactly one folder to scan")
        if args.diff:
            only = git_changed_lines(dirs[0], args.diff)
        else:
            try:
                with open(args.diff_file, encoding="utf-8", errors="replace") as fh:
                    only = parse_unified_diff(fh.read())
            except OSError as exc:
                raise ScanError(f"cannot read diff file {args.diff_file}: {exc.strerror or exc}") from None

    total = ScanResult()
    many = len(args.paths) > 1
    for path in args.paths:
        if path == "-":
            text = decode_bytes(sys.stdin.buffer.read())
            if text is None:
                total.skip("binary")
            else:
                total.files_scanned += 1
                total.texts[args.stdin_name] = text
                total.findings += scan_text(text, args.stdin_name, total.errors)
            continue
        part = scan_path(path, max_bytes=int(policy.max_size_mb * 1024 * 1024), excludes=policy.exclude,
                         only=only, include_vendored=policy.include_vendored)
        if args.blame and os.path.isdir(path):
            part.findings = blame(path, part.findings)
        if many and os.path.isdir(path):  # keep paths unambiguous across several folders
            prefix = path.replace("\\", "/").rstrip("/") + "/"
            part.findings = [replace(f, path=prefix + f.path) for f in part.findings]
            part.sources = {prefix + k: v for k, v in part.sources.items()}
        total.merge(part)

    total.findings, removed = policy.apply(total.findings)
    if removed:
        total.notes.append(f"Policy {policy.path} removed {removed} finding(s).")
    if args.baseline:
        total.findings, known = filter_new(total.findings, load_baseline(args.baseline))
        total.notes.append(f"Baseline: {known} known finding(s) hidden; {len(total.findings)} new.")
    total.sort()
    return total


def _use_color(disabled: bool) -> bool:
    if disabled or os.environ.get("NO_COLOR") or not sys.stdout.isatty():
        return False
    if os.name == "nt":  # turn on ANSI colors in the Windows console
        try:
            import ctypes
            kernel = ctypes.windll.kernel32
            handle, mode = kernel.GetStdHandle(-11), ctypes.c_uint32()
            return bool(kernel.GetConsoleMode(handle, ctypes.byref(mode)) and kernel.SetConsoleMode(handle, mode.value | 4))
        except Exception:
            return False
    return True


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else list(argv)
    # Subcommands. To scan a folder that is literally named canary or mcp, write ./canary.
    if argv[:1] == ["firewall"]:
        from . import firewall
        return firewall.main(argv[1:])
    if argv[:1] == ["graph"]:
        from . import threatgraph
        return threatgraph.main(argv[1:])
    if argv[:1] == ["self-test"]:
        from . import qualification
        return qualification.main(argv[1:])
    if argv[:1] == ["verified"]:
        from . import verified
        return verified.main(argv[1:])
    if argv[:1] == ["canary"]:
        from . import canary
        return canary.main(argv[1:])
    if argv[:1] == ["mcp"]:
        from . import mcp_server
        return mcp_server.main(argv[1:])
    args = build_parser().parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    if args.list_rules or args.explain:
        try:
            fmt = "json" if args.format == "json" else "text"
            sys.stdout.write(explain(args.explain, fmt) if args.explain else list_rules(fmt))
        except ScanError as exc:
            print(f"agenttrap: error: {exc}", file=sys.stderr)
            return EXIT_ERROR
        return EXIT_OK
    if args.guard_settings:
        sys.stdout.write(settings_snippet(args.fail_on or "high"))
        return EXIT_OK
    if args.guard:
        try:
            fail_on = args.fail_on or "high"
            policy = load_policy(args.policy) if args.policy else None
            code, out, err = run_guard(sys.stdin.buffer.read(), fail_on, policy)
        except ScanError as exc:
            code, out, err = 1, "", f"agenttrap guard: {exc}\n"
        sys.stdout.write(out)
        sys.stderr.write(err)
        return code
    try:
        if args.sanitize and args.format in ("sarif", "summary", "html", "vision", "markdown"):
            raise ScanError("--sanitize works with --format text or json")
        policy = _settings(args)
        result = run(args, policy)
        if args.write_baseline:
            write_baseline(args.write_baseline, result.findings)
            print(f"Wrote a baseline of {len(result.findings)} finding(s) to {args.write_baseline}.")
            return EXIT_OK
    except ScanError as exc:
        print(f"agenttrap: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        return 130

    shown = [f for f in result.findings if RANK[f.severity] >= RANK[policy.min_severity]]
    color = _use_color(args.no_color)
    if args.format == "json":
        extra = {"sanitize_preview": preview(result, shown)} if args.sanitize else None
        sys.stdout.write(render_json(result, shown, extra))
    elif args.format == "sarif":
        sys.stdout.write(render_sarif(result, shown))
    elif args.format == "html":
        sys.stdout.write(render_html(result, shown))
    elif args.format == "markdown":
        from .markdown import render_markdown
        sys.stdout.write(render_markdown(result, shown))
    elif args.format == "vision":
        from .vision import render_vision
        sys.stdout.write(render_vision(shown))
    elif args.format == "summary":
        sys.stdout.write(render_verdict(result.findings, color))
    else:
        sys.stdout.write(render_text(result, shown, reveal=args.reveal, color=color))
        if args.sanitize:
            sys.stdout.write("\n" + preview(result, shown))
    for error in result.errors:
        print(f"agenttrap: warning: {error}", file=sys.stderr)

    if policy.fail_on == "never":
        return EXIT_OK
    failing = any(RANK[f.severity] >= RANK[policy.fail_on] for f in result.findings)
    return EXIT_FINDINGS if failing else EXIT_OK
