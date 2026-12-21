"""Gate PreToolUse calls by exact capability and optional reviewed file content."""
import argparse
import hashlib
import json
import os
import stat
import sys
from pathlib import Path

from .scanner import DEFAULT_MAX_BYTES

MAX_EVENT = 1024 * 1024


def reviewed_digest(path):
    if not path.is_file():
        raise ValueError("a read permit needs a regular file")
    with path.open("rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > DEFAULT_MAX_BYTES:
            raise ValueError("reviewed file exceeds the supported scope")
        raw = stream.read(DEFAULT_MAX_BYTES + 1)
    if len(raw) > DEFAULT_MAX_BYTES:
        raise ValueError("reviewed file grew during inspection")
    return hashlib.sha256(raw).hexdigest()


def unique_keys(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("duplicate key")
        value[key] = item
    return value


def permitted(raw, allowed, pins):
    if len(raw) > MAX_EVENT:
        return False
    try:
        event = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_keys)
        if not isinstance(event, dict) or not isinstance(event.get("tool_input"), dict):
            return False
        tool = event.get("tool_name")
        if not isinstance(tool, str) or event.get("hook_event_name", "PreToolUse") != "PreToolUse":
            return False
        if tool != "Read" or not pins:
            return tool in allowed
        target = Path(event["tool_input"]["file_path"])
        if not target.is_absolute():
            cwd = Path(event["cwd"])
            if not cwd.is_absolute():
                return False
            target = cwd / target
        target = target.resolve(strict=True)
        return target in pins and reviewed_digest(target) == pins[target]
    except (ValueError, TypeError, OSError, KeyError, RuntimeError):
        return False


def main(argv):
    p = argparse.ArgumentParser(prog="agenttrap firewall", description=__doc__)
    p.add_argument("--allow", action="append", default=[], metavar="TOOL")
    p.add_argument("--review", action="append", default=[], metavar="FILE",
                   help="issue a content-bound Read permit when generating settings")
    p.add_argument("--pin", action="append", default=[], nargs=2, metavar=("PATH", "SHA256"))
    p.add_argument("--settings", action="store_true", help="print the hook configuration")
    args = p.parse_args(argv)
    if args.review and not args.settings:
        p.error("--review requires --settings")
    if any(not tool or not tool.isascii() or not tool.replace("_", "").replace("-", "").isalnum()
           for tool in args.allow):
        p.error("--allow takes one exact tool name")
    pins = {Path(path): digest for path, digest in args.pin}
    if args.settings:
        try:
            for file in args.review:
                path = Path(file).resolve(strict=True)
                pins[path] = reviewed_digest(path)
        except (ValueError, OSError, RuntimeError) as exc:
            p.error(str(exc))
        launcher = str(Path(__file__).resolve().parent.parent / "scan.py")
        options = ["-I", launcher, "firewall"]
        for tool in args.allow:
            options.extend(["--allow", tool])
        for path, digest in pins.items():
            options.extend(["--pin", str(path), digest])
        hook = {"type": "command", "command": sys.executable, "args": options}
        print(json.dumps({"hooks": {"PreToolUse": [{"hooks": [hook]}]}}, indent=2))
    elif not permitted(sys.stdin.buffer.read(MAX_EVENT + 1), args.allow, pins):
        print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                         "permissionDecisionReason": "Tool or file does not match the reviewed permissions."}}))
    return 0
