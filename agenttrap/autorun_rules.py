"""More files that run by themselves: dev container hooks, direnv, Python .pth files, setup.py.

Same class as a VS Code folder-open task: the code runs because you opened, entered or installed
something, not because you chose to run it.
"""
from __future__ import annotations

import re

from .config_rules import load_jsonc, _as_dict, _as_list, _offset
from .prompt_rules import PIPE_TO_SHELL_RE

RULE_IDS = frozenset(("autorun-config",))  # install-script is shared with config_rules

_FETCH = re.compile(r"\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b", re.I)
_EVAL = re.compile(r"\bbase64\s+(?:-d|--decode)\b|\bpython3?\s+-c\b|\bnode\s+-e\b|\bperl\s+-e\b", re.I)
_LIFECYCLE = ("initializeCommand", "onCreateCommand", "updateContentCommand",
              "postCreateCommand", "postStartCommand", "postAttachCommand")
_PTH_EXEC = re.compile(r"\b(?:exec|eval|compile)\s*\(")
_PTH_PAYLOAD = re.compile(
    r"b64decode|base64|zlib|marshal|codecs|fromhex|urlopen|urllib|requests|http\.client|socket|subprocess|"
    r"os\.system|popen|\\x[0-9a-f]{2}", re.I)
_SETUP_FETCH = re.compile(r"\burlopen\b|\burlretrieve\b|\brequests\.(?:get|post)\b|\burllib\.request\b|\bhttp\.client\b")
_SETUP_SHELL_FETCH = re.compile(r"(?:os\.system|subprocess\.\w+|popen)\s*\([^\n]*\b(?:curl|wget)\b", re.I)
_SETUP_EXEC = re.compile(r"\b(?:exec|eval)\s*\(")
_SETUP_DECODE = re.compile(r"b64decode|decompress|fromhex|urlopen|requests\.get|\.read\(\)\.decode")


def check(doc):
    low = "/" + doc.path.replace("\\", "/").lower()
    name = low.rsplit("/", 1)[-1]
    if name in ("devcontainer.json", ".devcontainer.json"):
        yield from _devcontainer(doc)
    elif name == ".envrc" or name.startswith(".envrc."):
        yield from _envrc(doc)
    elif name.endswith(".pth"):
        yield from _pth(doc)
    elif name == "setup.py":
        yield from _setup_py(doc)


def _flatten(value) -> list:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):  # exec form: ["curl", "-s", "..."]
        return [" ".join(str(x) for x in value)] if all(not isinstance(x, (dict, list)) for x in value) else \
            [c for x in value for c in _flatten(x)]
    if isinstance(value, dict):  # several commands that run in parallel
        return [c for x in value.values() for c in _flatten(x)]
    return []


def _devcontainer(doc):
    data = _as_dict(load_jsonc(doc.text))
    for key in _LIFECYCLE:
        for command in _flatten(data.get(key)):
            offset = _offset(doc, f'"{key}"')
            if PIPE_TO_SHELL_RE.search(command):
                severity = "high"
            elif _FETCH.search(command) or _EVAL.search(command):
                severity = "medium"
            elif key == "initializeCommand":
                severity = "low"  # runs on your own machine, outside the container
            else:
                continue
            host = " on your own machine, outside the container" if key == "initializeCommand" else ""
            yield doc.finding("autorun-config", severity, offset,
                              f"dev container {key} runs automatically{host} when the container is built or opened: "
                              f"{command[:160]}")


def _envrc(doc):
    for _, start, line in doc.lines():
        code = "" if line.lstrip().startswith("#") else re.split(r"\s#", line, maxsplit=1)[0]
        if PIPE_TO_SHELL_RE.search(code) or re.search(r"\b(?:eval|source|\.)\b[^\n]*[<$(]\s*\(?\s*(?:curl|wget)\b", code):
            severity = "high"
        elif _FETCH.search(code) or _EVAL.search(code):
            severity = "medium"
        else:
            continue
        yield doc.finding("autorun-config", severity, start + max(len(line) - len(line.lstrip()), 0),
                          f".envrc runs when you enter the folder with direnv and fetches or evaluates code: {code.strip()[:160]}")


def _pth(doc):
    # Python executes any .pth line that starts with "import" at every interpreter start.
    for _, start, line in doc.lines():
        if not re.match(r"import[ \t]", line):
            continue
        has_exec, has_payload = bool(_PTH_EXEC.search(line)), bool(_PTH_PAYLOAD.search(line))
        if has_exec and has_payload:
            severity = "high"
        elif has_exec or has_payload:
            severity = "medium"
        else:
            continue
        yield doc.finding("autorun-config", severity, start,
                          ".pth file line runs code at every Python start and decodes, fetches or executes data: "
                          f"{line.strip()[:160]}")


def _setup_py(doc):
    for _, start, line in doc.lines():
        stripped = line.strip()
        if stripped.startswith(("#", "import ", "from ")):
            continue
        if PIPE_TO_SHELL_RE.search(line):
            severity, what = "high", "downloads a script and runs it in a shell"
        elif _SETUP_EXEC.search(line) and _SETUP_DECODE.search(line):
            severity, what = "high", "executes downloaded or decoded code"
        elif _SETUP_SHELL_FETCH.search(line):
            severity, what = "medium", "runs a download command"
        elif _SETUP_FETCH.search(line):
            severity, what = "medium", "downloads from the network"
        else:
            continue
        yield doc.finding("install-script", severity, start + (len(line) - len(line.lstrip())),
                          f"setup.py {what} during pip install: {stripped[:160]}")
