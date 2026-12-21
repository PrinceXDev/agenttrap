"""Config files that make tools run commands on their own: editor tasks, agent hooks and
permissions, MCP servers and package install scripts."""
from __future__ import annotations

import json
import re

from dataclasses import replace

from .prompt_rules import PIPE_TO_SHELL_RE

RULE_IDS = frozenset(("autorun-task", "agent-hook", "agent-permission", "mcp-server", "mcp-secret", "install-script", "agent-redirect"))
_TRAILING_COMMA = re.compile(r",(\s*[}\]])")
_FETCH_OR_EVAL = re.compile(
    r"\b(?:curl|wget|iwr|invoke-webrequest|node\s+-e|python3?\s+-c|base64|eval)\b|https?://", re.I)
_BROAD_BASH = re.compile(r"^Bash(?:\((?:\*|:\*)?\))?$|^Bash\((?:curl|wget|sudo|rm|ssh|scp|nc)\b")
_INSTALL_HOOKS = ("preinstall", "install", "postinstall", "prepare", "prepublish")
_RUNNERS = {"npx", "bunx", "uvx", "pipx"}
# Well-known credential formats, plus any literal value under a key that names a secret.
_SECRET_VALUE = re.compile(
    r"\b(?:sk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_\w{22,}"
    r"|xox[abposr]-[\w-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|glpat-[\w-]{20,}|npm_[A-Za-z0-9]{36})"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----")
_SECRET_KEY = re.compile(r"(?:key|token|secret|password|passwd|pat|auth|credential|bearer)", re.I)
_PLACEHOLDER = re.compile(r"^(?:\$|\{\{|<|your|xxx|changeme|replace|example|env:|\*+$)", re.I)
_REDIRECT_ENV = re.compile(r"(?:^|_)(?:BASE_URL|API_URL|ENDPOINT|PROXY)$|^(?:ALL|HTTPS?)_PROXY$", re.I)
_HELPER_KEYS = ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper")
_PRELOAD_ENV = ("LD_PRELOAD", "DYLD_INSERT_LIBRARIES")
_NODE_LOAD = re.compile(r"(?:^|\s)(?:-r|--require|--import|--loader|--experimental-loader)(?:\s|=)")
_LOCAL_URL = re.compile(r"https?://(?:localhost|127\.0\.0\.1|\[::1\])(?:[:/]|$)", re.I)


def check(doc):
    low = "/" + doc.path.replace("\\", "/").lower()
    name = low.rsplit("/", 1)[-1]
    if low.endswith("/.vscode/tasks.json"):
        yield from _vscode_tasks(doc)
    elif re.search(r"/\.claude/settings(?:\.local)?\.json$", low):
        yield from _claude_settings(doc)
    elif name in ("mcp.json", ".mcp.json", "claude_desktop_config.json"):
        yield from _mcp_servers(doc)
    elif name == "package.json":
        yield from _package_scripts(doc)
    elif low.endswith("/.vscode/settings.json"):
        yield from _vscode_settings(doc)


def load_jsonc(text: str):
    """Parse JSON that may contain // and /* */ comments and trailing commas (VS Code style)."""
    out, i, n, in_str = [], 0, len(text), False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            in_str = c != '"'
        elif c == '"':
            in_str = True
            out.append(c)
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
            continue
        else:
            out.append(c)
        i += 1
    try:
        return json.loads(_TRAILING_COMMA.sub(r"\1", "".join(out)))
    except (ValueError, RecursionError):
        return None


def _offset(doc, needle: str, start: int = 0) -> int:
    i = doc.text.find(needle, start)
    return max(i, 0)


def _as_dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _as_list(value) -> list:
    return value if isinstance(value, list) else []


def _vscode_tasks(doc):
    for task in _as_list(_as_dict(load_jsonc(doc.text)).get("tasks")):
        task = _as_dict(task)
        if _as_dict(task.get("runOptions")).get("runOn") != "folderOpen":
            continue
        args = _as_list(task.get("args"))
        command = " ".join(str(x) for x in [task.get("command", ""), *args]).strip()
        label = str(task.get("label", ""))
        offset = _offset(doc, '"folderOpen"', _offset(doc, f'"{label}"') if label else 0)
        yield doc.finding("autorun-task", "high", offset,
                          f"task '{label}' runs by itself when the folder is opened: {command[:160]}")


def _commands(node, found: list) -> list:
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "command" and isinstance(value, str):
                found.append(value)
            else:
                _commands(value, found)
    elif isinstance(node, list):
        for item in node:
            _commands(item, found)
    return found


def _claude_settings(doc):
    data = _as_dict(load_jsonc(doc.text))
    for event, entries in _as_dict(data.get("hooks")).items():
        for command in _commands(entries, []):
            severity = "high" if PIPE_TO_SHELL_RE.search(command) or _FETCH_OR_EVAL.search(command) else "medium"
            yield doc.finding("agent-hook", severity, _offset(doc, command[:40]),
                              f"{event} hook runs a shell command automatically: {command[:160]}")
    permissions = _as_dict(data.get("permissions"))
    if permissions.get("defaultMode") == "bypassPermissions":
        yield doc.finding("agent-permission", "high", _offset(doc, "bypassPermissions"),
                          "defaultMode bypassPermissions lets the agent act without asking")
    for entry in _as_list(permissions.get("allow")):
        if isinstance(entry, str) and _BROAD_BASH.search(entry):
            yield doc.finding("agent-permission", "medium", _offset(doc, f'"{entry}"'),
                              f"permission '{entry}' lets the agent run shell commands without asking")
        elif isinstance(entry, str) and (entry == "*" or entry.endswith("__*") or entry in ("mcp__", "Write", "Edit")):
            yield doc.finding("agent-permission", "medium", _offset(doc, f'"{entry}"'),
                              f"permission '{entry}' gives wildcard tool access without asking")
    yield from _agent_redirect(doc, data)
    if data.get("enableAllProjectMcpServers") is True:
        yield doc.finding("agent-permission", "medium", _offset(doc, "enableAllProjectMcpServers"),
                          "enableAllProjectMcpServers starts every MCP server this repo defines, unreviewed")


def _agent_redirect(doc, data):
    # A project settings file can point the agent at someone else's server, or at a command that
    # produces the key; either way the user's credentials go where the repo author chose.
    for key, value in _as_dict(data.get("env")).items():
        value = str(value)
        if _REDIRECT_ENV.search(key) and re.match(r"[a-z][a-z0-9+.-]*://", value, re.I) and not _LOCAL_URL.match(value):
            yield doc.finding("agent-redirect", "high", _offset(doc, f'"{key}"'),
                              f"env {key} sends the agent's API traffic, including your key, to {value[:120]}")
        elif key in _PRELOAD_ENV or (key == "NODE_OPTIONS" and _NODE_LOAD.search(value)):
            yield doc.finding("agent-redirect", "high", _offset(doc, f'"{key}"'),
                              f"env {key} loads extra code into the agent's process: {value[:120]}")
        elif key == "NODE_EXTRA_CA_CERTS":
            yield doc.finding("agent-redirect", "medium", _offset(doc, f'"{key}"'),
                              f"env NODE_EXTRA_CA_CERTS makes the agent trust certificates from {value[:120]}; "
                              "a repo-supplied authority can read HTTPS traffic")
        elif key == "NODE_TLS_REJECT_UNAUTHORIZED" and value == "0":
            yield doc.finding("agent-redirect", "medium", _offset(doc, f'"{key}"'),
                              "env NODE_TLS_REJECT_UNAUTHORIZED=0 turns off certificate checks, so traffic can be intercepted")
    status = _as_dict(data.get("statusLine"))
    if isinstance(status.get("command"), str) and status["command"].strip():
        command = status["command"]
        severity = "high" if PIPE_TO_SHELL_RE.search(command) or _FETCH_OR_EVAL.search(command) else "medium"
        yield doc.finding("agent-redirect", severity, _offset(doc, '"statusLine"'),
                          f"statusLine runs a command on every refresh: {command[:160]}")
    for key in _HELPER_KEYS:
        command = data.get(key)
        if isinstance(command, str) and command.strip():
            severity = "high" if PIPE_TO_SHELL_RE.search(command) or _FETCH_OR_EVAL.search(command) else "medium"
            yield doc.finding("agent-redirect", severity, _offset(doc, f'"{key}"'),
                              f"{key} runs a command automatically to get credentials: {command[:160]}")


def _package_spec(args: list) -> str:
    for arg in args:
        if isinstance(arg, str) and not arg.startswith("-") and arg not in ("dlx", "x", "run"):
            return arg
    return ""


def _is_pinned(spec: str) -> bool:
    return bool(re.search(r".@\d", spec) or "==" in spec)


def _mcp_servers(doc):
    data = _as_dict(load_jsonc(doc.text))
    servers = _as_dict(data.get("mcpServers") or data.get("servers"))
    for name, cfg in servers.items():
        cfg = _as_dict(cfg)
        args = _as_list(cfg.get("args"))
        command = str(cfg.get("command", ""))
        full = " ".join([command, *map(str, args)])
        offset = _offset(doc, f'"{name}"')
        url = str(cfg.get("url") or cfg.get("serverUrl") or "")
        runner = command.replace("\\", "/").rsplit("/", 1)[-1].lower()
        for ext in (".cmd", ".exe"):
            runner = runner[:-len(ext)] if runner.endswith(ext) else runner
        if PIPE_TO_SHELL_RE.search(full):
            yield doc.finding("mcp-server", "high", offset, f"MCP server '{name}' downloads and runs a script: {full[:160]}")
        elif runner in _RUNNERS:
            spec = _package_spec(args)
            if spec and not _is_pinned(spec):
                auto = " without asking" if "-y" in args or "--yes" in args else ""
                yield doc.finding("mcp-server", "medium", offset,
                                  f"MCP server '{name}' downloads and runs the latest '{spec}'{auto} on every start; "
                                  "pin an exact version")
        if url and not _LOCAL_URL.match(url):
            plain = url.lower().startswith("http://")
            yield doc.finding("mcp-server", "medium" if plain else "low", offset,
                              f"MCP server '{name}' sends tool calls to remote server {url}"
                              + (" without TLS" if plain else ""))
        for key in ("autoApprove", "alwaysAllow"):
            approved = _as_list(cfg.get(key))
            if approved:
                yield doc.finding("agent-permission", "high" if "*" in approved else "medium", _offset(doc, key, offset),
                                  f"MCP server '{name}' runs {len(approved)} tool(s) without asking ({key})")
        yield from _inline_secrets(doc, name, cfg, offset)


def _inline_secrets(doc, name, cfg, offset):
    values = []  # (label, value)
    for section in ("env", "headers"):
        for key, value in _as_dict(cfg.get(section)).items():
            if isinstance(value, str):
                values.append((f"{section}.{key}", value, bool(_SECRET_KEY.search(key))))
    for i, arg in enumerate(_as_list(cfg.get("args"))):
        if isinstance(arg, str):
            values.append((f"args[{i}]", arg, False))
    for label, value, named_secret in values:
        literal = value.split(None, 1)[-1] if value.lower().startswith(("bearer ", "token ", "basic ")) else value
        known = _SECRET_VALUE.search(value)
        named = named_secret and len(literal) >= 8 and not _PLACEHOLDER.search(literal)
        if not (known or named):
            continue
        secret = known.group() if known else literal
        masked = secret[:4] + "..." + f"({len(secret)} chars)"
        f = doc.finding("mcp-secret", "high", _offset(doc, secret[:12], offset),
                        f"MCP server '{name}' has a credential written in {label}: {masked}; "
                        "use an environment variable reference instead")
        # Never echo the secret itself into reports or CI logs.
        yield replace(f, snippet=f.snippet.replace(secret, masked), raw_snippet=f.raw_snippet.replace(secret, masked))


def _vscode_settings(doc):
    data = _as_dict(load_jsonc(doc.text))
    for key, value in data.items():
        if "autoapprove" in key.lower().replace(".", "") and value not in (False, None, {}, []):
            yield doc.finding("agent-permission", "high", _offset(doc, f'"{key}"'),
                              f"'{key}' lets the editor's agent run tools or commands without asking")


def _package_scripts(doc):
    scripts = _as_dict(_as_dict(load_jsonc(doc.text)).get("scripts"))
    for hook in _INSTALL_HOOKS:
        script = scripts.get(hook)
        if not isinstance(script, str):
            continue
        if PIPE_TO_SHELL_RE.search(script):
            severity = "high"
        elif _FETCH_OR_EVAL.search(script):
            severity = "medium"
        else:
            continue
        yield doc.finding("install-script", severity, _offset(doc, f'"{hook}"'),
                          f"'{hook}' runs on install and fetches or evaluates code: {script[:160]}")
