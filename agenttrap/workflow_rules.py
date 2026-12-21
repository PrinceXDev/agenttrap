"""GitHub workflows that hand text written by outsiders to an AI agent.

An issue title is attacker-controlled input. If a workflow triggered by issues, comments or
pull_request_target feeds it to an agent that holds write access or secrets, the attacker
effectively writes the agent's instructions. No YAML library is needed: workflows are read by
indentation, which is enough to split jobs, steps and permission blocks.
"""
from __future__ import annotations

import re

RULE_IDS = frozenset(("ci-agent-injection",))

_UNTRUSTED_TRIGGER = re.compile(
    r"\b(issues|issue_comment|pull_request_target|pull_request_review|pull_request_review_comment|"
    r"discussion|discussion_comment)\b")
_AGENT_USES = re.compile(
    r"\buses:\s*['\"]?([\w./-]*(?:claude|codex|gemini|openai|copilot|openhands|pr-agent|aider|cline|"
    r"ai-inference|devin|gpt|llm)[\w./@-]*)", re.I)
_AGENT_RUN = re.compile(
    r"\b(?:claude\s+(?:-p|--print)\b|codex\s+exec\b|gemini\s+(?:-p|--prompt)\b|aider\s+--|openhands\b"
    r"|@anthropic-ai/claude-code|@google/gemini-cli|@openai/codex)", re.I)
_WRITE = re.compile(r"(?:^|\s)(?:[\w-]+:\s*write\b|write-all\b)")
_SECRET = re.compile(r"secrets\.(?!GITHUB_TOKEN\b)(\w+)")
_UNTRUSTED_TEXT = re.compile(
    r"\$\{\{\s*(?:github\.event\.(?:issue\.(?:title|body)|comment\.body|review\.body|review_comment\.body|"
    r"pull_request\.(?:title|body|head\.(?:ref|label))|discussion\.(?:title|body))|github\.head_ref)")
_GATE = re.compile(
    r"author_association|github\.actor\s*(?:==|!=)|sender\.login|comment\.user\.login|label\.name\s*==|"
    r"contains\(\s*(?:fromJSON|toJSON)", re.I)
_OPEN_TO_ALL = re.compile(r"allowed_non_write_users\s*:\s*['\"]?\*|--dangerously-skip-permissions", re.I)
_BASH_TOOL = re.compile(r"allowed[_-]?tools[^\n]*\bBash\b", re.I)


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _meaningful(line: str) -> bool:
    s = line.strip()
    return bool(s) and not s.startswith("#")


def _block(lines: list, start: int) -> int:
    """Index just past the lines nested under lines[start]."""
    base, i = _indent(lines[start]), start + 1
    while i < len(lines) and (not _meaningful(lines[i]) or _indent(lines[i]) > base):
        i += 1
    return i


def _triggers(lines: list) -> set:
    for i, line in enumerate(lines):
        if re.match(r"""^["']?on["']?\s*:""", line):
            return set(_UNTRUSTED_TRIGGER.findall("\n".join(lines[i:_block(lines, i)])))
    return set()


def _jobs(lines: list) -> list:
    """[(first line, end line)] for each job under the top-level 'jobs:' key."""
    for i, line in enumerate(lines):
        if re.match(r"^jobs\s*:\s*$", line):
            end, starts, child = _block(lines, i), [], None
            for j in range(i + 1, end):
                if _meaningful(lines[j]):
                    child = _indent(lines[j]) if child is None else child
                    if _indent(lines[j]) == child:
                        starts.append(j)
            return [(s, starts[k + 1] if k + 1 < len(starts) else end) for k, s in enumerate(starts)]
    return []


def _step_bounds(lines: list, at: int, lo: int, hi: int) -> tuple:
    start = at
    while start > lo and not re.match(r"\s*-\s", lines[start]):
        start -= 1
    dash = _indent(lines[start])
    end = start + 1
    while end < hi and (not _meaningful(lines[end]) or _indent(lines[end]) > dash):
        end += 1
    return start, end


def _write_access(lines: list, lo: int, hi: int, top: str) -> str:
    """'' when read-only, else a short reason. Without a permissions block the token may be read-write."""
    for i in range(lo, hi):
        if re.match(r"\s*permissions\s*:", lines[i]):
            text = "\n".join(lines[i:_block(lines, i)]) if lines[i].rstrip().endswith(":") else lines[i]
            return "write permissions" if _WRITE.search(text) else ""
    if top:
        return "write permissions" if _WRITE.search(top) else ""
    return "default token permissions (often read-write)"


def check(doc):
    if not re.search(r"(?:^|/)\.github/workflows/[^/]+\.ya?ml$", doc.path.replace("\\", "/").lower()):
        return
    rows = list(doc.lines())  # real newlines only, so offsets stay exact
    lines, offsets = [t for _, _, t in rows], [o for _, o, _ in rows]
    triggers = _triggers(lines)
    if not triggers:
        return
    jobs = _jobs(lines)
    first_job = jobs[0][0] if jobs else len(lines)
    header = lines[:first_job]
    top_perm = ""
    for i, line in enumerate(header):
        if re.match(r"^permissions\s*:", line):
            top_perm = "\n".join(header[i:_block(header, i)]) if line.rstrip().endswith(":") else line
    top_secrets = {m for m in _SECRET.findall("\n".join(header))}

    for lo, hi in jobs:
        agent_lines = []
        for i in range(lo, hi):
            if not _meaningful(lines[i]):
                continue
            m = _AGENT_USES.search(lines[i])
            if m and not lines[i].lstrip().startswith("#"):
                agent_lines.append((i, m.group(1)))
            elif _AGENT_RUN.search(lines[i]):
                agent_lines.append((i, _AGENT_RUN.search(lines[i]).group().strip()))
        if not agent_lines:
            continue
        job_text = "\n".join(lines[lo:hi])
        secrets = sorted(top_secrets | set(_SECRET.findall(job_text)))
        write = _write_access(lines, lo, hi, top_perm)
        inner = next((_indent(lines[j]) for j in range(lo + 1, hi) if _meaningful(lines[j])), 0)
        job_if = [lines[j] for j in range(lo + 1, hi) if re.match(r"\s*if\s*:", lines[j]) and _indent(lines[j]) == inner]
        for i, name in agent_lines:
            s, e = _step_bounds(lines, i, lo, hi)
            step_text = "\n".join(lines[s:e])
            step_if = [ln for ln in lines[s:e] if re.match(r"\s*(?:-\s+)?if\s*:", ln)]
            open_to_all = bool(_OPEN_TO_ALL.search(step_text))
            gated = bool(_GATE.search("\n".join(job_if + step_if))) and not open_to_all
            reach = []
            if write:
                reach.append(write)
            if secrets:
                reach.append("secret" + ("s " if len(secrets) > 1 else " ") + ", ".join(secrets[:3]))
            severity = "high" if reach else "medium"
            if gated:
                severity = {"high": "medium", "medium": "low"}[severity]
            notes = []
            if _UNTRUSTED_TEXT.search(job_text):
                notes.append("outsider text is pasted straight into the job")
            if open_to_all:
                notes.append("it accepts users without write access or skips permission prompts")
            if _BASH_TOOL.search(step_text):
                notes.append("it may run shell commands")
            if gated:
                notes.append("an 'if:' check on who triggered it lowers the risk")
            message = (f"AI agent step '{name}' runs on {', '.join(sorted(triggers))}, so anyone who can write an "
                       "issue, comment or PR title can instruct it")
            message += (f"; it has {' and '.join(reach)}" if reach else "")
            message += ("; " + "; ".join(notes)) if notes else ""
            yield doc.finding("ci-agent-injection", severity, offsets[i] + _indent(lines[i]), message)
