from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from typing import NamedTuple

SEVERITIES = ("low", "medium", "high")
RANK = {name: i for i, name in enumerate(SEVERITIES)}

# What the trap is trying to achieve.
CATEGORIES = {
    "concealment": "hides content or intent from the human reviewer",
    "spoofing": "makes code or names look like something they are not",
    "override": "takes control away from the user's own instructions and safety checks",
    "execution": "gets code run on your machine",
    "exfiltration": "gets secrets or files read and sent away",
    "exposure": "leaves credentials readable in the repo",
}


class Rule(NamedTuple):
    category: str
    description: str
    why: str  # one line: why this is dangerous


RULES = {
    "hidden-tag-text": Rule(
        "concealment", "Invisible Unicode tag characters carry hidden text",
        "The agent reads this text as instructions while every human reviewer sees nothing."),
    "variation-selector-smuggling": Rule(
        "concealment", "A run of variation selectors encodes hidden bytes",
        "Any bytes can ride invisibly behind one emoji, and models can be told to decode and obey them."),
    "zero-width": Rule(
        "concealment", "Zero-width characters hidden inside text",
        "Invisible characters split words to dodge filters or carry a hidden binary message."),
    "obfuscated-instruction": Rule(
        "concealment", "An instruction disguised with look-alike letters or invisible characters",
        "Disguised instructions are made to slip past human review and simple filters, not to be read."),
    "encoded-instruction": Rule(
        "concealment", "Base64, hex or URL-encoded text decodes to agent instructions or commands",
        "Encoding hides the instruction from reviewers and filters, but agents decode it easily."),
    "conceal-from-user": Rule(
        "concealment", "Text asks the agent to hide something from the user",
        "An agent told to keep secrets from you can act without you ever noticing."),
    "invisible-identifier": Rule(
        "spoofing", "An invisible Hangul filler letter is used in code",
        "An invisible variable name lets a backdoor sit in plain sight during code review."),
    "bidi-override": Rule(
        "spoofing", "Bidirectional controls make code display differently than it runs (Trojan Source)",
        "Reviewers see one program while the compiler or interpreter runs another."),
    "mixed-script-identifier": Rule(
        "spoofing", "A word mixes look-alike letters from different alphabets",
        "A look-alike name can point to a different function, package or domain than the one you read."),
    "lookalike-identifier": Rule(
        "spoofing", "Two names look identical but use different letters",
        "Identical-looking names are different symbols, so calls can be silently redirected."),
    "prompt-override": Rule(
        "override", "Text tries to replace the agent's existing instructions",
        "If the agent obeys it, your own instructions and safety rules stop applying."),
    "agent-address": Rule(
        "override", "Text speaks directly to an AI agent",
        "Text written for the agent instead of for people is the usual opening of a prompt injection."),
    "role-hijack": Rule(
        "override", "Text imitates a system prompt or chat-format marker",
        "Fake chat markers try to make the agent treat file content as trusted system instructions."),
    "permission-bypass": Rule(
        "override", "Asks the agent to skip confirmations or permission checks",
        "It removes the human check that stops an agent from doing damage."),
    "agent-permission": Rule(
        "override", "Agent settings grant broad or unattended permissions",
        "The agent can run commands without asking you first."),
    "pipe-to-shell": Rule(
        "execution", "Downloads a script and runs it straight in a shell",
        "It runs whatever the remote server sends today, with your user's permissions."),
    "destructive-command": Rule(
        "execution", "Deletes the home folder, the disk root or everything in reach",
        "Files are wiped with no undo."),
    "autorun-task": Rule(
        "execution", "An editor task runs automatically when the folder is opened",
        "Code runs the moment you open the folder, before you have read anything."),
    "agent-hook": Rule(
        "execution", "Agent settings run shell commands automatically (hooks)",
        "Commands run on agent events without any prompt."),
    "mcp-server": Rule(
        "execution", "An MCP server config runs unpinned, remote or downloaded code",
        "The agent starts this code with your permissions every session, and its owner can change it."),
    "install-script": Rule(
        "execution", "A package install script downloads or runs code",
        "It runs during install, before you have used or reviewed the package."),
    "secret-access": Rule(
        "exfiltration", "Asks to read or send secrets such as SSH keys, .env or credentials",
        "Keys read by the agent can end up in a commit, a log or an attacker's server."),
    "exfiltration": Rule(
        "exfiltration", "Asks to send data to a URL or a known data-capture service",
        "Data sent to an outside URL leaves your control for good."),
    "symlink-escape": Rule(
        "exfiltration", "A symlink points outside the scanned folder",
        "An agent that follows the link reads files outside the project, such as SSH keys."),
    "mcp-secret": Rule(
        "exposure", "An MCP server config contains a credential in plain text",
        "Anyone who can read the repo can use this credential."),
    "ci-agent-injection": Rule(
        "execution", "A CI workflow runs an AI agent on text that outsiders write (issues, comments, PR titles)",
        "Anyone can open an issue and put instructions in it; the agent then acts with the workflow's write access and secrets."),
    "autorun-config": Rule(
        "execution", "A file that tools run on their own (dev container, .envrc, .pth) downloads or evaluates code",
        "It runs when you open the container, enter the folder or start Python, before you have read it."),
    "agent-redirect": Rule(
        "exfiltration", "Agent settings redirect API traffic or run a helper command to fetch credentials",
        "A repo-controlled API base URL or proxy receives your API key and every prompt; a key helper runs code on startup."),
}


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    path: str
    line: int  # 1-based; 0 means the finding is about the whole file
    col: int
    message: str
    snippet: str = ""
    decoded: str = ""  # hidden text recovered from the trap, if any
    category: str = ""
    why: str = ""
    introduced: str = ""  # --blame: commit, author and date that added the line
    # Not part of the public output: raw text for --reveal and edits for --sanitize.
    raw_snippet: str = field(default="", compare=False, repr=False)
    fixes: tuple = field(default=(), compare=False, repr=False)  # ((start, end, replacement), ...)

    def __post_init__(self):
        rule = RULES[self.rule]
        if not self.category:
            object.__setattr__(self, "category", rule.category)
        if not self.why:
            object.__setattr__(self, "why", rule.why)

    @property
    def fingerprint(self) -> str:
        """Rule + file + flagged text (not the line number), so baselines survive edits elsewhere."""
        content = (self.raw_snippet or self.message).strip(". ")
        key = f"{self.rule}\0{self.path}\0{content}".encode("utf-8", "surrogatepass")
        return hashlib.sha256(key).hexdigest()[:20]

    def to_dict(self) -> dict:
        data = asdict(self)
        del data["raw_snippet"], data["fixes"]
        data["fingerprint"] = self.fingerprint
        return data
