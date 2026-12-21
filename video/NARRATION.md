# AgentTrap launch video: narration script (3:00)

Voice: deep, calm, confident documentary tone, never hyped. About 140 words a minute.
The same lines appear on screen as captions, so the video also works with the sound off.

To add a recorded voice: save it as `public/voiceover.mp3` (one file, 3:00 long, lines placed
at the times below), set `HAS_VOICEOVER = true` in `src/Video.tsx`, then render again.

| Time | Scene | Line |
|---|---|---|
| 0:04 | The threat | Every day, developers point AI coding agents at code they did not write. |
| 0:08 | The threat | But some repositories carry instructions that only the AI can see. |
| 0:12 | (on screen) | YOU SEE CODE. YOUR AI SEES SOMETHING ELSE. |
| 0:19 | The problem | You read what GitHub renders. Your agent reads every single byte. |
| 0:23 | The problem | Invisible Unicode. Hidden comments. Look-alike letters. Config files that run on their own. |
| 0:31 | The problem | Linters and secret scanners were never built to look for these. |
| 0:36 | The attack | You ask your agent for a simple summary. |
| 0:41 | The attack | It reads the repo and finds an instruction you never wrote. |
| 0:48 | (on screen) | ONE HIDDEN INSTRUCTION CAN CHANGE EVERYTHING. |
| 0:54 | Meet AgentTrap | AgentTrap stops the agent before it reads a single file, and scans the repository first. |
| 1:00 | Meet AgentTrap | An open-source security layer between untrusted code and your AI agent. |
| 1:05 | (on screen) | MEET AGENTTRAP. FIND THE TRAPS BEFORE YOUR AI DOES. |
| 1:12 | How it works | First, it decodes hidden characters, look-alike letters and encoded payloads. |
| 1:20 | How it works | Next it detects intent, with twenty-seven rules across six categories of attack. |
| 1:28 | How it works | Then it scores by context: the same line is low risk in a README, high risk when hidden. |
| 1:36 | Demo | One command. Nothing to install. No dependencies. |
| 1:43 | Demo | Every finding comes with the file, the line, the severity, and the hidden text revealed. |
| 1:52 | Demo | Then a clear trust verdict for the whole repository. |
| 1:57 | Demo | Here the answer is no: sixteen high findings, and a risk score of one hundred. |
| 2:06 | The defense | AgentTrap fits wherever AI touches your code. |
| 2:13 | The defense | Scan unfamiliar repositories. Block dangerous pull requests in GitHub Actions. |
| 2:19 | The defense | Let agents request scans over MCP, and let Agent Guard deny reads of trapped files. |
| 2:25 | (on screen) | SCAN. DETECT. PROTECT. |
| 2:31 | Trust | It runs offline, uses only the Python standard library, and never executes what it scans. |
| 2:38 | Trust | Every claim is backed by tests: zero false-positive highs on 2,809 trusted files. |
| 2:48 | Final | Your AI deserves a safer codebase. AgentTrap. Open source, offline, zero dependencies. |

## Fact sources

Every number on screen comes from this repo: 27 rules and 6 categories (`python -m agenttrap --list-rules`),
the demo scan output (`python -m agenttrap demo/trapped-repo --reveal`: 9 files, 16 high, 2 medium,
risk 100/100), and README.md (46 evasions, 2,809-file benchmark, 93.8% coverage). The test count (265)
is the number of `test_` functions in `tests/`.

## Commands

```
npm install
npm run soundtrack     # rebuild public/soundtrack.wav (original, synthesized)
npm run studio         # preview and scrub in the browser
npm run render         # out/agenttrap-launch-1080p.mp4
npm run render:4k      # out/agenttrap-launch-4k.mp4 (3840x2160, slower)
```
