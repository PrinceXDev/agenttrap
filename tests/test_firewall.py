import json
import subprocess
from pathlib import Path

from agenttrap.firewall import MAX_EVENT, permitted
from tests.helpers import TempDirTest, run_cli


class FirewallTests(TempDirTest):
    def test_only_exact_names_proceed(self):
        raw = b'{"tool_name":"Read","tool_input":{}}'
        self.assertTrue(permitted(raw, ["Read"], {}))
        for allowed in ([], ["read"], ["R*"]):
            self.assertFalse(permitted(raw, allowed, {}))

    def test_malformed_or_ambiguous_events_deny(self):
        for raw in (b"", b"[]", b"null", b'{"tool_name":[]}', b'{"tool_name":"Read"}', b"\xff",
                    b'{"tool_name":"Edit","tool_name":"Read","tool_input":{}}', b" " * (MAX_EVENT + 1)):
            self.assertFalse(permitted(raw, ["Read"], {}))

    def test_generated_command_binds_to_reviewed_bytes(self):
        path = Path(self.dir, "review notes.txt")
        path.write_bytes(b"approved")
        code, out, _ = run_cli("firewall", "--settings", "--review", str(path))
        self.assertEqual(code, 0)
        group = json.loads(out)["hooks"]["PreToolUse"][0]
        self.assertNotIn("matcher", group)
        hook = group["hooks"][0]

        def invoke(name="Read", file=path.name):
            event = {"tool_name": name, "cwd": self.dir, "tool_input": {"file_path": file}}
            return subprocess.check_output([hook["command"], *hook["args"]], cwd=self.dir,
                                           input=json.dumps(event).encode()).strip()

        self.assertEqual(invoke(), b"")
        self.assertIn(b'"deny"', invoke("Write"))
        self.assertIn(b'"deny"', invoke(file="other.txt"))
        path.write_bytes(b"modified")
        self.assertIn(b'"deny"', invoke())
        path.unlink()
        self.assertIn(b'"deny"', invoke())
        self.assertEqual(run_cli("firewall", "--allow", "*")[0], 2)
