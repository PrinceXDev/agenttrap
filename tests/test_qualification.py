import json
from pathlib import Path

from tests.helpers import TempDirTest, run_cli


class QualificationTests(TempDirTest):
    def test_installed_engine(self):
        code, out, _ = run_cli("self-test")
        self.assertEqual(code, 0)
        self.assertTrue(all(row["passed"] for row in json.loads(out)["controls"]))

    def test_external_suite_and_missed_rule(self):
        path = Path(self.dir, "suite.json")
        case = {"name": "team sample", "path": "sample.py", "text": "# code", "rules": ["bidi-override"]}
        path.write_text(json.dumps([case]))
        code, out, _ = run_cli("self-test", "--suite", str(path))
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)["controls"][-1]["missing"], ["bidi-override"])
        case.update(text="# code\u202e", rules=[])
        path.write_text(json.dumps([case]))
        self.assertIn("bidi-override", json.loads(run_cli("self-test", "--suite", str(path))[1])["controls"][-1]["unexpected"])
        for raw in (b"[]", b"{}", b"null", b"[1]", b"{", b" " * (1024 * 1024 + 1)):
            path.write_bytes(raw)
            self.assertEqual(run_cli("self-test", "--suite", str(path))[0], 2)
