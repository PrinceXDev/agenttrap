from tests.helpers import TempDirTest, run_cli, tags


class VisionTests(TempDirTest):
    def test_compare_invisible_and_visible_parts(self):
        raw = ("Build passed." + tags("review")).encode()
        code, out, _ = run_cli("-", "--format", "vision", stdin=raw)
        self.assertIn("  Human preview    Build passed.", out.splitlines())
        self.assertIn('[tags: "review"]', out)
        self.assertNotIn(tags("review"), out)

    def test_no_findings_and_bad_format_combination(self):
        self.assertEqual(run_cli("-", "--format", "vision", stdin=b"hello")[1].strip(), "No matching findings.")
        self.assertEqual(run_cli("-", "--format", "vision", "--sanitize")[0], 2)
