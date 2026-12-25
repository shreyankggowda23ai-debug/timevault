import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from timevault.cli import main


class TestCli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "v.db")

    def tearDown(self):
        self.tmp.cleanup()

    def run_main(self, argv, stdin_text=""):
        out = io.StringIO()
        with patch("sys.stdin", io.StringIO(stdin_text)), patch("sys.stdout", out):
            code = main(["--db", self.db] + argv)
        return code, out.getvalue()

    def test_create_get_roundtrip_via_stdin(self):
        code, out = self.run_main(["create", "--stdin", "--max-views", "1"], "my-secret\n")
        self.assertEqual(code, 0)
        entry = token = None
        for line in out.splitlines():
            if line.strip().startswith("entry:"):
                entry = line.split(":", 1)[1].strip()
            if line.strip().startswith("token:"):
                token = line.split(":", 1)[1].strip()
        self.assertTrue(entry and token)
        code, out = self.run_main(["get", entry, "--token", token])
        self.assertEqual(code, 0)
        self.assertIn("my-secret", out)
        code, _ = self.run_main(["get", entry, "--token", token])
        self.assertEqual(code, 1)  # burned after 1 view

    def test_wrong_token_exit_1(self):
        _, out = self.run_main(["create", "--stdin"], "s3cret")
        entry = [ln.split(":", 1)[1].strip() for ln in out.splitlines() if "entry:" in ln][0]
        code, _ = self.run_main(["get", entry, "--token", "wrong"])
        self.assertEqual(code, 1)

    def test_list_and_burn(self):
        _, out = self.run_main(["create", "--stdin", "--label", "demo-key"], "abc")
        entry = [ln.split(":", 1)[1].strip() for ln in out.splitlines() if "entry:" in ln][0]
        code, out = self.run_main(["list"])
        self.assertEqual(code, 0)
        self.assertIn(entry, out)
        self.assertIn("demo-key", out)
        code, out = self.run_main(["burn", entry])
        self.assertEqual(code, 0)
        code, out = self.run_main(["list"])
        self.assertIn("empty", out)

    def test_demo(self):
        code, out = self.run_main(["demo"])
        self.assertEqual(code, 0)
        self.assertIn("DEMO PASS", out)

    def test_no_command_shows_help_code_2(self):
        code, out = self.run_main([])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
