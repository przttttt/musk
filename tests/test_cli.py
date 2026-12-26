"""CLI TESTS"""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class CliUXTests(unittest.TestCase):
    def run_cli(self, *args, stdin=""):
        return subprocess.run(
            [sys.executable, "-m", "musk", *args],
            input=stdin,
            capture_output=True,
            text=True,
        )

    def test_config_ignore_and_disable_flags(self):
        with tempfile.TemporaryDirectory() as folder:
            cfg = Path(folder, "musk.json")
            cfg.write_text(
                json.dumps({"allowlist": ["keep@example.com"], "disable": []}),
                encoding="utf-8",
            )
            res = self.run_cli(
                "--config", str(cfg),
                "--ignore", "also@example.com",
                "--disable", "ip",
                "--report",
                stdin="keep@example.com also@example.com hide@example.com 10.0.0.5\n",
            )
            self.assertEqual(res.returncode, 0)
            self.assertEqual(
                res.stdout,
                "keep@example.com also@example.com <EMAIL_1> 10.0.0.5\n",
            )
            self.assertIn("EMAIL: 1 replaced, 1 unique", res.stderr)
            self.assertNotIn("keep@example.com", res.stderr)
            self.assertNotIn("hide@example.com", res.stderr)

    def test_invalid_disable_category_exits_2(self):
        res = self.run_cli("--disable", "BOGUS", stdin="hello\n")
        self.assertEqual(res.returncode, 2)
        self.assertIn("unknown category", res.stderr)

    def test_unclosed_private_key_warns_without_leaking(self):
        data = "start\n-----BEGIN PRIVATE KEY-----\nsecret-line\nstill-secret\n"
        res = self.run_cli(stdin=data)
        self.assertEqual(res.returncode, 0)
        self.assertEqual(res.stdout, "start\n<PRIVATE_KEY_1>\n")
        self.assertNotIn("secret-line", res.stdout)
        self.assertIn("unclosed private key block", res.stderr)

        reported = self.run_cli("--report", stdin=data)
        self.assertEqual(reported.returncode, 0)
        self.assertEqual(reported.stderr.count("unclosed private key block"), 1)

    def test_disable_private_key_skips_block_redaction(self):
        data = "-----BEGIN PRIVATE KEY-----\nbody\n-----END PRIVATE KEY-----\n"
        res = self.run_cli("--disable", "PRIVATE_KEY", stdin=data)
        self.assertEqual(res.returncode, 0)
        self.assertEqual(res.stdout, data)

    def test_broken_pipe_exits_cleanly(self):
        proc = subprocess.Popen(
            [sys.executable, "-m", "musk"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        # Close stdout immediately to simulate downstream pipe closing early.
        proc.stdout.close()
        big_input = b"user@example.com 10.0.0.1\n" * 5000
        try:
            proc.stdin.write(big_input)
        except BrokenPipeError:
            pass
        finally:
            try:
                proc.stdin.close()
            except BrokenPipeError:
                pass
        stderr = proc.stderr.read().decode("utf-8", errors="replace")
        proc.stderr.close()
        code = proc.wait(timeout=10)
        self.assertEqual(code, 0)
        self.assertNotIn("Traceback", stderr)
        self.assertNotIn("BrokenPipeError", stderr)


if __name__ == "__main__":
    unittest.main()
