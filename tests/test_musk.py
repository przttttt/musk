"""TEST"""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from musk.core import Cloaker


class CleanerTests(unittest.TestCase):
    def clean(self, text):
        return Cloaker().clean(text)

    def test_stable_labels(self):
        self.assertEqual(self.clean("a@x.com b@x.com a@x.com"),
                         "<EMAIL_1> <EMAIL_2> <EMAIL_1>")

    def test_ips(self):
        self.assertEqual(self.clean("from 10.0.0.5, 2001:db8::1."),
                         "from <IP_1>, <IP_2>.")

    def test_ordinary_text_untouched(self):
        line = "12:30:45 String::valueOf password=null basic authentication"
        self.assertEqual(self.clean(line), line)

    def test_passwords(self):
        for line in ('password=hunter2', 'DB_PASSWORD: "two words"',
                     '{"api_key": "hunter2"}'):
            out = self.clean(line)
            self.assertIn("<SECRET_1>", out)
            self.assertNotIn("hunter2", out)
            self.assertNotIn("two words", out)

    def test_url_password_keeps_host(self):
        self.assertEqual(self.clean("postgres://app:p@ss@db.local/x"),
                         "postgres://app:<SECRET_1>@db.local/x")

    def test_tokens(self):
        for token in ("ghp_" + "a" * 36, "AKIA" + "A" * 16,
                      "sk_test_" + "b" * 24, "eyJab.cd.ef"):
            self.assertNotIn(token, self.clean(f"using {token} now"))
        self.assertEqual(self.clean("Authorization: Bearer abc123"),
                         "Authorization: Bearer <AUTH_TOKEN_1>")

    def test_private_key_block(self):
        lines = ["a\n", "-----BEGIN RSA " + "PRIVATE KEY-----\n", "MIIfake\n",
                 "-----END RSA " + "PRIVATE KEY-----\n", "b\n"]
        self.assertEqual("".join(Cloaker().clean_lines(lines)),
                         "a\n<PRIVATE_KEY_1>\nb\n")


class CliTests(unittest.TestCase):
    def run_cli(self, *args, stdin=""):
        return subprocess.run([sys.executable, "-m", "musk", *args],
                              input=stdin, capture_output=True, text=True)

    def test_pipe_and_report_hides_values(self):
        result = self.run_cli("--report", stdin="password=hunter2\n")
        self.assertEqual(result.stdout, "password=<SECRET_1>\n")
        self.assertIn("SECRET: 1", result.stderr)
        self.assertNotIn("hunter2", result.stderr)

    def test_original_untouched(self):
        with tempfile.TemporaryDirectory() as folder:
            src, out = Path(folder, "in.log"), Path(folder, "out.log")
            src.write_bytes(b"a@x.com\r\n")
            self.assertEqual(self.run_cli(str(src), "-o", str(out)).returncode, 0)
            self.assertEqual(out.read_bytes(), b"<EMAIL_1>\r\n")
            self.assertEqual(self.run_cli(str(src), "-o", str(src)).returncode, 2)
            self.assertEqual(src.read_bytes(), b"a@x.com\r\n")


if __name__ == "__main__":
    unittest.main()
