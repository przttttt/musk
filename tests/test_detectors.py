"""DETECTOR TESTS"""

import unittest

from musk.core import Cloaker
from musk.detectors import CATEGORIES, is_ipv6


class DetectorTests(unittest.TestCase):
    def clean(self, text):
        return Cloaker().clean(text)

    def test_categories_include_blocks_and_ip(self):
        for expected in (
            "JWT", "AWS_KEY_ID", "AWS_SECRET_KEY", "GITHUB_TOKEN",
            "GITLAB_TOKEN", "GOOGLE_API_KEY", "NPM_TOKEN", "PYPI_TOKEN",
            "SLACK_TOKEN", "STRIPE_KEY", "API_KEY", "AUTH_TOKEN",
            "SECRET", "EMAIL", "IP", "PRIVATE_KEY",
        ):
            self.assertIn(expected, CATEGORIES)

    def test_new_token_formats(self):
        cases = [
            ("GITLAB_TOKEN", "glpat-" + "aB1_-" * 5),
            ("NPM_TOKEN", "npm_" + "a1B2" * 9),
            ("PYPI_TOKEN", "pypi-" + "AgEIcHlwaS5vcmc" + "x" * 40),
        ]
        for label, token in cases:
            out = self.clean(f"token is {token} here")
            self.assertNotIn(token, out)
            self.assertIn(f"<{label}_1>", out)

    def test_aws_secret_access_key(self):
        secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        out = self.clean(f"AWS_SECRET_ACCESS_KEY={secret}")
        self.assertEqual(out, "AWS_SECRET_ACCESS_KEY=<AWS_SECRET_KEY_1>")
        self.assertNotIn(secret, out)

    def test_unquoted_secret_preserves_trailing_delimiters(self):
        self.assertEqual(self.clean("(password=hunter2)"), "(password=<SECRET_1>)")
        self.assertEqual(self.clean("[secret=myval]"), "[secret=<SECRET_1>]")
        self.assertEqual(self.clean("{password=myval}"), "{password=<SECRET_1>}")

    def test_non_matching_key_substrings_untouched(self):
        for line in (
            "tokens=5",
            "secrets=true",
            "tokenizer=fast",
            "passworded=1",
            "mypassword=hunter2",
        ):
            self.assertEqual(self.clean(line), line)

    def test_env_prefixed_keys_still_redacted(self):
        self.assertEqual(self.clean("DB_PASSWORD=hunter2"), "DB_PASSWORD=<SECRET_1>")
        self.assertEqual(self.clean("APP_API_KEY=abc123"), "APP_API_KEY=<SECRET_1>")

    def test_pgp_and_openssh_private_key_blocks(self):
        for header, footer in (
            ("-----BEGIN PGP PRIVATE KEY BLOCK-----",
             "-----END PGP PRIVATE KEY BLOCK-----"),
            ("-----BEGIN OPENSSH PRIVATE KEY-----",
             "-----END OPENSSH PRIVATE KEY-----"),
        ):
            lines = ["before\n", f"{header}\n", "body\n", f"{footer}\n", "after\n"]
            self.assertEqual(
                "".join(Cloaker().clean_lines(lines)),
                "before\n<PRIVATE_KEY_1>\nafter\n",
            )

    def test_ipv6_validation(self):
        self.assertTrue(is_ipv6("2001:db8::1"))
        self.assertTrue(is_ipv6("::1"))
        self.assertFalse(is_ipv6(":::"))
        self.assertFalse(is_ipv6("12:30:45"))


if __name__ == "__main__":
    unittest.main()
