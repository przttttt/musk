"""CONFIG TESTS"""

import json
import tempfile
import unittest
from pathlib import Path

from musk.config import Config, ConfigError, load_config, merge_config
from musk.core import Cloaker


class ConfigTests(unittest.TestCase):
    def _write_json(self, folder, payload):
        path = Path(folder, "musk.json")
        path.write_text(json.dumps(payload), encoding="utf-8")
        return str(path)

    def test_load_valid_config(self):
        with tempfile.TemporaryDirectory() as folder:
            path = self._write_json(
                folder,
                {"allowlist": ["alice@example.com"], "disable": ["ip"]},
            )
            cfg = load_config(path)
            self.assertEqual(cfg.allowlist, frozenset({"alice@example.com"}))
            self.assertEqual(cfg.disabled_categories, frozenset({"IP"}))

    def test_rejects_invalid_json(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, "bad.json")
            path.write_text("{not json", encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(str(path))

    def test_rejects_unknown_keys(self):
        with tempfile.TemporaryDirectory() as folder:
            path = self._write_json(folder, {"unknown_key": []})
            with self.assertRaises(ConfigError) as ctx:
                load_config(path)
            self.assertIn("unknown_key", str(ctx.exception))

    def test_rejects_bad_types_without_leaking_values(self):
        with tempfile.TemporaryDirectory() as folder:
            secret = "super-sensitive-entry"
            path = self._write_json(folder, {"allowlist": [secret, 123]})
            with self.assertRaises(ConfigError) as ctx:
                load_config(path)
            self.assertNotIn(secret, str(ctx.exception))

    def test_rejects_unknown_category(self):
        with tempfile.TemporaryDirectory() as folder:
            path = self._write_json(folder, {"disable": ["NO_SUCH_CAT"]})
            with self.assertRaises(ConfigError):
                load_config(path)

    def test_merge_config_and_cloaker_respect_allowlist_and_disable(self):
        base = Config(
            allowlist=frozenset({"keep@example.com"}),
            disabled_categories=frozenset(),
        )
        merged = merge_config(base, ignore=["10.0.0.1"], disable=["ip"])
        cloaker = Cloaker(config=merged)
        out = cloaker.clean("keep@example.com hide@example.com 10.0.0.2 2001:db8::1")
        self.assertEqual(out, "keep@example.com <EMAIL_1> 10.0.0.2 2001:db8::1")
        self.assertEqual(cloaker.totals["EMAIL"], 1)
        self.assertEqual(cloaker.totals["IP"], 0)


if __name__ == "__main__":
    unittest.main()
