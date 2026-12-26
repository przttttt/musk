"""CLEANER"""

import re
from collections import Counter
from typing import Optional

from .config import Config
from .detectors import IPV6, KEY_BEGIN, KEY_END, RULES, is_ipv6

PLACEHOLDER = re.compile(r"<[A-Z0-9_]+_\d+>")
IGNORED = {"", "null", "none", "true", "false", "bearer", "basic"}


class Cloaker:
    """Keeps labels consistent for as long as the object lives."""

    def __init__(self, config: Optional[Config] = None):
        self.config = config or Config()
        self._labels = {}
        self._unique = Counter()
        self.totals = Counter()
        self.unclosed_key_block = False
        self._rules = [
            (category, regex)
            for category, regex in RULES
            if category not in self.config.disabled_categories
        ]

    def _label(self, category, value):
        key = (category, value)
        if key not in self._labels:
            self._unique[category] += 1
            self._labels[key] = f"<{category}_{self._unique[category]}>"
        self.totals[category] += 1
        return self._labels[key]

    def clean(self, text):
        for category, regex in self._rules:
            text = regex.sub(lambda m: self._replace(category, m), text)
        if "IP" in self.config.disabled_categories:
            return text
        return IPV6.sub(
            lambda m: (
                self._label("IP", m[0])
                if is_ipv6(m[0]) and m[0] not in self.config.allowlist
                else m[0]
            ),
            text,
        )

    def _replace(self, category, match):
        group = match.lastindex or 0
        value = match[group]
        if (
            value.lower() in IGNORED
            or value in self.config.allowlist
            or PLACEHOLDER.fullmatch(value)
        ):
            return match[0]
        start = match.start(group) - match.start()
        end = match.end(group) - match.start()
        return match[0][:start] + self._label(category, value) + match[0][end:]

    def clean_lines(self, lines):
        """Clean line by line, so piped output appears as it arrives."""
        if "PRIVATE_KEY" in self.config.disabled_categories:
            for line in lines:
                yield self.clean(line)
            return
        in_key = False
        for line in lines:
            if not in_key:
                begin = KEY_BEGIN.search(line)
                if not begin:
                    yield self.clean(line)
                    continue
                in_key = True
                self.totals["PRIVATE_KEY"] += 1
                self._unique["PRIVATE_KEY"] += 1
                ending = line[len(line.rstrip("\r\n")):]
                yield (self.clean(line[:begin.start()])
                       + f"<PRIVATE_KEY_{self._unique['PRIVATE_KEY']}>" + ending)
            end = KEY_END.search(line)
            if end:
                in_key = False
                rest = line[end.end():]
                if rest.strip():
                    yield self.clean(rest)
        if in_key:
            self.unclosed_key_block = True

    def report(self):
        """Counts only. Never includes the hidden values."""
        if not self.totals:
            lines = ["musk: nothing detected (still review before sharing)"]
        else:
            rows = [f"  {name}: {count} replaced, {self._unique[name]} unique"
                    for name, count in sorted(self.totals.items())]
            lines = ["musk report", *rows]
        if self.unclosed_key_block:
            lines.append("  warning: unclosed private key block redacted through EOF")
        return "\n".join(lines)
