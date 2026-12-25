"""CLEANER"""

import re
from collections import Counter

from .detectors import IPV6, RULES, is_ipv6

PLACEHOLDER = re.compile(r"<[A-Z0-9_]+_\d+>")
IGNORED = {"", "null", "none", "true", "false", "bearer", "basic"}
KEY_BEGIN = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
KEY_END = re.compile(r"-----END [A-Z ]*PRIVATE KEY-----")


class Cloaker:
    """Keeps labels consistent for as long as the object lives."""

    def __init__(self):
        self._labels = {}
        self._unique = Counter()
        self.totals = Counter()

    def _label(self, category, value):
        key = (category, value)
        if key not in self._labels:
            self._unique[category] += 1
            self._labels[key] = f"<{category}_{self._unique[category]}>"
        self.totals[category] += 1
        return self._labels[key]

    def clean(self, text):
        for category, regex in RULES:
            text = regex.sub(lambda m: self._replace(category, m), text)
        return IPV6.sub(
            lambda m: self._label("IP", m[0]) if is_ipv6(m[0]) else m[0], text)

    def _replace(self, category, match):
        group = match.lastindex or 0
        value = match[group]
        if value.lower() in IGNORED or PLACEHOLDER.fullmatch(value):
            return match[0]
        start = match.start(group) - match.start()
        end = match.end(group) - match.start()
        return match[0][:start] + self._label(category, value) + match[0][end:]

    def clean_lines(self, lines):
        """Clean line by line, so piped output appears as it arrives."""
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

    def report(self):
        """Counts only. Never includes the hidden values."""
        if not self.totals:
            return "musk: nothing detected (still review before sharing)"
        rows = [f"  {name}: {count} replaced, {self._unique[name]} unique"
                for name, count in sorted(self.totals.items())]
        return "\n".join(["musk report", *rows])
