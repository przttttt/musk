"""DETECTORS"""

import ipaddress
import re

TOKEN_RULES = [
    ("JWT", r"\beyJ[\w-]+\.[\w-]+\.[\w-]+"),
    ("AWS_KEY_ID", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("AWS_SECRET_KEY", r"(?i)\baws[_-]?secret[_-]?access[_-]?key[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{40})[\"']?"),
    ("GITHUB_TOKEN", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_\w{22,})"),
    ("GITLAB_TOKEN", r"\bglpat-[A-Za-z0-9_-]{20,}"),
    ("GOOGLE_API_KEY", r"\bAIza[\w-]{35}"),
    ("NPM_TOKEN", r"\bnpm_[A-Za-z0-9]{36}\b"),
    ("PYPI_TOKEN", r"\bpypi-[A-Za-z0-9_-]{50,}"),
    ("SLACK_TOKEN", r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    ("STRIPE_KEY", r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}"),
    ("API_KEY", r"\bsk-[\w-]{20,}"),
]

_KEY = r"(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key)"

SECRET_RULES = [
    # scheme://user:PASSWORD@host
    ("SECRET", r"\b[a-z][a-z0-9+.-]*://[^\s/:@]*:([^\s/]+)@"),
    *TOKEN_RULES,
    ("AUTH_TOKEN", r"(?i)\bauthorization[\"']?\s*[:=]\s*[\"']?(?:bearer|basic)\s+([\w.~+/=-]+)"),
    ("AUTH_TOKEN", r"(?i)\bbearer\s+([\w.~+/=-]{16,})"),
    # password=..., "api_key": "...", DB_PASSWORD: ...
    ("SECRET", r"(?i)(?<![A-Za-z0-9])(?:[A-Za-z0-9]+_)*" + _KEY
               + r"(?:[_-][A-Za-z0-9.-]+)*[\"']?\s*[:=]\s*"
               r"(?:\"((?:\\.|[^\"\\])*)\"|'([^']*)'|([^\s,;&\"')\]}]+))"),
]

PII_RULES = [
    ("EMAIL", r"[\w.+-]+@[\w-]+(?:\.[\w-]+)*\.[A-Za-z]{2,}"),
    ("IP", r"(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}"
           r"(?:25[0-5]|2[0-4]\d|1?\d?\d)(?!\w|\.\d)"),
]

RULES = [(name, re.compile(rx)) for name, rx in SECRET_RULES + PII_RULES]

KEY_BEGIN = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]*PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----"
)
KEY_END = re.compile(
    r"-----END (?:[A-Z0-9 ]*PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----"
)

CATEGORIES = frozenset({name for name, _ in RULES} | {"IP", "PRIVATE_KEY"})

# Candidates only; ipaddress decides whether they are real IPv6 addresses.
IPV6 = re.compile(r"(?<![\w:.])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![\w:])")


def is_ipv6(text):
    if not any(c.isalnum() for c in text):
        return False
    try:
        ipaddress.IPv6Address(text)
    except ValueError:
        return False
    return True
