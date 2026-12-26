# MUSK

Zero-dependency CLI that redacts sensitive data from logs and terminal output before you share them.

> [!WARNING]
> **Always review the output before sharing it.**

## Contents

- [Installation](#installation)
- [Usage](#usage)
- [Everyday Workflows](#everyday-workflows)
- [Categories](#categories)
- [Configuration](#configuration)
- [Security & Limitations](#security--limitations)
- [Development](#development)
- [Acknowledgements](#acknowledgements)
- [License](#license)

## Installation

Requires Python 3.9 or later (stdlib only, no runtime dependencies). From the project directory:

```bash
pipx install .
```

## Usage

```bash
# Redact a file to stdout
musk app.log

# Write to a separate file (refuses to overwrite the input file)
musk app.log -o clean.log

# Pipe input and print a counts-only report to stderr
cat app.log | musk --report

# Pass an explicit config file and CLI overrides
musk app.log --config musk.json --ignore alice@example.com --disable IP
```

Flags:

| Flag | Description |
| --- | --- |
| `file` | Input file path, or `-` / omitted for stdin |
| `-o`, `--output` | Write redacted output to this file |
| `--config PATH` | Load an explicit JSON configuration file |
| `--ignore VALUE` | Exact literal value to leave unredacted (repeatable) |
| `--disable CATEGORY` | Category name to skip, case-insensitive (repeatable) |
| `--report` | Print counts-only summary to stderr (never prints redacted values) |
| `--version` | Print version and exit |

Exit codes: `0` on success (including early pipe close such as `| head`), `2` on usage, config, or I/O errors.

## Everyday Workflows

```bash
# 1. Copy redacted terminal output straight to the clipboard (macOS)
kubectl logs api-server | musk | pbcopy

# 2. Clean a log file into a separate file and inspect counts only
musk examples/sample.log -o clean.log --report

# 3. Keep known test fixtures visible while redacting everything else
musk app.log --ignore test@example.com --disable IP
```

## Categories

| Category | Matches |
| --- | --- |
| `JWT` | JSON Web Tokens (`eyJ...`) |
| `AWS_KEY_ID` | AWS access key IDs (`AKIA...`, `ASIA...`) |
| `AWS_SECRET_KEY` | Labeled 40-char `AWS_SECRET_ACCESS_KEY` values |
| `GITHUB_TOKEN` | GitHub tokens (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`) |
| `GITLAB_TOKEN` | GitLab personal access tokens (`glpat-...`) |
| `GOOGLE_API_KEY` | Google API keys (`AIza...`) |
| `NPM_TOKEN` | npm access tokens (`npm_...`) |
| `PYPI_TOKEN` | PyPI API tokens (`pypi-...`) |
| `SLACK_TOKEN` | Slack tokens (`xox[abprs]-...`) |
| `STRIPE_KEY` | Stripe live/test keys (`sk_`/`rk_`) |
| `API_KEY` | Generic `sk-...` API keys |
| `AUTH_TOKEN` | `Authorization: Bearer/Basic` headers and standalone bearer tokens |
| `SECRET` | URL passwords (`scheme://user:pass@host`) and key-value secrets (`password`, `passwd`, `pwd`, `secret`, `token`, `api_key`, `access_key`) |
| `PRIVATE_KEY` | PEM (`PRIVATE KEY`, `RSA`, `OPENSSH`, `EC`, `ENCRYPTED`) and PGP private key blocks |
| `EMAIL` | Email addresses |
| `IP` | IPv4 and validated IPv6 addresses |

## Configuration

Config files are loaded **only** when explicitly passed with `--config`. Unknown keys or invalid category names fail with exit code `2`.

```json
{
  "allowlist": ["alice@example.com", "10.0.0.1"],
  "disable": ["IP"]
}
```

## Security & Limitations

- `--report` and error messages never echo matched secrets or allowlist values.
- When a private key block header has no matching `END` marker before EOF, MUSK keeps redacting through EOF (never leaking body lines) and emits a warning to stderr.
- Pattern-based redaction can miss novel or unstructured secrets and can occasionally over-redact. Always inspect the output before sharing.

## Development

```bash
python3 -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install --upgrade pip setuptools
pip install -e .
python -m unittest discover -s tests -v
```

```text
src/musk/
├── cli.py         # parsing, file I/O, signals, warnings
├── config.py      # explicit JSON config and validation
├── core.py        # redaction, streaming, and labelling
└── detectors.py   # detection patterns, block markers, categories
tests/
├── test_cli.py
├── test_config.py
├── test_detectors.py
└── test_musk.py
examples/          # sample input
```

To add a detector for a new token format, add a `(label, regex)` pair to `TOKEN_RULES` in `detectors.py`, along with a test.

## Acknowledgements

Initial concept and design from [shareclean](https://github.com/OmarH-creator/ShareClean).

## License

[MIT](LICENSE) © 2026 Pratyush Jha
