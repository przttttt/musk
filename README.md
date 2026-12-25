# MUSK

CLI that redacts sensitive data from logs and terminal output before you share them.

> [!WARNING]
> **Always review the output before sharing it.**

## Contents

- [Installation](#installation)
- [Development](#development)
- [Acknowledgements](#acknowledgements)
- [License](#license)

## Installation

Requires Python 3.9 or later. From the project directory:

```bash
pipx install .
```

## Development

```bash
pip install -e .
python -m unittest discover -s tests -v
```

```text
src/musk/
├── cli.py         # parsing and file I/O
├── core.py        # redaction and labelling
└── detectors.py   # detection patterns
tests/             
examples/          # sample input
```

To add a detector for a new token format, add a `(label, regex)` pair to `TOKEN_RULES` in `detectors.py`, along with a test.

## Acknowledgements

Initial concept and design from [shareclean](https://github.com/OmarH-creator/ShareClean).

## License

[MIT](LICENSE) © 2026 Pratyush Jha