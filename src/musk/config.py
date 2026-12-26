"""CONFIG"""

import json
from dataclasses import dataclass
from typing import FrozenSet, Iterable

from .detectors import CATEGORIES

_ALLOWED_KEYS = frozenset({"allowlist", "disable"})


class ConfigError(ValueError):
    """Raised when configuration file or CLI category options are invalid."""


@dataclass(frozen=True)
class Config:
    allowlist: FrozenSet[str] = frozenset()
    disabled_categories: FrozenSet[str] = frozenset()


def _validate_categories(values: Iterable[str]) -> FrozenSet[str]:
    normalized = set()
    for raw in values:
        if not isinstance(raw, str):
            raise ConfigError("disable entries must be strings")
        name = raw.strip().upper()
        if name not in CATEGORIES:
            valid = ", ".join(sorted(CATEGORIES))
            raise ConfigError(f"unknown category '{name}' (valid: {valid})")
        normalized.add(name)
    return frozenset(normalized)


def _validate_allowlist(values: object) -> FrozenSet[str]:
    if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
        raise ConfigError("'allowlist' must be a list of strings")
    return frozenset(values)


def load_config(path: str) -> Config:
    """Load and validate an explicit JSON configuration file."""
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except json.JSONDecodeError as error:
        raise ConfigError(f"invalid JSON in {path}: {error.msg}") from error

    if not isinstance(data, dict):
        raise ConfigError("config file must contain a JSON object")

    unknown = sorted(set(data.keys()) - _ALLOWED_KEYS)
    if unknown:
        keys = ", ".join(unknown)
        raise ConfigError(f"unknown config key(s): {keys}")

    allowlist = _validate_allowlist(data.get("allowlist", []))
    raw_disable = data.get("disable", [])
    if not isinstance(raw_disable, list):
        raise ConfigError("'disable' must be a list of strings")
    disabled = _validate_categories(raw_disable)
    return Config(allowlist=allowlist, disabled_categories=disabled)


def merge_config(
    base: Config,
    ignore: Iterable[str] = (),
    disable: Iterable[str] = (),
) -> Config:
    """Return a new Config combining base settings with CLI overrides."""
    extra_disabled = _validate_categories(disable)
    return Config(
        allowlist=base.allowlist | frozenset(ignore),
        disabled_categories=base.disabled_categories | extra_disabled,
    )
