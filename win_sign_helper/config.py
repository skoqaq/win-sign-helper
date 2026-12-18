"""Configuration loading for win-sign-helper.

Precedence: dataclass defaults < ``~/.win-sign-helper.json`` < environment variables.

Secrets (``CERTUM_OTP`` / ``CERTUM_TOKEN``) are deliberately never read from,
written to, or persisted in the configuration file. They are consumed only from
the process environment at signing time.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, fields
from pathlib import Path
from typing import Any

from .cache import VALID_CACHE_MODES

__all__ = [
    "SignConfig",
    "load_config",
    "DEFAULT_CONFIG_PATH",
    "VALID_BACKENDS",
    "VALID_CACHE_MODES",
    "VALID_DIGEST_ALGORITHMS",
    "VALID_REMOTE_MODES",
]

DEFAULT_CONFIG_PATH = Path.home() / ".win-sign-helper.json"

VALID_BACKENDS = ("auto", "signtool", "ssign", "remote")
VALID_DIGEST_ALGORITHMS = ("sha256", "sha384", "sha512")
VALID_REMOTE_MODES = ("auto", "digest", "file")

#: Environment variable -> ``SignConfig`` field name.
_ENV_OVERRIDES: dict[str, str] = {
    "WIN_SIGN_BACKEND": "backend",
    "WIN_SIGN_THUMBPRINT": "thumbprint",
    "WIN_SIGN_TSA_URL": "timestamp_url",
    "WIN_SIGN_DIGEST_ALG": "digest_algorithm",
    "WIN_SIGN_GPG_KEY": "gpg_key",
    "WIN_SIGN_SIGNTOOL_PATH": "signtool_path",
    "WIN_SIGN_SSIGN_PATH": "ssign_path",
    "WIN_SIGN_GPG_PATH": "gpg_path",
    "WIN_SIGN_CACHE_DIR": "cache_dir",
    "WIN_SIGN_CACHE_MODE": "cache_mode",
    "WIN_SIGN_FALLBACK_TSA_URLS": "fallback_timestamp_urls",
    "WIN_SIGN_RETRIES": "retries",
    "WIN_SIGN_RETRY_DELAY": "retry_delay",
    "WIN_SIGN_REMOTE_URL": "remote_url",
    "WIN_SIGN_REMOTE_MODE": "remote_mode",
    "WIN_SIGN_REMOTE_TIMEOUT": "remote_timeout",
    "WIN_SIGN_REMOTE_CERT": "remote_cert_path",
}

#: Keys that must never be accepted from, or written to, the on-disk config.
_FORBIDDEN_KEYS = frozenset(
    {"CERTUM_OTP", "CERTUM_TOKEN", "WIN_SIGN_REMOTE_TOKEN", "WIN_SIGN_REMOTE_TOKENS"}
)


@dataclass
class SignConfig:
    """Resolved signing configuration."""

    backend: str = "auto"
    thumbprint: str | None = None
    timestamp_url: str = "http://time.certum.pl"
    digest_algorithm: str = "sha256"
    gpg_key: str | None = None
    signtool_path: str | None = None
    ssign_path: str | None = None
    gpg_path: str | None = None
    cache_dir: str | None = None
    cache_mode: str = "full"
    fallback_timestamp_urls: tuple[str, ...] = ()
    retries: int = 0
    retry_delay: float = 2.0
    remote_url: str | None = None
    remote_mode: str = "auto"
    remote_timeout: float = 120.0
    remote_cert_path: str | None = None


def _field_names() -> set[str]:
    return {f.name for f in fields(SignConfig)}


def _read_config_file(path: Path) -> dict[str, Any]:
    """Read a JSON config file, returning ``{}`` when it is absent or unusable.

    A malformed or unreadable file is treated as "no overrides" rather than a
    hard failure: signing should not be blocked by a stale dotfile.
    """
    try:
        raw = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return {}
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return {}
    if not isinstance(data, dict):
        return {}
    return data


def load_config(config_path: Path | None = None) -> SignConfig:
    """Build a :class:`SignConfig` from defaults, a JSON file, and the environment.

    Parameters
    ----------
    config_path:
        Explicit JSON file to read. Defaults to ``~/.win-sign-helper.json``.
        A missing file is not an error.
    """
    path = Path(config_path) if config_path is not None else DEFAULT_CONFIG_PATH

    known = _field_names()
    values: dict[str, Any] = {}

    for key, value in _read_config_file(path).items():
        # Secrets are never sourced from disk, even if a user put them there.
        if key.upper() in _FORBIDDEN_KEYS or key not in known:
            continue
        values[key] = value

    for env_name, field_name in _ENV_OVERRIDES.items():
        raw = os.environ.get(env_name)
        if raw is None:
            continue
        value = raw.strip()
        if not value:
            continue
        values[field_name] = value

    config = SignConfig(**values)
    _validate(config)
    return config


def _validate(config: SignConfig) -> None:
    backend = (config.backend or "").strip().lower()
    if backend not in VALID_BACKENDS:
        raise ValueError(
            f"invalid backend {config.backend!r}; expected one of "
            + ", ".join(repr(b) for b in VALID_BACKENDS)
        )
    config.backend = backend

    digest = (config.digest_algorithm or "").strip().lower()
    if digest not in VALID_DIGEST_ALGORITHMS:
        raise ValueError(
            f"invalid digest_algorithm {config.digest_algorithm!r}; expected one of "
            + ", ".join(repr(d) for d in VALID_DIGEST_ALGORITHMS)
        )
    config.digest_algorithm = digest

    cache_mode = (config.cache_mode or "").strip().lower()
    if cache_mode not in VALID_CACHE_MODES:
        raise ValueError(
            f"invalid cache_mode {config.cache_mode!r}; expected one of "
            + ", ".join(repr(m) for m in VALID_CACHE_MODES)
        )
    config.cache_mode = cache_mode

    raw_fallbacks = config.fallback_timestamp_urls
    if isinstance(raw_fallbacks, str):
        items = [part.strip() for part in raw_fallbacks.split(",")]
    elif isinstance(raw_fallbacks, (list, tuple)):
        items = [str(part).strip() for part in raw_fallbacks]
    else:
        raise ValueError("fallback_timestamp_urls must be a sequence or comma-separated string")
    config.fallback_timestamp_urls = tuple(item for item in items if item)

    if isinstance(config.retries, bool):
        raise ValueError("retries must be an integer >= 0")
    try:
        retries_val = int(config.retries)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"invalid retries {config.retries!r}; expected integer >= 0") from exc
    if retries_val < 0:
        raise ValueError(f"invalid retries {config.retries!r}; expected >= 0")
    config.retries = retries_val

    if isinstance(config.retry_delay, bool):
        raise ValueError("retry_delay must be a number >= 0")
    try:
        delay_val = float(config.retry_delay)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"invalid retry_delay {config.retry_delay!r}; expected number >= 0") from exc
    if delay_val < 0:
        raise ValueError(f"invalid retry_delay {config.retry_delay!r}; expected >= 0")
    config.retry_delay = delay_val

    remote_mode = (config.remote_mode or "").strip().lower()
    if remote_mode not in VALID_REMOTE_MODES:
        raise ValueError(
            f"invalid remote_mode {config.remote_mode!r}; expected one of "
            + ", ".join(repr(m) for m in VALID_REMOTE_MODES)
        )
    config.remote_mode = remote_mode

    if isinstance(config.remote_timeout, bool):
        raise ValueError("remote_timeout must be a number > 0")
    try:
        timeout_val = float(config.remote_timeout)
    except (TypeError, ValueError) as exc:
        raise ValueError(
            f"invalid remote_timeout {config.remote_timeout!r}; expected number > 0"
        ) from exc
    if timeout_val <= 0:
        raise ValueError(f"invalid remote_timeout {config.remote_timeout!r}; expected > 0")
    config.remote_timeout = timeout_val

    if config.remote_url is not None:
        cleaned_url = str(config.remote_url).strip().rstrip("/")
        config.remote_url = cleaned_url or None

    if config.remote_cert_path is not None:
        cleaned_cert = str(config.remote_cert_path).strip()
        config.remote_cert_path = cleaned_cert or None
