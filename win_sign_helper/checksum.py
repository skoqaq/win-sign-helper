"""SHA-256 manifest generation and verification (``SHA256SUMS.txt`` style)."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any, Sequence

__all__ = ["sha256_file", "write_sha256sums", "verify_sha256sums", "CHUNK_SIZE"]

#: Streaming read size, 1 MiB. Large enough for efficient I/O on multi-GB
#: installers without holding the whole file in memory.
CHUNK_SIZE = 1024 * 1024


def sha256_file(path: str | Path) -> str:
    """Return the lowercase hex SHA-256 digest of ``path``."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def write_sha256sums(files: Sequence[str | Path], output_path: str | Path) -> Path:
    """Write a ``sha256sum``-compatible manifest sorted by basename.

    Each line is ``<hex>  <basename>`` (two spaces, matching GNU
    ``sha256sum`` text mode), LF-terminated, UTF-8 without BOM.
    """
    entries = sorted(((Path(f).name, sha256_file(f)) for f in files), key=lambda e: e[0])

    out = Path(output_path)
    with open(out, "w", encoding="utf-8", newline="\n") as handle:
        for name, digest in entries:
            handle.write(f"{digest}  {name}\n")
    return out


def verify_sha256sums(
    sums_path: str | Path,
    base_dir: str | Path | None = None,
) -> tuple[bool, list[dict[str, Any]]]:
    """Verify every entry of a manifest.

    Returns ``(all_ok, results)``; each result holds ``file``, ``expected``,
    ``actual`` (``None`` when the file could not be read), ``ok`` and ``error``.
    Blank lines and ``#`` comments are ignored.
    """
    manifest = Path(sums_path)
    root = Path(base_dir) if base_dir is not None else manifest.parent

    results: list[dict[str, Any]] = []
    for raw in manifest.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        expected, _, name = line.partition("  ")
        if not name:
            # Tolerate a single-space or tab separator.
            parts = line.split(None, 1)
            if len(parts) != 2:
                results.append(
                    {
                        "file": line,
                        "expected": "",
                        "actual": None,
                        "ok": False,
                        "error": "malformed manifest line",
                    }
                )
                continue
            expected, name = parts
        name = name.strip().lstrip("*").strip()

        target = root / name
        try:
            actual: str | None = sha256_file(target)
            error: str | None = None
        except OSError as exc:
            actual = None
            error = str(exc)

        results.append(
            {
                "file": name,
                "expected": expected,
                "actual": actual,
                "ok": actual is not None and actual.lower() == expected.lower(),
                "error": error,
            }
        )

    return all(r["ok"] for r in results), results
