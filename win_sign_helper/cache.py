"""Content-addressed signing hash cache for win-sign-helper.

Avoids re-signing unchanged binaries (such as bundled DLLs/EXEs across
incremental releases) by keying both the unsigned input digest and the already
signed output digest against the signing context (certificate thumbprint,
digest algorithm, and RFC 3161 timestamp server URL).
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .checksum import sha256_file

__all__ = [
    "CACHE_SCHEMA_VERSION",
    "VALID_CACHE_MODES",
    "CacheHit",
    "SignCache",
    "make_context_key",
]

CACHE_SCHEMA_VERSION = 1
VALID_CACHE_MODES = ("full", "hash-only")


@dataclass(frozen=True)
class CacheHit:
    """Result of a cache lookup."""

    kind: str  # "already_signed" | "restored"
    input_sha256: str
    signed_sha256: str
    blob_path: Path | None
    entry: dict[str, Any]


def make_context_key(
    thumbprint: str | None,
    digest_algorithm: str,
    timestamp_url: str,
) -> str:
    """Build a normalized composite key for the signing parameters."""
    norm_thumb = (thumbprint or "").strip().lower()
    norm_alg = (digest_algorithm or "").strip().lower()
    norm_tsa = (timestamp_url or "").strip()
    return f"{norm_thumb}|{norm_alg}|{norm_tsa}"


def _empty_index() -> dict[str, Any]:
    return {
        "version": CACHE_SCHEMA_VERSION,
        "by_unsigned": {},
        "by_signed": {},
    }


def _replace_with_retry(src: Path, dest: Path, *, attempts: int = 8, delay: float = 0.025) -> None:
    """Replace ``dest`` with ``src``, tolerating transient Windows file locks."""
    for attempt in range(attempts):
        try:
            os.replace(src, dest)
            return
        except PermissionError:
            if attempt + 1 >= attempts:
                raise
            time.sleep(delay * (attempt + 1))


def _atomic_copy(src: Path, dest: Path) -> None:
    """Copy ``src`` to ``dest`` atomically via a temp file in ``dest.parent``."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".wsh-", suffix=".tmp", dir=str(dest.parent))
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        shutil.copy2(src, tmp_path)
        _replace_with_retry(tmp_path, dest)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


class SignCache:
    """On-disk content-addressed cache of signed binaries and hash records."""

    def __init__(self, cache_dir: str | Path, mode: str = "full") -> None:
        normalized_mode = (mode or "").strip().lower()
        if normalized_mode not in VALID_CACHE_MODES:
            raise ValueError(
                f"invalid cache_mode {mode!r}; expected one of "
                + ", ".join(repr(m) for m in VALID_CACHE_MODES)
            )
        self.cache_dir = Path(cache_dir)
        self.mode = normalized_mode
        self.index_path = self.cache_dir / "index.json"
        self.blobs_dir = self.cache_dir / "blobs"

    def _load_index(self) -> dict[str, Any]:
        try:
            raw = self.index_path.read_text(encoding="utf-8")
            data = json.loads(raw)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return _empty_index()
        if not isinstance(data, dict) or data.get("version") != CACHE_SCHEMA_VERSION:
            return _empty_index()
        by_unsigned = data.get("by_unsigned")
        by_signed = data.get("by_signed")
        if not isinstance(by_unsigned, dict) or not isinstance(by_signed, dict):
            return _empty_index()
        return {
            "version": CACHE_SCHEMA_VERSION,
            "by_unsigned": dict(by_unsigned),
            "by_signed": dict(by_signed),
        }

    def _save_index(self, index: dict[str, Any]) -> None:
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".index-", suffix=".tmp", dir=str(self.cache_dir))
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
                json.dump(index, handle, indent=2, ensure_ascii=False, sort_keys=True)
                handle.write("\n")
            _replace_with_retry(tmp_path, self.index_path)
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            raise

    def lookup(self, file_path: Path, context_key: str) -> CacheHit | None:
        """Look up ``file_path`` in ``by_signed`` then (in full mode) ``by_unsigned``."""
        digest = sha256_file(file_path)
        index = self._load_index()
        composite = f"{digest}|{context_key}"

        signed_entry = index["by_signed"].get(composite)
        if isinstance(signed_entry, dict):
            signed_sha = str(signed_entry.get("signed_sha256") or digest)
            blob = self.blobs_dir / signed_sha
            return CacheHit(
                kind="already_signed",
                input_sha256=digest,
                signed_sha256=signed_sha,
                blob_path=blob if blob.is_file() else None,
                entry=dict(signed_entry),
            )

        if self.mode == "full":
            unsigned_entry = index["by_unsigned"].get(composite)
            if isinstance(unsigned_entry, dict):
                signed_sha = str(unsigned_entry.get("signed_sha256") or "")
                blob = self.blobs_dir / signed_sha if signed_sha else None
                if blob is not None and blob.is_file():
                    try:
                        actual_blob_hash = sha256_file(blob)
                    except OSError:
                        actual_blob_hash = ""
                    if actual_blob_hash == signed_sha:
                        return CacheHit(
                            kind="restored",
                            input_sha256=digest,
                            signed_sha256=signed_sha,
                            blob_path=blob,
                            entry=dict(unsigned_entry),
                        )

        return None

    def restore(self, hit: CacheHit, dest_path: Path) -> None:
        """Atomically restore the cached signed blob of ``hit`` to ``dest_path``."""
        if hit.blob_path is None or not hit.blob_path.is_file():
            raise FileNotFoundError(f"cached blob missing for {hit.signed_sha256}")
        _atomic_copy(hit.blob_path, dest_path)

    def record(
        self,
        unsigned_sha256: str,
        signed_path: Path,
        context_key: str,
        *,
        thumbprint: str | None,
        digest_algorithm: str,
        timestamp_url: str,
        backend: str,
    ) -> str:
        """Store a newly signed artifact and update ``index.json``."""
        signed_sha256 = sha256_file(signed_path)
        if self.mode == "full":
            self.blobs_dir.mkdir(parents=True, exist_ok=True)
            blob = self.blobs_dir / signed_sha256
            need_copy = True
            if blob.is_file():
                try:
                    need_copy = sha256_file(blob) != signed_sha256
                except OSError:
                    need_copy = True
            if need_copy:
                _atomic_copy(signed_path, blob)

        entry: dict[str, Any] = {
            "filename": signed_path.name,
            "size": signed_path.stat().st_size,
            "unsigned_sha256": unsigned_sha256,
            "signed_sha256": signed_sha256,
            "backend": backend,
            "thumbprint": (thumbprint or "").strip().lower() or None,
            "digest_algorithm": (digest_algorithm or "").strip().lower(),
            "timestamp_url": (timestamp_url or "").strip(),
            "signed_at": datetime.now(timezone.utc).isoformat(),
        }

        index = self._load_index()
        index["by_signed"][f"{signed_sha256}|{context_key}"] = dict(entry)
        index["by_unsigned"][f"{unsigned_sha256}|{context_key}"] = dict(entry)
        self._save_index(index)
        return signed_sha256

    def stats(self) -> dict[str, Any]:
        """Return cache statistics without mutating disk state."""
        index = self._load_index()
        blob_count = 0
        total_bytes = 0
        if self.blobs_dir.is_dir():
            for item in self.blobs_dir.iterdir():
                if item.is_file():
                    blob_count += 1
                    total_bytes += item.stat().st_size
        return {
            "cache_dir": str(self.cache_dir),
            "mode": self.mode,
            "exists": self.cache_dir.exists(),
            "entries_unsigned": len(index["by_unsigned"]),
            "entries_signed": len(index["by_signed"]),
            "blob_count": blob_count,
            "total_blob_bytes": total_bytes,
        }

    def prune(self, max_bytes: int) -> dict[str, Any]:
        """Evict orphan and oldest cached blobs until ``total_blob_bytes <= max_bytes``."""
        if max_bytes < 0:
            raise ValueError("max_bytes must be >= 0")

        index = self._load_index()
        referenced_by_unsigned: dict[str, str] = {}
        referenced_all: set[str] = set()
        for entry in index["by_unsigned"].values():
            if isinstance(entry, dict) and entry.get("signed_sha256"):
                sha = str(entry["signed_sha256"])
                referenced_all.add(sha)
                ts = str(entry.get("signed_at") or "")
                if sha not in referenced_by_unsigned or ts > referenced_by_unsigned[sha]:
                    referenced_by_unsigned[sha] = ts
        for entry in index["by_signed"].values():
            if isinstance(entry, dict) and entry.get("signed_sha256"):
                sha = str(entry["signed_sha256"])
                referenced_all.add(sha)
                ts = str(entry.get("signed_at") or "")
                if sha not in referenced_by_unsigned or ts > referenced_by_unsigned[sha]:
                    referenced_by_unsigned[sha] = ts

        removed_blobs = 0
        removed_entries = 0
        freed_bytes = 0
        index_dirty = False

        if not self.blobs_dir.is_dir():
            return {
                "removed_blobs": 0,
                "removed_entries": 0,
                "freed_bytes": 0,
                "remaining_bytes": 0,
            }

        blobs = [p for p in self.blobs_dir.iterdir() if p.is_file()]
        surviving: list[tuple[str, float, int, Path]] = []
        total_bytes = 0

        for blob in blobs:
            size = blob.stat().st_size
            if blob.name not in referenced_all:
                blob.unlink(missing_ok=True)
                removed_blobs += 1
                freed_bytes += size
                continue
            total_bytes += size
            sort_ts = referenced_by_unsigned.get(blob.name, "")
            surviving.append((sort_ts, blob.stat().st_mtime, size, blob))

        if total_bytes > max_bytes:
            surviving.sort(key=lambda item: (item[0], item[1]))
            for _, _, size, blob in surviving:
                if total_bytes <= max_bytes:
                    break
                sha = blob.name
                blob.unlink(missing_ok=True)
                removed_blobs += 1
                freed_bytes += size
                total_bytes -= size

                stale_keys = [
                    k
                    for k, v in index["by_unsigned"].items()
                    if isinstance(v, dict) and v.get("signed_sha256") == sha
                ]
                for k in stale_keys:
                    del index["by_unsigned"][k]
                    removed_entries += 1
                    index_dirty = True

        if index_dirty:
            self._save_index(index)

        return {
            "removed_blobs": removed_blobs,
            "removed_entries": removed_entries,
            "freed_bytes": freed_bytes,
            "remaining_bytes": total_bytes,
        }

    def clear(self) -> dict[str, Any]:
        """Remove ``index.json`` and ``blobs/`` from the cache directory."""
        if self.index_path.exists():
            self.index_path.unlink(missing_ok=True)
        if self.blobs_dir.exists():
            shutil.rmtree(self.blobs_dir, ignore_errors=True)
        return {"cleared": True, "cache_dir": str(self.cache_dir)}
