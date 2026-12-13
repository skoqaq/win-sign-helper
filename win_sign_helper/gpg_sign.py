"""GPG detached signing and verification for release manifests.

Windows GnuPG installations occasionally leave a stale ``keyboxd`` daemon
behind, which makes every subsequent ``gpg`` call fail with an IPC error. The
helpers here detect that specific failure and recover by killing the daemon
once before retrying.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Any

__all__ = ["find_gpg", "gpg_detach_sign", "gpg_verify", "GPG_WINDOWS_PATH"]

GPG_WINDOWS_PATH = Path(r"C:\Program Files\GnuPG\bin\gpg.exe")


def find_gpg(explicit_path: str | None = None) -> str | None:
    """Locate ``gpg``: explicit path, ``PATH``, then the standard Windows install."""
    if explicit_path:
        candidate = Path(explicit_path)
        if candidate.exists():
            return str(candidate)
        return None

    on_path = shutil.which("gpg")
    if on_path:
        return on_path

    if GPG_WINDOWS_PATH.exists():
        return str(GPG_WINDOWS_PATH)
    return None


def _run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def _resolve_gpg(gpg_path: str | None) -> str:
    gpg = find_gpg(gpg_path)
    if gpg is None:
        raise FileNotFoundError(
            "gpg not found; install GnuPG, put it on PATH, or set WIN_SIGN_GPG_PATH"
        )
    return gpg


def _needs_keyboxd_recovery(proc: subprocess.CompletedProcess[str]) -> bool:
    return proc.returncode != 0 and "keyboxd" in (proc.stderr or "").lower()


def _kill_keyboxd(gpg: str) -> None:
    """Best-effort ``gpgconf --kill keyboxd``, preferring a sibling binary."""
    sibling = Path(gpg).parent / ("gpgconf.exe" if Path(gpg).suffix.lower() == ".exe" else "gpgconf")
    gpgconf = str(sibling) if sibling.exists() else shutil.which("gpgconf")
    if not gpgconf:
        return
    _run([gpgconf, "--kill", "keyboxd"])


def _run_with_recovery(cmd: list[str], gpg: str) -> subprocess.CompletedProcess[str]:
    proc = _run(cmd)
    if _needs_keyboxd_recovery(proc):
        _kill_keyboxd(gpg)
        proc = _run(cmd)
    return proc


def gpg_detach_sign(
    file_path: str | Path,
    key_id: str | None = None,
    armor: bool = True,
    gpg_path: str | None = None,
) -> Path:
    """Create a detached signature and return its path.

    The output is ``<file>.asc`` for armored signatures and ``<file>.sig``
    otherwise. Raises :class:`RuntimeError` when ``gpg`` still fails after a
    ``keyboxd`` recovery attempt.
    """
    gpg = _resolve_gpg(gpg_path)
    target = Path(file_path)
    out = target.with_name(target.name + (".asc" if armor else ".sig"))

    cmd = [gpg, "--batch", "--yes"]
    if armor:
        cmd.append("--armor")
    cmd.append("--detach-sign")
    if key_id:
        cmd.extend(["--local-user", key_id])
    cmd.extend(["-o", str(out), str(target)])

    proc = _run_with_recovery(cmd, gpg)
    if proc.returncode != 0:
        raise RuntimeError(
            f"gpg detach-sign failed with exit code {proc.returncode}: "
            f"{(proc.stderr or '').strip()}"
        )
    return out


def gpg_verify(
    sig_path: str | Path,
    file_path: str | Path | None = None,
    gpg_path: str | None = None,
) -> dict[str, Any]:
    """Verify a detached signature, returning a structured result.

    When ``file_path`` is omitted, ``gpg`` uses the file name recorded in the
    signature packet.
    """
    gpg = _resolve_gpg(gpg_path)

    cmd = [gpg, "--batch", "--verify", str(sig_path)]
    if file_path is not None:
        cmd.append(str(file_path))

    proc = _run_with_recovery(cmd, gpg)
    return {
        "ok": proc.returncode == 0,
        "returncode": proc.returncode,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
    }
