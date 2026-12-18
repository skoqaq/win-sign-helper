"""Authenticode signing and verification.

Two backends are supported:

``signtool``
    The Windows SDK ``signtool.exe``, auto-discovered from the newest
    ``Windows Kits\\10\\bin\\<version>\\<arch>`` directory, or PowerShell
    ``Set-AuthenticodeSignature`` for ``.ps1`` scripts.

``ssign``
    Headless Certum SimplySign cloud signing. Credentials are passed to the
    child process **only** through the environment; they must never appear on
    a command line, where they would leak into process listings and shell
    history.
"""

from __future__ import annotations

import fnmatch
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Mapping, Sequence

from .cache import SignCache, _atomic_copy, make_context_key
from .checksum import sha256_file
from .config import SignConfig

__all__ = [
    "find_signtool",
    "find_ssign",
    "resolve_backend",
    "discover_files",
    "build_signtool_sign_cmd",
    "build_ps1_sign_cmd",
    "build_ssign_cmd",
    "validate_ssign_env",
    "sign_files",
    "verify_file",
    "KITS_BIN",
    "ARCHES",
    "DEFAULT_SIGN_EXTENSIONS",
]

#: Root of the Windows 10/11 SDK ``bin`` directory holding ``signtool.exe``.
KITS_BIN = Path(r"C:\Program Files (x86)\Windows Kits\10\bin")

#: Architecture sub-directories, in preference order.
ARCHES = ("x64", "arm64", "x86")

#: Default signable file extensions when scanning directories.
DEFAULT_SIGN_EXTENSIONS = (".exe", ".dll", ".msi", ".sys", ".ps1", ".node", ".ocx", ".cab")


def _is_windows(platform_name: str | None) -> bool:
    return (platform_name or sys.platform) == "win32"


def _version_key(version: str) -> tuple[int, ...] | None:
    """Return a sortable key for a SDK version directory, or ``None``."""
    try:
        return tuple(int(part) for part in version.split("."))
    except ValueError:
        return None


def find_signtool(
    explicit_path: str | None = None,
    kits_root: Path | None = None,
) -> str | None:
    """Locate ``signtool.exe``.

    Resolution order: ``explicit_path`` (when it exists), ``signtool`` on
    ``PATH``, then the highest-version SDK directory under ``kits_root``.
    Within a version directory the architectures are tried in :data:`ARCHES`
    order, so ``x64`` wins over ``arm64`` and ``x86``.
    """
    if explicit_path:
        candidate = Path(explicit_path)
        if candidate.exists():
            return str(candidate)
        return None

    on_path = shutil.which("signtool")
    if on_path:
        return on_path

    root = Path(kits_root) if kits_root is not None else KITS_BIN
    try:
        entries = list(root.iterdir())
    except OSError:
        return None

    versions: list[tuple[tuple[int, ...], Path]] = []
    for entry in entries:
        if not entry.is_dir():
            continue
        key = _version_key(entry.name)
        if key is not None:
            versions.append((key, entry))

    for _, version_dir in sorted(versions, key=lambda item: item[0], reverse=True):
        for arch in ARCHES:
            exe = version_dir / arch / "signtool.exe"
            if exe.exists():
                return str(exe)
    return None


def find_ssign(explicit_path: str | None = None) -> str | None:
    """Locate the ``ssign`` binary: explicit path, ``PATH``, then the CWD."""
    if explicit_path:
        candidate = Path(explicit_path)
        if candidate.exists():
            return str(candidate)
        return None

    on_path = shutil.which("ssign")
    if on_path:
        return on_path

    cwd = Path.cwd()
    for name in ("ssign.exe", "ssign"):
        candidate = cwd / name
        if candidate.exists():
            return str(candidate)
    return None


def resolve_backend(
    backend: str,
    signtool_path: str | None = None,
    ssign_path: str | None = None,
    platform_name: str | None = None,
) -> str:
    """Resolve ``"auto"`` to a concrete backend name.

    On Windows a locally available ``signtool`` is preferred; elsewhere
    ``ssign`` is the only option. ``"auto"`` never fails, it falls back to
    ``signtool`` so the caller can produce a precise "not found" error later.
    """
    normalized = (backend or "").strip().lower()
    if normalized in ("signtool", "ssign", "remote"):
        return normalized
    if normalized != "auto":
        raise ValueError(f"unknown backend: {backend!r}")

    if _is_windows(platform_name):
        if find_signtool(signtool_path):
            return "signtool"
        if find_ssign(ssign_path):
            return "ssign"
        return "signtool"
    return "ssign"


def build_signtool_sign_cmd(
    signtool: str,
    file_path: str | Path,
    thumbprint: str | None = None,
    timestamp_url: str = "http://time.certum.pl",
    digest_alg: str = "sha256",
) -> list[str]:
    """Build a ``signtool sign`` command line with RFC 3161 timestamping."""
    cmd = [
        signtool,
        "sign",
        "/fd",
        digest_alg,
        "/tr",
        timestamp_url,
        "/td",
        digest_alg,
    ]
    cmd.extend(["/sha1", thumbprint] if thumbprint else ["/a"])
    cmd.append(str(file_path))
    return cmd


def _ps_literal(value: str) -> str:
    """Escape a value for embedding in a PowerShell single-quoted string."""
    return "'" + str(value).replace("'", "''") + "'"


def _powershell_shell() -> str:
    """Prefer PowerShell 7 (``pwsh``) and fall back to Windows PowerShell."""
    return shutil.which("pwsh") or "powershell"


def build_ps1_sign_cmd(
    file_path: str | Path,
    thumbprint: str | None = None,
    timestamp_url: str = "http://time.certum.pl",
    digest_alg: str = "sha256",
) -> list[str]:
    """Build a PowerShell ``Set-AuthenticodeSignature`` command for a ``.ps1``.

    The target file is passed as an argument (``$args[0]``) rather than
    interpolated into the script, so paths containing quotes or ``$`` cannot
    break out of the literal.
    """
    if thumbprint:
        escaped = str(thumbprint).replace("'", "''")
        cert_expr = f"Get-Item -LiteralPath 'Cert:\\CurrentUser\\My\\{escaped}'"
    else:
        cert_expr = (
            "Get-ChildItem -Path 'Cert:\\CurrentUser\\My' -CodeSigningCert "
            "| Select-Object -First 1"
        )

    script = (
        "$ErrorActionPreference = 'Stop'; "
        f"$cert = {cert_expr}; "
        "if (-not $cert) { Write-Error 'No code signing certificate found'; exit 1 }; "
        "Set-AuthenticodeSignature -FilePath $args[0] -Certificate $cert "
        f"-HashAlgorithm {_ps_literal(digest_alg.upper())} "
        f"-TimestampServer {_ps_literal(timestamp_url)}"
    )

    return [
        _powershell_shell(),
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        script,
        str(file_path),
    ]


def build_ssign_cmd(
    ssign_bin: str,
    file_paths: Sequence[str | Path],
    output_dir: str | Path | None = None,
    backup: bool = False,
) -> list[str]:
    """Build a single batched ``ssign`` invocation.

    The returned argv never contains ``CERTUM_EMAIL``, ``CERTUM_OTP`` or
    ``CERTUM_TOKEN``; those travel through the environment only.
    """
    cmd: list[str] = [ssign_bin]
    if output_dir:
        cmd.extend(["-o", str(output_dir)])
    if backup:
        cmd.append("--backup")
    cmd.extend(str(p) for p in file_paths)
    return cmd


def validate_ssign_env(env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Return a plain environment dict, ensuring Certum credentials are present.

    Raises
    ------
    ValueError
        If ``CERTUM_EMAIL`` is missing/empty, or neither ``CERTUM_OTP`` nor
        ``CERTUM_TOKEN`` is set.
    """
    source: Mapping[str, str] = os.environ if env is None else env
    resolved = {str(k): str(v) for k, v in source.items()}

    missing: list[str] = []
    if not resolved.get("CERTUM_EMAIL", "").strip():
        missing.append("CERTUM_EMAIL")
    if not (
        resolved.get("CERTUM_OTP", "").strip() or resolved.get("CERTUM_TOKEN", "").strip()
    ):
        missing.append("CERTUM_OTP or CERTUM_TOKEN")

    if missing:
        raise ValueError(
            "missing Certum SimplySign credentials in environment: "
            + ", ".join(missing)
            + ". These must be exported as environment variables; they are never "
            "passed on the command line."
        )
    return resolved


def _run(cmd: list[str], env: Mapping[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=dict(env) if env is not None else None,
        check=False,
    )


def _result(
    *,
    file: str,
    files: list[str],
    backend: str,
    command: list[str],
    returncode: int,
    stdout: str,
    stderr: str,
    dry_run: bool,
) -> dict[str, Any]:
    return {
        "file": file,
        "files": files,
        "backend": backend,
        "command": command,
        "returncode": returncode,
        "stdout": stdout,
        "stderr": stderr,
        "dry_run": dry_run,
    }


def discover_files(
    targets: Sequence[str | Path],
    *,
    recursive: bool = False,
    extensions: Sequence[str] | None = None,
    exclude: Sequence[str] | None = None,
) -> list[str]:
    """Expand file and directory targets into a deduplicated list of files to sign."""
    if extensions is None:
        ext_set = {e.lower() for e in DEFAULT_SIGN_EXTENSIONS}
    else:
        ext_set = {
            (e.strip().lower() if e.strip().startswith(".") else f".{e.strip().lower()}")
            for e in extensions
            if e and e.strip()
        }

    exclude_patterns = [pat.strip() for pat in (exclude or ()) if pat and pat.strip()]

    def _is_excluded(path_obj: Path) -> bool:
        if not exclude_patterns:
            return False
        name = path_obj.name
        posix = path_obj.as_posix()
        return any(
            fnmatch.fnmatch(name, pat) or fnmatch.fnmatch(posix, pat)
            for pat in exclude_patterns
        )

    discovered: list[str] = []
    seen: set[str] = set()

    def _append(item_str: str, path_obj: Path) -> None:
        key = (
            os.path.normcase(str(path_obj.resolve()))
            if path_obj.exists()
            else os.path.normcase(item_str)
        )
        if key not in seen:
            seen.add(key)
            discovered.append(item_str)

    for raw in targets:
        raw_str = str(raw)
        path_obj = Path(raw_str)
        if path_obj.is_dir():
            iterator = path_obj.rglob("*") if recursive else path_obj.iterdir()
            candidates = sorted(
                (p for p in iterator if p.is_file() and p.suffix.lower() in ext_set),
                key=lambda p: p.as_posix().lower(),
            )
            for candidate in candidates:
                if not _is_excluded(candidate):
                    _append(str(candidate), candidate)
        else:
            if not _is_excluded(path_obj):
                _append(raw_str, path_obj)

    return discovered


def _candidate_tsa_urls(config: SignConfig) -> list[str]:
    urls: list[str] = []
    for raw in (config.timestamp_url, *config.fallback_timestamp_urls):
        cleaned = (raw or "").strip()
        if cleaned and cleaned not in urls:
            urls.append(cleaned)
    return urls or ["http://time.certum.pl"]


def _run_with_retries(
    cmd_builder: Any,
    tsa_urls: Sequence[str],
    retries: int,
    retry_delay: float,
    *,
    env: Mapping[str, str] | None = None,
) -> tuple[list[str], subprocess.CompletedProcess[str], int]:
    total_attempts = max(len(tsa_urls), 1 + retries)
    last_cmd: list[str] = []
    last_proc: subprocess.CompletedProcess[str] | None = None
    attempts = 0
    for attempt in range(total_attempts):
        attempts += 1
        tsa = tsa_urls[attempt % len(tsa_urls)]
        last_cmd = cmd_builder(tsa)
        last_proc = _run(last_cmd, env)
        if last_proc.returncode == 0:
            break
        if attempt + 1 < total_attempts and retry_delay > 0:
            time.sleep(retry_delay * (2**attempt))
    assert last_proc is not None
    return last_cmd, last_proc, attempts


def sign_files(
    files: Sequence[str | Path],
    config: SignConfig,
    *,
    output_dir: str | Path | None = None,
    backup: bool = False,
    dry_run: bool = False,
    env: Mapping[str, str] | None = None,
    cache_dir: str | Path | None = None,
    cache_mode: str | None = None,
    use_cache: bool = True,
    skip_signed: bool = False,
) -> list[dict[str, Any]]:
    """Sign ``files`` using the configured backend.

    ``.ps1`` scripts are always signed through PowerShell. Other files use
    ``signtool`` one invocation per file, or a single batched ``ssign``
    invocation for all of them.

    When a signing hash cache is enabled (via ``cache_dir`` or
    ``config.cache_dir``), files whose signed or unsigned SHA-256 matches an
    existing cache entry for the current certificate/digest/timestamp context
    are skipped or restored instead of calling the signing backend.

    When ``skip_signed=True``, files that already carry a valid Authenticode
    signature are skipped without invoking the signing backend.

    With ``dry_run=True`` nothing is executed: the commands are built and
    returned with ``returncode`` 0 and empty output, and the cache is not
    mutated.
    """
    backend = resolve_backend(config.backend, config.signtool_path, config.ssign_path)
    paths = [str(f) for f in files]

    results: list[dict[str, Any]] = []
    effective_cache_dir = (cache_dir if cache_dir is not None else config.cache_dir) if use_cache else None
    effective_cache_mode = cache_mode if cache_mode is not None else config.cache_mode

    cache: SignCache | None = None
    ctx_key = ""
    pre_hashes: dict[str, str] = {}
    to_sign: list[str] = []

    if effective_cache_dir:
        cache = SignCache(effective_cache_dir, mode=effective_cache_mode)
        ctx_key = make_context_key(
            config.thumbprint,
            config.digest_algorithm,
            config.timestamp_url,
        )

    for path in paths:
        src = Path(path)
        if not src.is_file():
            to_sign.append(path)
            continue

        if cache is not None:
            pre_hashes[path] = sha256_file(src)
            hit = cache.lookup(src, ctx_key)
            if hit is not None:
                if not dry_run:
                    dest = (Path(output_dir) / src.name) if output_dir else src
                    if hit.kind == "restored":
                        cache.restore(hit, dest)
                    elif hit.kind == "already_signed" and output_dir:
                        if src.resolve() != dest.resolve():
                            _atomic_copy(src, dest)

                entry_res = _result(
                    file=path,
                    files=[path],
                    backend="cache",
                    command=[],
                    returncode=0,
                    stdout=f"cache hit ({hit.kind}): {hit.signed_sha256[:12]}",
                    stderr="",
                    dry_run=dry_run,
                )
                entry_res["cached"] = hit.kind
                results.append(entry_res)
                continue

        if skip_signed and not dry_run:
            ver = verify_file(src, config.signtool_path)
            if ver.get("ok"):
                if output_dir:
                    dest = Path(output_dir) / src.name
                    if src.resolve() != dest.resolve():
                        _atomic_copy(src, dest)
                skip_res = _result(
                    file=path,
                    files=[path],
                    backend="skip",
                    command=[],
                    returncode=0,
                    stdout=f"skipped (valid signature via {ver.get('method')})",
                    stderr="",
                    dry_run=False,
                )
                skip_res["skipped"] = "already_signed_valid"
                results.append(skip_res)
                continue

        to_sign.append(path)

    ps1_files = [p for p in to_sign if Path(p).suffix.lower() == ".ps1"]
    other_files = [p for p in to_sign if Path(p).suffix.lower() != ".ps1"]

    backend_results: list[dict[str, Any]] = []
    tsa_urls = _candidate_tsa_urls(config)

    if backend == "ssign" and other_files:
        ssign_bin = find_ssign(config.ssign_path)
        if ssign_bin is None:
            raise FileNotFoundError(
                "ssign binary not found; set WIN_SIGN_SSIGN_PATH, put it on PATH, "
                "or place ssign.exe in the current directory"
            )
        cmd = build_ssign_cmd(ssign_bin, other_files, output_dir, backup)
        if dry_run:
            res = _result(
                file=other_files[0] if len(other_files) == 1 else "",
                files=list(other_files),
                backend="ssign",
                command=cmd,
                returncode=0,
                stdout="",
                stderr="",
                dry_run=True,
            )
        else:
            run_env = validate_ssign_env(env)
            cmd, proc, attempts = _run_with_retries(
                lambda _tsa: cmd,
                [tsa_urls[0]],
                config.retries,
                config.retry_delay,
                env=run_env,
            )
            res = _result(
                file=other_files[0] if len(other_files) == 1 else "",
                files=list(other_files),
                backend="ssign",
                command=cmd,
                returncode=proc.returncode,
                stdout=proc.stdout,
                stderr=proc.stderr,
                dry_run=False,
            )
            if attempts > 1:
                res["attempts"] = attempts
        backend_results.append(res)
    elif backend == "remote" and other_files:
        from .remote import remote_sign_file

        for path in other_files:
            res = remote_sign_file(
                path,
                config,
                output_dir=output_dir,
                backup=backup,
                dry_run=dry_run,
                env=env,
            )
            backend_results.append(res)
    elif backend == "signtool":
        signtool = find_signtool(config.signtool_path)
        if other_files and signtool is None:
            raise FileNotFoundError(
                "signtool.exe not found; install the Windows SDK, or set "
                "WIN_SIGN_SIGNTOOL_PATH"
            )
        for path in other_files:
            if dry_run:
                cmd = build_signtool_sign_cmd(
                    signtool,  # type: ignore[arg-type]
                    path,
                    config.thumbprint,
                    config.timestamp_url,
                    config.digest_algorithm,
                )
                res = _result(
                    file=path,
                    files=[path],
                    backend="signtool",
                    command=cmd,
                    returncode=0,
                    stdout="",
                    stderr="",
                    dry_run=True,
                )
            else:
                cmd, proc, attempts = _run_with_retries(
                    lambda tsa, p=path: build_signtool_sign_cmd(
                        signtool,  # type: ignore[arg-type]
                        p,
                        config.thumbprint,
                        tsa,
                        config.digest_algorithm,
                    ),
                    tsa_urls,
                    config.retries,
                    config.retry_delay,
                )
                res = _result(
                    file=path,
                    files=[path],
                    backend="signtool",
                    command=cmd,
                    returncode=proc.returncode,
                    stdout=proc.stdout,
                    stderr=proc.stderr,
                    dry_run=False,
                )
                if attempts > 1:
                    res["attempts"] = attempts
            backend_results.append(res)

    for path in ps1_files:
        if dry_run:
            cmd = build_ps1_sign_cmd(
                path,
                config.thumbprint,
                config.timestamp_url,
                config.digest_algorithm,
            )
            res = _result(
                file=path,
                files=[path],
                backend="powershell",
                command=cmd,
                returncode=0,
                stdout="",
                stderr="",
                dry_run=True,
            )
        else:
            cmd, proc, attempts = _run_with_retries(
                lambda tsa, p=path: build_ps1_sign_cmd(
                    p,
                    config.thumbprint,
                    tsa,
                    config.digest_algorithm,
                ),
                tsa_urls,
                config.retries,
                config.retry_delay,
            )
            res = _result(
                file=path,
                files=[path],
                backend="powershell",
                command=cmd,
                returncode=proc.returncode,
                stdout=proc.stdout,
                stderr=proc.stderr,
                dry_run=False,
            )
            if attempts > 1:
                res["attempts"] = attempts
        backend_results.append(res)

    if cache is not None and not dry_run:
        for res in backend_results:
            if res["returncode"] != 0:
                continue
            for path in res["files"]:
                unsigned_sha = pre_hashes.get(path)
                if not unsigned_sha:
                    continue
                signed_path = (
                    (Path(output_dir) / Path(path).name)
                    if (res["backend"] in ("ssign", "remote") and output_dir)
                    else Path(path)
                )
                if signed_path.is_file():
                    cache.record(
                        unsigned_sha,
                        signed_path,
                        ctx_key,
                        thumbprint=config.thumbprint,
                        digest_algorithm=config.digest_algorithm,
                        timestamp_url=config.timestamp_url,
                        backend=res["backend"],
                    )

    results.extend(backend_results)
    return results


def verify_file(
    file_path: str | Path,
    signtool_path: str | None = None,
    platform_name: str | None = None,
) -> dict[str, Any]:
    """Verify an Authenticode signature and return a structured result.

    Windows uses ``signtool verify /pa /v`` when available and falls back to
    ``Get-AuthenticodeSignature``. Linux/macOS use ``osslsigncode verify`` and
    report ``ok: False`` with an explanatory ``error`` when it is unavailable.
    """
    path = str(file_path)

    if _is_windows(platform_name):
        signtool = find_signtool(signtool_path)
        if signtool:
            cmd = [signtool, "verify", "/pa", "/v", path]
            proc = _run(cmd)
            return {
                "file": path,
                "ok": proc.returncode == 0,
                "method": "signtool",
                "command": cmd,
                "returncode": proc.returncode,
                "stdout": proc.stdout,
                "stderr": proc.stderr,
                "error": None,
            }

        script = (
            "$sig = Get-AuthenticodeSignature -LiteralPath $args[0]; "
            "Write-Output $sig.Status; "
            "if ($sig.Status -eq 'Valid') { exit 0 } else { exit 1 }"
        )
        cmd = [
            _powershell_shell(),
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            script,
            path,
        ]
        proc = _run(cmd)
        status = (proc.stdout or "").strip().splitlines()
        status_text = status[-1].strip() if status else ""
        return {
            "file": path,
            "ok": proc.returncode == 0 and status_text == "Valid",
            "method": "powershell",
            "command": cmd,
            "returncode": proc.returncode,
            "stdout": proc.stdout,
            "stderr": proc.stderr,
            "status": status_text,
            "error": None if proc.returncode == 0 else f"signature status: {status_text!r}",
        }

    osslsigncode = shutil.which("osslsigncode")
    if not osslsigncode:
        return {
            "file": path,
            "ok": False,
            "method": "osslsigncode",
            "command": [],
            "returncode": None,
            "stdout": "",
            "stderr": "",
            "error": (
                "osslsigncode not found on PATH; install it to verify Authenticode "
                "signatures on this platform"
            ),
        }

    cmd = [osslsigncode, "verify", path]
    proc = _run(cmd)
    return {
        "file": path,
        "ok": proc.returncode == 0,
        "method": "osslsigncode",
        "command": cmd,
        "returncode": proc.returncode,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
        "error": None if proc.returncode == 0 else "osslsigncode reported a failure",
    }
