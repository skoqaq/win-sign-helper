"""Remote Authenticode signing server and client (pure stdlib).

Supports two signing modes over HTTP(S):

``file``
    Uploads the full binary to ``POST /v1/sign-file`` and receives the signed
    binary back. Best suited for headless Linux servers running ``ssign``.

``digest``
    Computes the PE Authenticode digest locally via ``signtool /dg``, sends only
    the small digest to ``POST /v1/sign-digest`` (which signs and timestamps it
    via ``signtool /ds``), and ingests the signature locally via ``signtool /di``.
"""

from __future__ import annotations

import base64
import hmac
import ipaddress
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import replace
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from . import __version__
from .cache import SignCache, _atomic_copy, _replace_with_retry, make_context_key
from .checksum import sha256_file
from .config import VALID_DIGEST_ALGORITHMS, SignConfig

__all__ = [
    "DEFAULT_REMOTE_HOST",
    "DEFAULT_REMOTE_PORT",
    "DEFAULT_REMOTE_TIMEOUT",
    "DEFAULT_MAX_UPLOAD_MB",
    "RemoteSignServer",
    "resolve_remote_tokens",
    "resolve_client_token",
    "verify_bearer_token",
    "append_audit_log",
    "create_server",
    "serve",
    "remote_health",
    "remote_fetch_cert",
    "remote_sign_digest_file",
    "remote_sign_full_file",
    "remote_sign_file",
]

DEFAULT_REMOTE_HOST = "127.0.0.1"
DEFAULT_REMOTE_PORT = 8787
DEFAULT_REMOTE_TIMEOUT = 120.0
DEFAULT_MAX_UPLOAD_MB = 100.0
_MAX_DIGEST_JSON_BYTES = 16 * 1024
_MAX_DIGEST_RAW_BYTES = 1024

_AUDIT_LOCK = threading.Lock()


def _is_loopback_host(host: str) -> bool:
    normalized = (host or "").strip().lower()
    if normalized in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        return ipaddress.ip_address(normalized).is_loopback
    except ValueError:
        return False


def _sanitize_filename(raw_name: str | None, fallback: str = "payload.exe") -> str:
    if not raw_name:
        return fallback
    decoded = urllib.parse.unquote(raw_name).replace("\\", "/")
    name = Path(decoded).name.strip()
    if not name or name in (".", ".."):
        return fallback
    return name


def resolve_remote_tokens(env: Mapping[str, str] | None = None) -> tuple[str, ...]:
    """Collect valid server Bearer tokens from ``WIN_SIGN_REMOTE_TOKENS`` / ``WIN_SIGN_REMOTE_TOKEN``."""
    source: Mapping[str, str] = os.environ if env is None else env
    tokens: list[str] = []
    multi = source.get("WIN_SIGN_REMOTE_TOKENS", "")
    for part in multi.split(","):
        cleaned = part.strip()
        if cleaned and cleaned not in tokens:
            tokens.append(cleaned)
    single = source.get("WIN_SIGN_REMOTE_TOKEN", "").strip()
    if single and single not in tokens:
        tokens.append(single)
    return tuple(tokens)


def resolve_client_token(env: Mapping[str, str] | None = None) -> str:
    """Read the client Bearer token from ``WIN_SIGN_REMOTE_TOKEN``."""
    source: Mapping[str, str] = os.environ if env is None else env
    token = source.get("WIN_SIGN_REMOTE_TOKEN", "").strip()
    if not token:
        raise ValueError(
            "missing WIN_SIGN_REMOTE_TOKEN in environment for remote signing"
        )
    return token


def verify_bearer_token(auth_header: str | None, valid_tokens: Sequence[str]) -> bool:
    """Verify ``Authorization: Bearer <token>`` using constant-time comparison."""
    if not auth_header or not valid_tokens:
        return False
    parts = auth_header.strip().split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return False
    candidate = parts[1].strip()
    if not candidate:
        return False
    matched = False
    for expected in valid_tokens:
        if hmac.compare_digest(candidate.encode("utf-8"), expected.encode("utf-8")):
            matched = True
    return matched


def append_audit_log(audit_path: str | Path | None, entry: Mapping[str, Any]) -> None:
    """Append a JSON line to ``audit_path`` in a thread-safe manner."""
    if not audit_path:
        return
    path = Path(audit_path)
    payload = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        **dict(entry),
    }
    line = json.dumps(payload, ensure_ascii=False) + "\n"
    with _AUDIT_LOCK:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as fh:
            fh.write(line)


def _candidate_tsa_urls(config: SignConfig) -> list[str]:
    urls: list[str] = []
    for raw in (config.timestamp_url, *config.fallback_timestamp_urls):
        cleaned = (raw or "").strip()
        if cleaned and cleaned not in urls:
            urls.append(cleaned)
    return urls or ["http://time.certum.pl"]


def _default_digest_signer(
    digest_bytes: bytes,
    algorithm: str,
    config: SignConfig,
) -> tuple[bytes, str]:
    """Sign a ``signtool /dg`` digest using ``signtool sign /ds``."""
    from .signer import find_signtool

    signtool = find_signtool(config.signtool_path)
    if signtool is None:
        raise FileNotFoundError(
            "signtool.exe not found on server; digest signing requires Windows SDK signtool"
        )

    tsa_urls = _candidate_tsa_urls(config)
    with tempfile.TemporaryDirectory(prefix="wsh-ds-") as tmp_dir:
        dig_path = Path(tmp_dir) / "payload.dig"
        signed_path = Path(tmp_dir) / "payload.dig.signed"
        dig_path.write_bytes(digest_bytes)

        total_attempts = max(len(tsa_urls), 1 + config.retries)
        last_err = ""
        used_tsa = tsa_urls[0]
        for attempt in range(total_attempts):
            used_tsa = tsa_urls[attempt % len(tsa_urls)]
            if signed_path.exists():
                signed_path.unlink()
            cmd = [
                signtool,
                "sign",
                "/ds",
                "/fd",
                algorithm,
                "/tr",
                used_tsa,
                "/td",
                algorithm,
            ]
            cmd.extend(["/sha1", config.thumbprint] if config.thumbprint else ["/a"])
            cmd.append(str(dig_path))
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
            if proc.returncode == 0 and signed_path.is_file():
                return signed_path.read_bytes(), used_tsa
            last_err = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()
            if attempt + 1 < total_attempts and config.retry_delay > 0:
                time.sleep(config.retry_delay * (2**attempt))

        raise RuntimeError(f"signtool /ds failed: {last_err}")


def _default_file_signer(
    src_path: Path,
    algorithm: str,
    config: SignConfig,
    cache: SignCache | None,
) -> tuple[bytes, bool]:
    """Sign a full file on the server using the configured local backend."""
    from .signer import sign_files

    run_config = replace(config, digest_algorithm=algorithm)
    if cache is not None:
        ctx_key = make_context_key(
            run_config.thumbprint,
            run_config.digest_algorithm,
            run_config.timestamp_url,
        )
        hit = cache.lookup(src_path, ctx_key)
        if hit is not None:
            if hit.kind == "restored":
                with tempfile.TemporaryDirectory(prefix="wsh-cache-") as out_dir:
                    dest = Path(out_dir) / src_path.name
                    cache.restore(hit, dest)
                    return dest.read_bytes(), True
            if hit.kind == "already_signed":
                return src_path.read_bytes(), True

    with tempfile.TemporaryDirectory(prefix="wsh-out-") as out_dir:
        results = sign_files(
            [str(src_path)],
            run_config,
            output_dir=out_dir,
            use_cache=False,
        )
        if not results or results[0].get("returncode") != 0:
            err = ""
            if results:
                err = (results[0].get("stderr") or results[0].get("stdout") or "").strip()
            raise RuntimeError(err or "server signing backend failed")

        dest = Path(out_dir) / src_path.name
        signed_path = dest if dest.is_file() else src_path
        if cache is not None:
            unsigned_sha = sha256_file(src_path)
            ctx_key = make_context_key(
                run_config.thumbprint,
                run_config.digest_algorithm,
                run_config.timestamp_url,
            )
            cache.record(
                unsigned_sha,
                signed_path,
                ctx_key,
                thumbprint=run_config.thumbprint,
                digest_algorithm=run_config.digest_algorithm,
                timestamp_url=run_config.timestamp_url,
                backend=results[0].get("backend", run_config.backend),
            )
        return signed_path.read_bytes(), False


class RemoteSignServer(ThreadingHTTPServer):
    """Threaded HTTP server exposing Authenticode signing endpoints."""

    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        config: SignConfig,
        *,
        valid_tokens: Sequence[str] = (),
        allow_no_auth: bool = False,
        public_cert_path: str | Path | None = None,
        max_upload_bytes: int = int(DEFAULT_MAX_UPLOAD_MB * 1024 * 1024),
        allowed_extensions: Sequence[str] | None = None,
        audit_log_path: str | Path | None = None,
        digest_signer: Callable[[bytes, str, SignConfig], tuple[bytes, str]] | None = None,
        file_signer: Callable[[Path, str, SignConfig, SignCache | None], tuple[bytes, bool]] | None = None,
    ) -> None:
        self.sign_config = config
        self.valid_tokens = tuple(valid_tokens)
        self.allow_no_auth = allow_no_auth
        self.public_cert_bytes: bytes | None = (
            Path(public_cert_path).read_bytes() if public_cert_path else None
        )
        self.max_upload_bytes = max_upload_bytes
        if allowed_extensions is None:
            from .signer import DEFAULT_SIGN_EXTENSIONS

            self.allowed_extensions = {e.lower() for e in DEFAULT_SIGN_EXTENSIONS}
        else:
            self.allowed_extensions = {
                (e.strip().lower() if e.strip().startswith(".") else f".{e.strip().lower()}")
                for e in allowed_extensions
                if e and e.strip()
            }
        self.audit_log_path = Path(audit_log_path) if audit_log_path else None
        self.server_cache = (
            SignCache(config.cache_dir, mode=config.cache_mode)
            if config.cache_dir
            else None
        )
        self.digest_signer = digest_signer or _default_digest_signer
        self.file_signer = file_signer or _default_file_signer
        self._sign_lock = threading.Lock()
        super().__init__(server_address, _RemoteSignHandler)


class _RemoteSignHandler(BaseHTTPRequestHandler):
    server: RemoteSignServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_json(self, status: int, payload: Mapping[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        if status >= 400:
            self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if status >= 400:
            self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _check_auth(self) -> bool:
        if self.server.allow_no_auth:
            return True
        if verify_bearer_token(self.headers.get("Authorization"), self.server.valid_tokens):
            return True
        self._send_json(401, {"ok": False, "error": "unauthorized"})
        return False

    def _read_content_length(self) -> int | None:
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            self._send_json(411, {"ok": False, "error": "Content-Length header required"})
            return None
        try:
            length = int(raw_len)
        except ValueError:
            self._send_json(400, {"ok": False, "error": "invalid Content-Length"})
            return None
        if length < 0:
            self._send_json(400, {"ok": False, "error": "invalid Content-Length"})
            return None
        return length

    def do_GET(self) -> None:  # noqa: N802
        path = urllib.parse.urlparse(self.path).path
        if path == "/v1/health":
            from .signer import find_signtool

            modes = ["file"]
            if find_signtool(self.server.sign_config.signtool_path) is not None or (
                self.server.digest_signer is not _default_digest_signer
            ):
                modes.append("digest")
            self._send_json(
                200,
                {
                    "ok": True,
                    "version": __version__,
                    "backend": self.server.sign_config.backend,
                    "modes": modes,
                    "has_public_cert": self.server.public_cert_bytes is not None,
                    "max_mb": round(self.server.max_upload_bytes / (1024 * 1024), 2),
                },
            )
            return

        if path == "/v1/cert":
            if not self._check_auth():
                return
            cert = self.server.public_cert_bytes
            if cert is None:
                self._send_json(404, {"ok": False, "error": "public certificate not configured"})
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/pkix-cert")
            self.send_header("Content-Length", str(len(cert)))
            self.end_headers()
            self.wfile.write(cert)
            return

        self._send_json(404, {"ok": False, "error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        path = urllib.parse.urlparse(self.path).path
        if path not in ("/v1/sign-digest", "/v1/sign-file"):
            self._send_json(404, {"ok": False, "error": "not found"})
            return
        if not self._check_auth():
            return

        if path == "/v1/sign-digest":
            self._handle_sign_digest()
        else:
            self._handle_sign_file()

    def _handle_sign_digest(self) -> None:
        length = self._read_content_length()
        if length is None:
            return
        if length > _MAX_DIGEST_JSON_BYTES:
            self._send_json(413, {"ok": False, "error": "digest request too large"})
            return

        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(400, {"ok": False, "error": "invalid JSON body"})
            return
        if not isinstance(data, dict):
            self._send_json(400, {"ok": False, "error": "JSON object expected"})
            return

        alg = str(data.get("algorithm") or self.server.sign_config.digest_algorithm).strip().lower()
        if alg not in VALID_DIGEST_ALGORITHMS:
            self._send_json(400, {"ok": False, "error": f"unsupported algorithm: {alg!r}"})
            return

        digest_b64 = data.get("digest_b64")
        if not isinstance(digest_b64, str) or not digest_b64.strip():
            self._send_json(400, {"ok": False, "error": "digest_b64 is required"})
            return
        try:
            digest_bytes = base64.b64decode(digest_b64, validate=True)
        except Exception:
            self._send_json(400, {"ok": False, "error": "invalid base64 in digest_b64"})
            return
        if not digest_bytes or len(digest_bytes) > _MAX_DIGEST_RAW_BYTES:
            self._send_json(400, {"ok": False, "error": "digest size out of range"})
            return

        filename = _sanitize_filename(
            str(data.get("filename")) if data.get("filename") else None,
            fallback="payload.dig",
        )
        file_sha256 = str(data.get("file_sha256") or "")

        try:
            with self.server._sign_lock:
                signed_digest, used_tsa = self.server.digest_signer(
                    digest_bytes, alg, self.server.sign_config
                )
        except FileNotFoundError as exc:
            self._send_json(501, {"ok": False, "error": str(exc)})
            return
        except Exception as exc:  # noqa: BLE001
            append_audit_log(
                self.server.audit_log_path,
                {
                    "mode": "digest",
                    "client": self.client_address[0],
                    "filename": filename,
                    "file_sha256": file_sha256,
                    "algorithm": alg,
                    "ok": False,
                    "error": str(exc),
                },
            )
            self._send_json(500, {"ok": False, "error": str(exc)})
            return

        append_audit_log(
            self.server.audit_log_path,
            {
                "mode": "digest",
                "client": self.client_address[0],
                "filename": filename,
                "file_sha256": file_sha256,
                "algorithm": alg,
                "timestamp_url": used_tsa,
                "ok": True,
            },
        )
        self._send_json(
            200,
            {
                "ok": True,
                "signature_b64": base64.b64encode(signed_digest).decode("ascii"),
                "algorithm": alg,
                "timestamp_url": used_tsa,
            },
        )

    def _handle_sign_file(self) -> None:
        length = self._read_content_length()
        if length is None:
            return
        if length == 0:
            self._send_json(400, {"ok": False, "error": "empty request body"})
            return
        if length > self.server.max_upload_bytes:
            self._send_json(413, {"ok": False, "error": "file exceeds max upload limit"})
            return

        filename = _sanitize_filename(self.headers.get("X-Filename"), fallback="payload.exe")
        ext = Path(filename).suffix.lower()
        if ext not in self.server.allowed_extensions:
            self._send_json(415, {"ok": False, "error": f"disallowed file extension: {ext!r}"})
            return

        alg = (
            self.headers.get("X-Digest-Algorithm")
            or self.server.sign_config.digest_algorithm
        ).strip().lower()
        if alg not in VALID_DIGEST_ALGORITHMS:
            self._send_json(400, {"ok": False, "error": f"unsupported algorithm: {alg!r}"})
            return

        body = self.rfile.read(length)
        if len(body) != length:
            self._send_json(400, {"ok": False, "error": "truncated upload body"})
            return

        with tempfile.TemporaryDirectory(prefix="wsh-srv-") as tmp_dir:
            src_path = Path(tmp_dir) / filename
            src_path.write_bytes(body)
            actual_sha256 = sha256_file(src_path)

            expected_sha256 = (self.headers.get("X-File-SHA256") or "").strip().lower()
            if expected_sha256 and expected_sha256 != actual_sha256.lower():
                self._send_json(400, {"ok": False, "error": "X-File-SHA256 mismatch"})
                return

            try:
                with self.server._sign_lock:
                    signed_bytes, cache_hit = self.server.file_signer(
                        src_path, alg, self.server.sign_config, self.server.server_cache
                    )
            except Exception as exc:  # noqa: BLE001
                append_audit_log(
                    self.server.audit_log_path,
                    {
                        "mode": "file",
                        "client": self.client_address[0],
                        "filename": filename,
                        "file_sha256": actual_sha256,
                        "algorithm": alg,
                        "ok": False,
                        "error": str(exc),
                    },
                )
                self._send_json(500, {"ok": False, "error": str(exc)})
                return

            signed_path = Path(tmp_dir) / f"signed-{filename}"
            signed_path.write_bytes(signed_bytes)
            signed_sha256 = sha256_file(signed_path)

        append_audit_log(
            self.server.audit_log_path,
            {
                "mode": "file",
                "client": self.client_address[0],
                "filename": filename,
                "file_sha256": actual_sha256,
                "signed_sha256": signed_sha256,
                "cache_hit": cache_hit,
                "algorithm": alg,
                "ok": True,
            },
        )
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(signed_bytes)))
        self.send_header("X-Signed-SHA256", signed_sha256)
        self.send_header("X-Cache-Hit", "true" if cache_hit else "false")
        self.end_headers()
        self.wfile.write(signed_bytes)


def create_server(
    config: SignConfig,
    *,
    host: str = DEFAULT_REMOTE_HOST,
    port: int = DEFAULT_REMOTE_PORT,
    tokens: Sequence[str] | None = None,
    allow_no_auth: bool = False,
    public_cert_path: str | Path | None = None,
    max_upload_mb: float = DEFAULT_MAX_UPLOAD_MB,
    allowed_extensions: Sequence[str] | None = None,
    audit_log_path: str | Path | None = None,
    env: Mapping[str, str] | None = None,
    digest_signer: Callable[[bytes, str, SignConfig], tuple[bytes, str]] | None = None,
    file_signer: Callable[[Path, str, SignConfig, SignCache | None], tuple[bytes, bool]] | None = None,
) -> RemoteSignServer:
    """Create a configured :class:`RemoteSignServer` with auth safety checks."""
    resolved_tokens = tuple(tokens) if tokens is not None else resolve_remote_tokens(env)
    if not allow_no_auth and not resolved_tokens:
        raise ValueError(
            "no server auth token configured; set WIN_SIGN_REMOTE_TOKEN or "
            "WIN_SIGN_REMOTE_TOKENS (or pass --allow-no-auth on loopback only)"
        )
    if allow_no_auth and not _is_loopback_host(host):
        raise ValueError(
            f"--allow-no-auth is restricted to loopback hosts, got {host!r}"
        )
    if max_upload_mb <= 0:
        raise ValueError("--max-mb must be > 0")

    return RemoteSignServer(
        (host, port),
        config,
        valid_tokens=resolved_tokens,
        allow_no_auth=allow_no_auth,
        public_cert_path=public_cert_path,
        max_upload_bytes=int(max_upload_mb * 1024 * 1024),
        allowed_extensions=allowed_extensions,
        audit_log_path=audit_log_path,
        digest_signer=digest_signer,
        file_signer=file_signer,
    )


def serve(
    config: SignConfig,
    **kwargs: Any,
) -> None:
    """Start the remote signing server and block until interrupted."""
    server = create_server(config, **kwargs)
    bound_host, bound_port = server.server_address[:2]
    print(
        f"win-sign-helper remote server listening on http://{bound_host}:{bound_port} "
        f"(backend: {config.backend}, auth: {'disabled' if server.allow_no_auth else 'bearer'})"
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def _http_request(
    url: str,
    *,
    method: str = "GET",
    headers: Mapping[str, str] | None = None,
    data: bytes | None = None,
    timeout: float = DEFAULT_REMOTE_TIMEOUT,
) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(
        url,
        data=data,
        headers=dict(headers or {}),
        method=method,
    )
    host = urllib.parse.urlparse(url).hostname or ""
    opener = (
        urllib.request.build_opener(urllib.request.ProxyHandler({}))
        if _is_loopback_host(host)
        else urllib.request.build_opener()
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, resp_headers, resp.read()
    except urllib.error.HTTPError as exc:
        body = exc.read()
        msg = body.decode("utf-8", errors="replace")
        try:
            parsed = json.loads(msg)
            if isinstance(parsed, dict) and parsed.get("error"):
                msg = str(parsed["error"])
        except json.JSONDecodeError:
            pass
        raise RuntimeError(f"remote server returned HTTP {exc.code}: {msg}") from exc


def remote_health(base_url: str, *, timeout: float = 15.0) -> dict[str, Any]:
    """Query ``GET /v1/health`` on a remote signing server."""
    url = base_url.rstrip("/") + "/v1/health"
    _, _, body = _http_request(url, timeout=timeout)
    data = json.loads(body.decode("utf-8"))
    if not isinstance(data, dict):
        raise RuntimeError("invalid /v1/health response")
    return data


def remote_fetch_cert(
    base_url: str,
    token: str,
    *,
    timeout: float = 15.0,
) -> bytes:
    """Download the public signing certificate (DER/CER) from ``GET /v1/cert``."""
    url = base_url.rstrip("/") + "/v1/cert"
    _, _, body = _http_request(
        url,
        headers={"Authorization": f"Bearer {token}"},
        timeout=timeout,
    )
    return body


def remote_sign_digest_file(
    file_path: str | Path,
    config: SignConfig,
    *,
    token: str,
    output_dir: str | Path | None = None,
    backup: bool = False,
    dry_run: bool = False,
    signtool: str | None = None,
) -> dict[str, Any]:
    """Sign ``file_path`` via local ``signtool /dg`` -> ``/v1/sign-digest`` -> ``/di``."""
    from .signer import find_signtool

    src = Path(file_path)
    base_url = (config.remote_url or "").rstrip("/")
    if not base_url:
        raise ValueError("remote_url is required for --backend remote")

    st_bin = signtool or find_signtool(config.signtool_path)
    if st_bin is None:
        raise FileNotFoundError(
            "signtool.exe not found; digest mode requires Windows SDK signtool"
        )

    dest = (Path(output_dir) / src.name) if output_dir else src
    if dry_run:
        return {
            "file": str(src),
            "files": [str(src)],
            "backend": "remote",
            "mode": "digest",
            "command": [st_bin, "sign", "/dg", "<tmp>", "/fd", config.digest_algorithm, str(src)],
            "returncode": 0,
            "stdout": f"dry-run: POST {base_url}/v1/sign-digest -> {dest}",
            "stderr": "",
            "dry_run": True,
        }

    if output_dir:
        dest.parent.mkdir(parents=True, exist_ok=True)
        if src.resolve() != dest.resolve():
            _atomic_copy(src, dest)
    elif backup:
        _atomic_copy(src, src.with_name(src.name + ".orig"))

    file_sha256 = sha256_file(dest)
    with tempfile.TemporaryDirectory(prefix="wsh-dg-") as tmp_dir:
        tmp = Path(tmp_dir)
        dg_cmd = [st_bin, "sign", "/dg", str(tmp), "/fd", config.digest_algorithm]
        if config.remote_cert_path:
            dg_cmd.extend(["/f", config.remote_cert_path])
        elif config.thumbprint:
            dg_cmd.extend(["/sha1", config.thumbprint])
        else:
            cert_bytes = remote_fetch_cert(base_url, token, timeout=config.remote_timeout)
            cert_file = tmp / "remote_cert.cer"
            cert_file.write_bytes(cert_bytes)
            dg_cmd.extend(["/f", str(cert_file)])
        dg_cmd.append(str(dest))

        dg_proc = subprocess.run(
            dg_cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        if dg_proc.returncode != 0:
            return {
                "file": str(src),
                "files": [str(src)],
                "backend": "remote",
                "mode": "digest",
                "command": dg_cmd,
                "returncode": dg_proc.returncode,
                "stdout": dg_proc.stdout,
                "stderr": dg_proc.stderr,
                "dry_run": False,
            }

        dig_path = tmp / f"{dest.name}.dig"
        if not dig_path.is_file():
            raise RuntimeError(f"signtool /dg did not produce {dig_path}")

        req_payload = json.dumps(
            {
                "digest_b64": base64.b64encode(dig_path.read_bytes()).decode("ascii"),
                "algorithm": config.digest_algorithm,
                "filename": src.name,
                "file_sha256": file_sha256,
            }
        ).encode("utf-8")

        _, _, resp_body = _http_request(
            f"{base_url}/v1/sign-digest",
            method="POST",
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
            },
            data=req_payload,
            timeout=config.remote_timeout,
        )
        resp_data = json.loads(resp_body.decode("utf-8"))
        sig_b64 = resp_data.get("signature_b64")
        if not isinstance(sig_b64, str) or not sig_b64:
            raise RuntimeError("remote server response missing signature_b64")

        (tmp / f"{dest.name}.dig.signed").write_bytes(base64.b64decode(sig_b64))
        di_cmd = [st_bin, "sign", "/di", str(tmp), str(dest)]
        di_proc = subprocess.run(
            di_cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        return {
            "file": str(src),
            "files": [str(src)],
            "backend": "remote",
            "mode": "digest",
            "command": di_cmd,
            "returncode": di_proc.returncode,
            "stdout": di_proc.stdout,
            "stderr": di_proc.stderr,
            "dry_run": False,
        }


def remote_sign_full_file(
    file_path: str | Path,
    config: SignConfig,
    *,
    token: str,
    output_dir: str | Path | None = None,
    backup: bool = False,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Upload ``file_path`` to ``POST /v1/sign-file`` and write the signed response."""
    src = Path(file_path)
    base_url = (config.remote_url or "").rstrip("/")
    if not base_url:
        raise ValueError("remote_url is required for --backend remote")

    dest = (Path(output_dir) / src.name) if output_dir else src
    endpoint = f"{base_url}/v1/sign-file"
    if dry_run:
        return {
            "file": str(src),
            "files": [str(src)],
            "backend": "remote",
            "mode": "file",
            "command": ["POST", endpoint, str(src)],
            "returncode": 0,
            "stdout": f"dry-run: POST {endpoint} -> {dest}",
            "stderr": "",
            "dry_run": True,
        }

    body = src.read_bytes()
    file_sha256 = sha256_file(src)
    status, headers, resp_bytes = _http_request(
        endpoint,
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/octet-stream",
            "X-Filename": urllib.parse.quote(src.name),
            "X-Digest-Algorithm": config.digest_algorithm,
            "X-File-SHA256": file_sha256,
        },
        data=body,
        timeout=config.remote_timeout,
    )
    if status != 200:
        raise RuntimeError(f"unexpected HTTP status {status}")

    if not output_dir and backup:
        _atomic_copy(src, src.with_name(src.name + ".orig"))

    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        dir=str(dest.parent),
        prefix=f".{dest.name}.",
        suffix=".tmp",
        delete=False,
    ) as tmp:
        tmp.write(resp_bytes)
        tmp_path = Path(tmp.name)

    try:
        expected_signed_sha = (headers.get("x-signed-sha256") or "").strip().lower()
        if expected_signed_sha and sha256_file(tmp_path).lower() != expected_signed_sha:
            raise RuntimeError("downloaded signed file SHA-256 mismatch")
        _replace_with_retry(tmp_path, dest)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise

    cache_hit = headers.get("x-cache-hit", "false")
    return {
        "file": str(src),
        "files": [str(src)],
        "backend": "remote",
        "mode": "file",
        "command": ["POST", endpoint, str(src)],
        "returncode": 0,
        "stdout": f"remote signed ({dest.name}, server_cache_hit={cache_hit})",
        "stderr": "",
        "dry_run": False,
    }


def _resolve_remote_mode(config: SignConfig) -> str:
    mode = (config.remote_mode or "auto").strip().lower()
    if mode in ("digest", "file"):
        return mode
    if sys.platform == "win32":
        from .signer import find_signtool

        if find_signtool(config.signtool_path) is not None and config.remote_url:
            try:
                info = remote_health(config.remote_url, timeout=min(config.remote_timeout, 10.0))
                if "digest" in info.get("modes", []):
                    return "digest"
            except Exception:  # noqa: BLE001
                pass
    return "file"


def remote_sign_file(
    file_path: str | Path,
    config: SignConfig,
    *,
    output_dir: str | Path | None = None,
    backup: bool = False,
    dry_run: bool = False,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Sign ``file_path`` via remote server with mode selection and retries."""
    if not (config.remote_url or "").strip():
        raise ValueError(
            "WIN_SIGN_REMOTE_URL / --remote-url is required when using --backend remote"
        )
    token = "" if dry_run else resolve_client_token(env)
    mode = (config.remote_mode or "auto").strip().lower()
    if dry_run and mode == "auto":
        mode = "file"
    elif mode == "auto":
        mode = _resolve_remote_mode(config)

    attempts = 0
    total_attempts = 1 if dry_run else (1 + max(0, config.retries))
    last_exc: Exception | None = None
    for attempt in range(total_attempts):
        attempts += 1
        try:
            if mode == "digest":
                res = remote_sign_digest_file(
                    file_path,
                    config,
                    token=token,
                    output_dir=output_dir,
                    backup=backup,
                    dry_run=dry_run,
                )
            else:
                res = remote_sign_full_file(
                    file_path,
                    config,
                    token=token,
                    output_dir=output_dir,
                    backup=backup,
                    dry_run=dry_run,
                )
            if attempts > 1:
                res["attempts"] = attempts
            return res
        except (urllib.error.URLError, OSError, TimeoutError, RuntimeError) as exc:
            last_exc = exc
            if attempt + 1 < total_attempts and config.retry_delay > 0:
                time.sleep(config.retry_delay * (2**attempt))

    assert last_exc is not None
    return {
        "file": str(file_path),
        "files": [str(file_path)],
        "backend": "remote",
        "mode": mode,
        "command": ["POST", (config.remote_url or "").rstrip("/")],
        "returncode": 1,
        "stdout": "",
        "stderr": str(last_exc),
        "dry_run": dry_run,
        "attempts": attempts,
    }
