"""Command-line interface for win-sign-helper."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any, Sequence

from . import __version__, context_menu
from .cache import SignCache, VALID_CACHE_MODES
from .checksum import verify_sha256sums, write_sha256sums
from .config import (
    DEFAULT_CONFIG_PATH,
    VALID_BACKENDS,
    VALID_DIGEST_ALGORITHMS,
    VALID_REMOTE_MODES,
    load_config,
)
from .gpg_sign import find_gpg, gpg_detach_sign, gpg_verify
from .remote import DEFAULT_MAX_UPLOAD_MB, DEFAULT_REMOTE_HOST, DEFAULT_REMOTE_PORT, serve
from .signer import discover_files, find_signtool, find_ssign, sign_files, verify_file

__all__ = ["build_parser", "main"]

DEFAULT_CHECKSUMS_OUT = "SHA256SUMS.txt"


def _configure_streams() -> None:
    """Force UTF-8 on stdout/stderr where the stream supports it."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(encoding="utf-8", errors="replace")
        except (ValueError, OSError):
            continue


def _print_json(payload: dict[str, Any]) -> None:
    print(json.dumps(payload, indent=2, ensure_ascii=False))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="win-sign-helper",
        description="Windows Authenticode and GPG release signing helper.",
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # -- sign ----------------------------------------------------------
    sign = subparsers.add_parser("sign", help="Sign files or directories with Authenticode")
    sign.add_argument("files", nargs="+", help="Files or directories to sign")
    sign.add_argument("-r", "--recursive", action="store_true", help="Recursively scan directories")
    sign.add_argument("--extensions", default=None, help="Comma-separated extensions when scanning directories")
    sign.add_argument("--exclude", action="append", default=[], help="Glob pattern(s) to exclude")
    sign.add_argument("--skip-signed", action="store_true", help="Skip files with an existing valid signature")
    sign.add_argument("--backend", choices=VALID_BACKENDS, default=None)
    sign.add_argument("--thumbprint", default=None, help="Certificate SHA-1 thumbprint")
    sign.add_argument("--timestamp-url", default=None, help="RFC 3161 timestamp server")
    sign.add_argument(
        "--fallback-timestamp-url",
        action="append",
        default=None,
        help="Fallback RFC 3161 timestamp server (repeatable)",
    )
    sign.add_argument("--retries", type=int, default=None, help="Retry attempts on signing failure")
    sign.add_argument("--retry-delay", type=float, default=None, help="Base retry backoff in seconds")
    sign.add_argument("--digest", choices=VALID_DIGEST_ALGORITHMS, default=None)
    sign.add_argument("--output-dir", default=None)
    sign.add_argument("--backup", action="store_true")
    sign.add_argument("--verify", action="store_true", help="Verify after signing")
    sign.add_argument("--checksums", action="store_true", help="Write a SHA256SUMS manifest")
    sign.add_argument("--checksums-out", default=DEFAULT_CHECKSUMS_OUT)
    sign.add_argument("--gpg-sign", action="store_true", help="Create detached GPG signatures")
    sign.add_argument("--gpg-key", default=None)
    sign.add_argument("--cache-dir", default=None, help="Directory for signing hash cache")
    sign.add_argument("--cache-mode", choices=VALID_CACHE_MODES, default=None)
    sign.add_argument("--no-cache", action="store_true", help="Disable signing hash cache for this run")
    sign.add_argument("--remote-url", default=None, help="Remote signing server base URL")
    sign.add_argument("--remote-mode", choices=VALID_REMOTE_MODES, default=None, help="Remote signing mode")
    sign.add_argument("--remote-timeout", type=float, default=None, help="Remote request timeout in seconds")
    sign.add_argument("--remote-cert", default=None, help="Local public .cer file for remote digest mode")
    sign.add_argument("--dry-run", action="store_true", help="Build commands without running them")
    sign.add_argument("--json", action="store_true", dest="as_json")

    # -- verify --------------------------------------------------------
    verify = subparsers.add_parser("verify", help="Verify signatures and manifests")
    verify.add_argument("files", nargs="*", help="Files to verify with Authenticode")
    verify.add_argument("--checksums", default=None, metavar="PATH", help="SHA256SUMS.txt to check")
    verify.add_argument("--gpg-sig", default=None, metavar="PATH", help="Detached signature to check")
    verify.add_argument("--json", action="store_true", dest="as_json")

    # -- bundle --------------------------------------------------------
    bundle = subparsers.add_parser("bundle", help="Write SHA256SUMS.txt for a release")
    bundle.add_argument("files", nargs="+")
    bundle.add_argument("--out", default=DEFAULT_CHECKSUMS_OUT)
    bundle.add_argument("--gpg-sign", action="store_true")
    bundle.add_argument("--gpg-key", default=None)
    bundle.add_argument("--json", action="store_true", dest="as_json")

    # -- doctor --------------------------------------------------------
    doctor = subparsers.add_parser("doctor", help="Report detected tooling and configuration")
    doctor.add_argument("--json", action="store_true", dest="as_json")

    # -- gui -----------------------------------------------------------
    gui = subparsers.add_parser("gui", help="Open the Tk front-end")
    gui.add_argument("files", nargs="*", help="Files to pre-load into the list")

    # -- context-menu --------------------------------------------------
    menu = subparsers.add_parser("context-menu", help="Manage the Explorer context menu")
    menu_actions = menu.add_subparsers(dest="action", required=True)
    menu_install = menu_actions.add_parser("install", help="Register the context menu")
    menu_install.add_argument("--thumbprint", default=None)
    menu_install.add_argument("--dry-run", action="store_true")
    menu_install.add_argument("--json", action="store_true", dest="as_json")
    menu_uninstall = menu_actions.add_parser("uninstall", help="Remove the context menu")
    menu_uninstall.add_argument("--dry-run", action="store_true")
    menu_uninstall.add_argument("--json", action="store_true", dest="as_json")

    # -- cache ---------------------------------------------------------
    cache_cmd = subparsers.add_parser("cache", help="Inspect or maintain the signing hash cache")
    cache_actions = cache_cmd.add_subparsers(dest="action", required=True)

    cache_stats = cache_actions.add_parser("stats", help="Show cache statistics")
    cache_stats.add_argument("--cache-dir", default=None)
    cache_stats.add_argument("--json", action="store_true", dest="as_json")

    cache_prune = cache_actions.add_parser("prune", help="Evict oldest cached blobs above size limit")
    cache_prune.add_argument("--cache-dir", default=None)
    cache_prune.add_argument("--max-mb", type=float, required=True, help="Maximum blob storage in MiB")
    cache_prune.add_argument("--json", action="store_true", dest="as_json")

    cache_clear = cache_actions.add_parser("clear", help="Remove all cached blobs and index entries")
    cache_clear.add_argument("--cache-dir", default=None)
    cache_clear.add_argument("--json", action="store_true", dest="as_json")

    # -- serve ---------------------------------------------------------
    srv = subparsers.add_parser("serve", help="Run remote Authenticode signing HTTP server")
    srv.add_argument("--host", default=DEFAULT_REMOTE_HOST, help="Bind host (default: 127.0.0.1)")
    srv.add_argument("--port", type=int, default=DEFAULT_REMOTE_PORT, help="Bind port (default: 8787)")
    srv.add_argument("--backend", choices=("auto", "signtool", "ssign"), default=None)
    srv.add_argument("--thumbprint", default=None, help="Certificate SHA-1 thumbprint")
    srv.add_argument("--timestamp-url", default=None, help="RFC 3161 timestamp server")
    srv.add_argument(
        "--fallback-timestamp-url",
        action="append",
        default=None,
        help="Fallback RFC 3161 timestamp server (repeatable)",
    )
    srv.add_argument("--retries", type=int, default=None, help="Retry attempts on signing failure")
    srv.add_argument("--retry-delay", type=float, default=None, help="Base retry backoff in seconds")
    srv.add_argument("--digest", choices=VALID_DIGEST_ALGORITHMS, default=None)
    srv.add_argument("--cache-dir", default=None, help="Server-side signing hash cache directory")
    srv.add_argument("--cache-mode", choices=VALID_CACHE_MODES, default=None)
    srv.add_argument("--public-cert", default=None, help="Public .cer certificate served at /v1/cert")
    srv.add_argument(
        "--max-mb",
        type=float,
        default=DEFAULT_MAX_UPLOAD_MB,
        help="Maximum upload size in MiB for /v1/sign-file",
    )
    srv.add_argument("--extensions", default=None, help="Comma-separated allowed file extensions")
    srv.add_argument("--audit-log", default=None, help="JSONL audit log file path")
    srv.add_argument(
        "--allow-no-auth",
        action="store_true",
        help="Allow unauthenticated requests (loopback hosts only)",
    )

    return parser


def _apply_overrides(config: Any, args: argparse.Namespace) -> None:
    if getattr(args, "backend", None) is not None:
        config.backend = args.backend
    if getattr(args, "thumbprint", None) is not None:
        config.thumbprint = args.thumbprint
    if getattr(args, "timestamp_url", None) is not None:
        config.timestamp_url = args.timestamp_url
    if getattr(args, "digest", None) is not None:
        config.digest_algorithm = args.digest
    if getattr(args, "gpg_key", None) is not None:
        config.gpg_key = args.gpg_key
    if getattr(args, "cache_dir", None) is not None:
        config.cache_dir = args.cache_dir
    if getattr(args, "cache_mode", None) is not None:
        config.cache_mode = args.cache_mode
    if getattr(args, "fallback_timestamp_url", None) is not None:
        config.fallback_timestamp_urls = tuple(
            u.strip() for u in args.fallback_timestamp_url if u and u.strip()
        )
    if getattr(args, "retries", None) is not None:
        if args.retries < 0:
            raise ValueError("--retries must be >= 0")
        config.retries = args.retries
    if getattr(args, "retry_delay", None) is not None:
        if args.retry_delay < 0:
            raise ValueError("--retry-delay must be >= 0")
        config.retry_delay = args.retry_delay
    if getattr(args, "remote_url", None) is not None:
        config.remote_url = args.remote_url.strip().rstrip("/") or None
    if getattr(args, "remote_mode", None) is not None:
        config.remote_mode = args.remote_mode
    if getattr(args, "remote_timeout", None) is not None:
        if args.remote_timeout <= 0:
            raise ValueError("--remote-timeout must be > 0")
        config.remote_timeout = args.remote_timeout
    if getattr(args, "remote_cert", None) is not None:
        config.remote_cert_path = args.remote_cert.strip() or None


def _cmd_sign(args: argparse.Namespace) -> int:
    config = load_config()
    _apply_overrides(config, args)

    ext_list = (
        [e.strip() for e in args.extensions.split(",") if e.strip()]
        if args.extensions
        else None
    )
    files = discover_files(
        args.files,
        recursive=args.recursive,
        extensions=ext_list,
        exclude=args.exclude,
    )
    if not files:
        raise ValueError("no signable files matched the given inputs")

    summary: dict[str, Any] = {
        "command": "sign",
        "files": files,
        "backend": config.backend,
        "dry_run": bool(args.dry_run),
        "results": [],
        "verify": [],
        "checksums": None,
        "gpg": [],
        "errors": [],
        "ok": True,
    }

    results = sign_files(
        files,
        config,
        output_dir=args.output_dir,
        backup=args.backup,
        dry_run=args.dry_run,
        use_cache=not args.no_cache,
        skip_signed=args.skip_signed,
    )
    summary["results"] = results

    for res in results:
        if res["returncode"] != 0:
            summary["ok"] = False
            summary["errors"].append(
                f"signing failed for {res['file'] or ', '.join(res['files'])}: "
                f"exit {res['returncode']}"
            )

    effective_files = list(files)
    if args.output_dir and not args.dry_run:
        out_dir = Path(args.output_dir)
        output_mapped: set[str] = set()
        for res in results:
            if res.get("backend") in ("ssign", "remote", "cache", "skip") and res.get("returncode") == 0:
                for path in res.get("files", []):
                    output_mapped.add(str(path))
        effective_files = [
            str(out_dir / Path(path).name) if path in output_mapped else path
            for path in files
        ]

    if args.verify and not args.dry_run:
        for path in effective_files:
            try:
                ver = verify_file(path, config.signtool_path)
            except Exception as exc:  # noqa: BLE001 - reported, not raised
                summary["ok"] = False
                summary["errors"].append(f"verify failed for {path}: {exc}")
                continue
            summary["verify"].append(ver)
            if not ver.get("ok"):
                summary["ok"] = False
                summary["errors"].append(f"signature verification failed for {path}")

    if args.checksums and not args.dry_run:
        try:
            manifest = write_sha256sums(effective_files, args.checksums_out)
        except OSError as exc:
            summary["ok"] = False
            summary["errors"].append(f"checksum generation failed: {exc}")
        else:
            summary["checksums"] = {"path": str(manifest)}

    if args.gpg_sign and not args.dry_run:
        targets = [args.checksums_out] if args.checksums else effective_files
        for target in targets:
            try:
                sig = gpg_detach_sign(target, key_id=config.gpg_key, gpg_path=config.gpg_path)
            except Exception as exc:  # noqa: BLE001 - reported, not raised
                summary["ok"] = False
                summary["errors"].append(f"gpg signing failed for {target}: {exc}")
                continue
            summary["gpg"].append({"file": str(target), "signature": str(sig)})

    if args.as_json:
        _print_json(summary)
    else:
        for res in results:
            label = res["file"] or ", ".join(res["files"])
            if res.get("cached"):
                print(f"[cache:{res['cached']}] {label}: skipped (hit)")
            elif res.get("skipped"):
                print(f"[skip:{res['skipped']}] {label}: skipped (valid signature)")
            else:
                print(f"[{res['backend']}] {label}: exit {res['returncode']}")
            if res.get("stdout"):
                print(res["stdout"])
            if res.get("stderr"):
                print(res["stderr"], file=sys.stderr)
        for ver in summary["verify"]:
            print(f"verify {ver['file']}: {'ok' if ver.get('ok') else 'FAILED'}")
        if summary["checksums"]:
            print(f"wrote {summary['checksums']['path']}")
        for entry in summary["gpg"]:
            print(f"wrote {entry['signature']}")
        for message in summary["errors"]:
            print(f"error: {message}", file=sys.stderr)

    return 0 if summary["ok"] else 1


def _cmd_verify(args: argparse.Namespace) -> int:
    if not args.files and not args.checksums and not args.gpg_sig:
        print("error: nothing to verify", file=sys.stderr)
        return 1

    config = load_config()
    summary: dict[str, Any] = {
        "command": "verify",
        "files": [str(f) for f in args.files],
        "signatures": [],
        "checksums": None,
        "gpg": None,
        "ok": True,
    }

    for path in args.files:
        try:
            res = verify_file(path, config.signtool_path)
        except Exception as exc:  # noqa: BLE001
            summary["ok"] = False
            summary["signatures"].append({"file": str(path), "ok": False, "error": str(exc)})
            continue
        summary["signatures"].append(res)
        if not res.get("ok"):
            summary["ok"] = False

    if args.checksums:
        try:
            all_ok, entries = verify_sha256sums(args.checksums)
        except OSError as exc:
            summary["ok"] = False
            summary["checksums"] = {"path": str(args.checksums), "ok": False, "error": str(exc)}
        else:
            summary["ok"] = summary["ok"] and all_ok
            summary["checksums"] = {
                "path": str(args.checksums),
                "ok": all_ok,
                "entries": entries,
            }

    if args.gpg_sig:
        try:
            res = gpg_verify(args.gpg_sig, gpg_path=config.gpg_path)
        except Exception as exc:  # noqa: BLE001
            summary["ok"] = False
            summary["gpg"] = {"signature": str(args.gpg_sig), "ok": False, "error": str(exc)}
        else:
            summary["gpg"] = {"signature": str(args.gpg_sig), **res}
            if not res.get("ok"):
                summary["ok"] = False

    if args.as_json:
        _print_json(summary)
    else:
        for res in summary["signatures"]:
            print(f"verify {res['file']}: {'ok' if res.get('ok') else 'FAILED'}")
        if summary["checksums"]:
            print(
                f"checksums {summary['checksums']['path']}: "
                f"{'ok' if summary['checksums'].get('ok') else 'FAILED'}"
            )
        if summary["gpg"]:
            print(
                f"gpg {summary['gpg']['signature']}: "
                f"{'ok' if summary['gpg'].get('ok') else 'FAILED'}"
            )

    return 0 if summary["ok"] else 1


def _cmd_bundle(args: argparse.Namespace) -> int:
    config = load_config()
    if args.gpg_key is not None:
        config.gpg_key = args.gpg_key

    files = [str(f) for f in args.files]
    summary: dict[str, Any] = {
        "command": "bundle",
        "files": files,
        "manifest": None,
        "signature": None,
        "errors": [],
        "ok": True,
    }

    try:
        manifest = write_sha256sums(files, args.out)
    except OSError as exc:
        summary["ok"] = False
        summary["errors"].append(f"checksum generation failed: {exc}")
        if args.as_json:
            _print_json(summary)
        else:
            for message in summary["errors"]:
                print(f"error: {message}", file=sys.stderr)
        return 1

    summary["manifest"] = str(manifest)

    if args.gpg_sign:
        try:
            sig = gpg_detach_sign(manifest, key_id=config.gpg_key, gpg_path=config.gpg_path)
        except Exception as exc:  # noqa: BLE001
            summary["ok"] = False
            summary["errors"].append(f"gpg signing failed: {exc}")
        else:
            summary["signature"] = str(sig)

    if args.as_json:
        _print_json(summary)
    else:
        print(f"wrote {summary['manifest']}")
        if summary["signature"]:
            print(f"wrote {summary['signature']}")
        for message in summary["errors"]:
            print(f"error: {message}", file=sys.stderr)

    return 0 if summary["ok"] else 1


def _cmd_doctor(args: argparse.Namespace) -> int:
    config = load_config()
    report: dict[str, Any] = {
        "command": "doctor",
        "platform": sys.platform,
        "python": sys.version.split()[0],
        "tools": {
            "signtool": find_signtool(config.signtool_path),
            "ssign": find_ssign(config.ssign_path),
            "gpg": find_gpg(config.gpg_path),
            "osslsigncode": shutil.which("osslsigncode"),
        },
        "config": {
            "path": str(DEFAULT_CONFIG_PATH),
            "exists": DEFAULT_CONFIG_PATH.exists(),
            "backend": config.backend,
            "timestamp_url": config.timestamp_url,
            "digest_algorithm": config.digest_algorithm,
            "thumbprint_set": bool(config.thumbprint),
            "cache_dir": config.cache_dir,
            "cache_mode": config.cache_mode,
            "remote_url": config.remote_url,
            "remote_mode": config.remote_mode,
        },
        "credentials": {
            "CERTUM_EMAIL_set": bool(os.environ.get("CERTUM_EMAIL", "").strip()),
            "CERTUM_OTP_set": bool(os.environ.get("CERTUM_OTP", "").strip()),
            "CERTUM_TOKEN_set": bool(os.environ.get("CERTUM_TOKEN", "").strip()),
            "WIN_SIGN_REMOTE_TOKEN_set": bool(os.environ.get("WIN_SIGN_REMOTE_TOKEN", "").strip()),
        },
    }

    if args.as_json:
        _print_json(report)
    else:
        print(f"platform: {report['platform']}")
        print(f"python: {report['python']}")
        for name, path in report["tools"].items():
            print(f"{name}: {path or 'not found'}")
        print(f"config: {report['config']['path']} (exists: {report['config']['exists']})")
        print(
            f"cache_dir: {report['config']['cache_dir'] or 'disabled'} "
            f"(mode: {report['config']['cache_mode']})"
        )
        for name, present in report["credentials"].items():
            print(f"{name}: {present}")

    return 0


def _cmd_gui(args: argparse.Namespace) -> int:
    from .gui import launch_gui

    return launch_gui(args.files)


def _cmd_context_menu(args: argparse.Namespace) -> int:
    if args.action == "install":
        result = context_menu.install_context_menu(
            thumbprint=args.thumbprint,
            dry_run=args.dry_run,
        )
    else:
        result = context_menu.uninstall_context_menu(dry_run=args.dry_run)

    if args.as_json:
        _print_json(result)
    else:
        for key in ("key", "command_key", "label", "command"):
            if key in result:
                print(f"{key}: {result[key]}")
        if args.action == "install":
            print(f"installed: {result['installed']} (dry_run: {result['dry_run']})")
        else:
            print(f"uninstalled: {result['uninstalled']} (dry_run: {result['dry_run']})")

    return 0


def _cmd_cache(args: argparse.Namespace) -> int:
    config = load_config()
    if getattr(args, "cache_dir", None) is not None:
        config.cache_dir = args.cache_dir
    if not config.cache_dir:
        raise ValueError("cache directory not configured; pass --cache-dir or set WIN_SIGN_CACHE_DIR")

    cache = SignCache(config.cache_dir, mode=config.cache_mode)
    if args.action == "stats":
        result = cache.stats()
    elif args.action == "prune":
        if args.max_mb < 0:
            raise ValueError("--max-mb must be >= 0")
        result = cache.prune(int(args.max_mb * 1024 * 1024))
    else:
        result = cache.clear()

    payload = {"command": "cache", "action": args.action, **result}
    if args.as_json:
        _print_json(payload)
    else:
        for key, value in result.items():
            print(f"{key}: {value}")
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    config = load_config()
    if config.backend == "remote" and args.backend is None:
        config.backend = "auto"
    _apply_overrides(config, args)
    ext_list = (
        [e.strip() for e in args.extensions.split(",") if e.strip()]
        if args.extensions
        else None
    )
    serve(
        config,
        host=args.host,
        port=args.port,
        allow_no_auth=args.allow_no_auth,
        public_cert_path=args.public_cert,
        max_upload_mb=args.max_mb,
        allowed_extensions=ext_list,
        audit_log_path=args.audit_log,
    )
    return 0


_HANDLERS = {
    "sign": _cmd_sign,
    "verify": _cmd_verify,
    "bundle": _cmd_bundle,
    "doctor": _cmd_doctor,
    "gui": _cmd_gui,
    "context-menu": _cmd_context_menu,
    "cache": _cmd_cache,
    "serve": _cmd_serve,
}


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point; returns a process exit code."""
    _configure_streams()
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    handler = _HANDLERS.get(args.command)
    if handler is None:  # pragma: no cover - argparse enforces the choices
        parser.error(f"unknown command: {args.command}")
        return 2

    try:
        return handler(args)
    except (FileNotFoundError, ValueError, RuntimeError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
