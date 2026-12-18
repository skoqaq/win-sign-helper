"""Tests for remote HTTP signing server and client (digest & full-file modes)."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from win_sign_helper import cli
from win_sign_helper.config import SignConfig, load_config
from win_sign_helper.remote import (
    create_server,
    remote_fetch_cert,
    remote_health,
    remote_sign_digest_file,
    remote_sign_file,
    resolve_client_token,
    resolve_remote_tokens,
    verify_bearer_token,
)
from win_sign_helper.signer import resolve_backend, sign_files


class RemoteConfigAndAuthTests(unittest.TestCase):
    def test_config_ignores_forbidden_remote_tokens_and_validates_fields(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "cfg.json"
            cfg_path.write_text(
                json.dumps(
                    {
                        "backend": "remote",
                        "remote_url": "https://sign.example.com/",
                        "remote_mode": "DIGEST",
                        "remote_timeout": "45",
                        "WIN_SIGN_REMOTE_TOKEN": "should-be-ignored",
                        "WIN_SIGN_REMOTE_TOKENS": "also-ignored",
                    }
                ),
                encoding="utf-8",
            )
            with mock.patch.dict(os.environ, {}, clear=True):
                cfg = load_config(cfg_path)
            self.assertEqual(cfg.backend, "remote")
            self.assertEqual(cfg.remote_url, "https://sign.example.com")
            self.assertEqual(cfg.remote_mode, "digest")
            self.assertEqual(cfg.remote_timeout, 45.0)

    def test_config_rejects_invalid_remote_mode_and_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "bad.json"
            cfg_path.write_text(json.dumps({"remote_mode": "ssh"}), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_config(cfg_path)

            cfg_path.write_text(json.dumps({"remote_timeout": 0}), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_config(cfg_path)

    def test_token_resolution_and_bearer_verification(self) -> None:
        env = {
            "WIN_SIGN_REMOTE_TOKENS": "alpha, beta ,alpha",
            "WIN_SIGN_REMOTE_TOKEN": "gamma",
        }
        tokens = resolve_remote_tokens(env)
        self.assertEqual(tokens, ("alpha", "beta", "gamma"))
        self.assertEqual(resolve_client_token(env), "gamma")
        self.assertTrue(verify_bearer_token("Bearer beta", tokens))
        self.assertTrue(verify_bearer_token("bearer gamma", tokens))
        self.assertFalse(verify_bearer_token("Bearer wrong", tokens))
        self.assertFalse(verify_bearer_token("Basic alpha", tokens))
        self.assertFalse(verify_bearer_token(None, tokens))

        with self.assertRaises(ValueError):
            resolve_client_token({})

    def test_server_auth_guards(self) -> None:
        cfg = SignConfig(backend="ssign")
        with self.assertRaises(ValueError):
            create_server(cfg, host="127.0.0.1", port=0, env={})
        with self.assertRaises(ValueError):
            create_server(cfg, host="0.0.0.0", port=0, allow_no_auth=True, env={})

    def test_resolve_backend_remote(self) -> None:
        self.assertEqual(resolve_backend("remote"), "remote")


class RemoteLoopbackServerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmp.name)
        self.audit_path = self.tmp_path / "audit.jsonl"
        self.cert_path = self.tmp_path / "public.cer"
        self.cert_path.write_bytes(b"FAKE-DER-CERT")
        self.cache_dir = self.tmp_path / "server-cache"
        self.token = "secret-test-token-123"

        def fake_file_signer(src_path: Path, alg: str, cfg: SignConfig, cache) -> tuple[bytes, bool]:
            raw = src_path.read_bytes()
            return raw + b"|SIGNED:" + alg.encode("ascii"), False

        def fake_digest_signer(digest_bytes: bytes, alg: str, cfg: SignConfig) -> tuple[bytes, str]:
            return b"DIGSIG:" + hashlib.sha256(digest_bytes).digest(), cfg.timestamp_url

        self.server = create_server(
            SignConfig(backend="ssign", cache_dir=str(self.cache_dir)),
            host="127.0.0.1",
            port=0,
            tokens=(self.token,),
            public_cert_path=self.cert_path,
            max_upload_mb=0.05,
            audit_log_path=self.audit_path,
            file_signer=fake_file_signer,
            digest_signer=fake_digest_signer,
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{port}"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.tmp.cleanup()

    def test_health_and_cert_endpoints(self) -> None:
        health = remote_health(self.base_url)
        self.assertTrue(health["ok"])
        self.assertTrue(health["has_public_cert"])
        self.assertIn("file", health["modes"])
        self.assertIn("digest", health["modes"])

        cert = remote_fetch_cert(self.base_url, self.token)
        self.assertEqual(cert, b"FAKE-DER-CERT")

        with self.assertRaises(RuntimeError) as ctx:
            remote_fetch_cert(self.base_url, "wrong-token")
        self.assertIn("401", str(ctx.exception))

    def test_sign_file_happy_path_backup_output_dir_and_cache(self) -> None:
        sample = self.tmp_path / "app.exe"
        sample.write_bytes(b"MZ-TEST-BINARY")
        out_dir = self.tmp_path / "signed-out"
        client_cache = self.tmp_path / "client-cache"

        cfg = SignConfig(
            backend="remote",
            remote_url=self.base_url,
            remote_mode="file",
            digest_algorithm="sha256",
            cache_dir=str(client_cache),
            cache_mode="full",
        )
        env = {"WIN_SIGN_REMOTE_TOKEN": self.token}

        results = sign_files([str(sample)], cfg, output_dir=out_dir, env=env)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["backend"], "remote")
        self.assertEqual(results[0]["returncode"], 0)
        signed_copy = out_dir / "app.exe"
        self.assertEqual(signed_copy.read_bytes(), b"MZ-TEST-BINARY|SIGNED:sha256")
        self.assertEqual(sample.read_bytes(), b"MZ-TEST-BINARY")

        # Second run hits local client SignCache without contacting server.
        out_dir2 = self.tmp_path / "signed-out-2"
        with mock.patch("win_sign_helper.remote._http_request") as http_mock:
            results2 = sign_files([str(sample)], cfg, output_dir=out_dir2, env=env)
        http_mock.assert_not_called()
        self.assertEqual(results2[0]["backend"], "cache")
        self.assertEqual((out_dir2 / "app.exe").read_bytes(), b"MZ-TEST-BINARY|SIGNED:sha256")

        # In-place signing with backup=True preserves <file>.orig
        cfg_nocache = SignConfig(
            backend="remote",
            remote_url=self.base_url,
            remote_mode="file",
        )
        res_inplace = remote_sign_file(sample, cfg_nocache, backup=True, env=env)
        self.assertEqual(res_inplace["returncode"], 0)
        self.assertEqual((self.tmp_path / "app.exe.orig").read_bytes(), b"MZ-TEST-BINARY")
        self.assertEqual(sample.read_bytes(), b"MZ-TEST-BINARY|SIGNED:sha256")

        # Verify audit log recorded entries without leaking the token
        audit_text = self.audit_path.read_text(encoding="utf-8")
        self.assertNotIn(self.token, audit_text)
        lines = [json.loads(line) for line in audit_text.splitlines() if line.strip()]
        self.assertEqual(len(lines), 2)
        self.assertTrue(all(entry["ok"] for entry in lines))
        self.assertEqual(lines[0]["filename"], "app.exe")

    def test_sign_file_security_validations(self) -> None:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        # 1. Disallowed extension -> 415
        req = urllib.request.Request(
            f"{self.base_url}/v1/sign-file",
            data=b"hello",
            headers={
                "Authorization": f"Bearer {self.token}",
                "X-Filename": "../../evil.sh",
            },
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            opener.open(req, timeout=5)
        self.assertEqual(ctx.exception.code, 415)

        # 2. Oversized upload -> 413
        req_big = urllib.request.Request(
            f"{self.base_url}/v1/sign-file",
            data=b"A" * (60 * 1024),
            headers={
                "Authorization": f"Bearer {self.token}",
                "X-Filename": "big.exe",
            },
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx_big:
            opener.open(req_big, timeout=5)
        self.assertEqual(ctx_big.exception.code, 413)

        # 3. SHA-256 mismatch -> 400
        req_bad_sha = urllib.request.Request(
            f"{self.base_url}/v1/sign-file",
            data=b"MZ",
            headers={
                "Authorization": f"Bearer {self.token}",
                "X-Filename": "ok.exe",
                "X-File-SHA256": "0" * 64,
            },
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx_sha:
            opener.open(req_bad_sha, timeout=5)
        self.assertEqual(ctx_sha.exception.code, 400)

    def test_sign_digest_endpoint_and_client_flow(self) -> None:
        sample = self.tmp_path / "installer.exe"
        sample.write_bytes(b"MZ-BIG-INSTALLER")
        cfg = SignConfig(
            backend="remote",
            remote_url=self.base_url,
            remote_mode="digest",
            digest_algorithm="sha256",
        )

        seen_cmds: list[list[str]] = []

        def fake_subprocess_run(cmd, **kwargs):
            seen_cmds.append(list(cmd))
            if "/dg" in cmd:
                tmp_dir = Path(cmd[cmd.index("/dg") + 1])
                target = Path(cmd[-1])
                (tmp_dir / f"{target.name}.dig").write_bytes(b"RAW-PE-DIGEST")
                return mock.Mock(returncode=0, stdout="dg ok", stderr="")
            if "/di" in cmd:
                tmp_dir = Path(cmd[cmd.index("/di") + 1])
                target = Path(cmd[-1])
                signed_dig = (tmp_dir / f"{target.name}.dig.signed").read_bytes()
                self.assertTrue(signed_dig.startswith(b"DIGSIG:"))
                return mock.Mock(returncode=0, stdout="di ok", stderr="")
            raise AssertionError(f"unexpected command: {cmd}")

        with mock.patch("win_sign_helper.remote.subprocess.run", side_effect=fake_subprocess_run):
            res = remote_sign_digest_file(
                sample,
                cfg,
                token=self.token,
                signtool="signtool.exe",
            )

        self.assertEqual(res["returncode"], 0)
        self.assertEqual(res["mode"], "digest")
        self.assertEqual(len(seen_cmds), 2)
        self.assertIn("/dg", seen_cmds[0])
        self.assertIn("/f", seen_cmds[0])
        self.assertIn("/di", seen_cmds[1])

        audit_entries = [
            json.loads(line)
            for line in self.audit_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertEqual(audit_entries[-1]["mode"], "digest")
        self.assertEqual(audit_entries[-1]["filename"], "installer.exe")

    def test_remote_dry_run_requires_no_token_or_network(self) -> None:
        sample = self.tmp_path / "dry.exe"
        sample.write_bytes(b"MZ")
        cfg = SignConfig(backend="remote", remote_url=self.base_url)
        res = remote_sign_file(sample, cfg, dry_run=True, env={})
        self.assertEqual(res["returncode"], 0)
        self.assertTrue(res["dry_run"])

    def test_remote_retries_on_transient_failure(self) -> None:
        sample = self.tmp_path / "retry.exe"
        sample.write_bytes(b"MZ")
        cfg = SignConfig(
            backend="remote",
            remote_url=self.base_url,
            remote_mode="file",
            retries=1,
            retry_delay=0.0,
        )
        call_count = 0
        real_http = __import__("win_sign_helper.remote", fromlist=["_http_request"])._http_request

        def flaky_http(url, **kwargs):
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                raise RuntimeError("remote server returned HTTP 503: busy")
            return real_http(url, **kwargs)

        with mock.patch("win_sign_helper.remote._http_request", side_effect=flaky_http):
            res = remote_sign_file(
                sample, cfg, env={"WIN_SIGN_REMOTE_TOKEN": self.token}
            )
        self.assertEqual(res["returncode"], 0)
        self.assertEqual(res["attempts"], 2)


class RemoteCliTests(unittest.TestCase):
    def test_cli_parses_serve_and_remote_sign_options(self) -> None:
        parser = cli.build_parser()
        serve_args = parser.parse_args(
            [
                "serve",
                "--host",
                "127.0.0.1",
                "--port",
                "9000",
                "--backend",
                "ssign",
                "--max-mb",
                "250",
                "--audit-log",
                "audit.jsonl",
                "--allow-no-auth",
            ]
        )
        self.assertEqual(serve_args.command, "serve")
        self.assertEqual(serve_args.port, 9000)
        self.assertEqual(serve_args.backend, "ssign")
        self.assertTrue(serve_args.allow_no_auth)

        sign_args = parser.parse_args(
            [
                "sign",
                "--backend",
                "remote",
                "--remote-url",
                "https://sign.example.com",
                "--remote-mode",
                "digest",
                "--remote-timeout",
                "60",
                "--dry-run",
                "app.exe",
            ]
        )
        self.assertEqual(sign_args.backend, "remote")
        self.assertEqual(sign_args.remote_mode, "digest")
        self.assertEqual(sign_args.remote_timeout, 60.0)

    def test_doctor_reports_remote_token_presence_boolean_only(self) -> None:
        buf = io.StringIO()
        with mock.patch.dict(
            os.environ,
            {
                "WIN_SIGN_REMOTE_URL": "https://sign.example.com",
                "WIN_SIGN_REMOTE_TOKEN": "super-secret-token",
            },
            clear=False,
        ):
            with redirect_stdout(buf):
                rc = cli.main(["doctor", "--json"])
        self.assertEqual(rc, 0)
        raw = buf.getvalue()
        self.assertNotIn("super-secret-token", raw)
        payload = json.loads(raw)
        self.assertEqual(payload["config"]["remote_url"], "https://sign.example.com")
        self.assertTrue(payload["credentials"]["WIN_SIGN_REMOTE_TOKEN_set"])


if __name__ == "__main__":
    unittest.main()
