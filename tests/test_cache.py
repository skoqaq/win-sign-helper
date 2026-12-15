"""Unit tests for win_sign_helper.cache and its integration with signer and CLI."""

from __future__ import annotations

import io
import json
import os
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from win_sign_helper import cli
from win_sign_helper.cache import SignCache, make_context_key
from win_sign_helper.checksum import sha256_file
from win_sign_helper.config import SignConfig, load_config
from win_sign_helper.signer import sign_files


def _completed(cmd, returncode=0, stdout="", stderr=""):
    return subprocess.CompletedProcess(cmd, returncode, stdout, stderr)


class SignCacheTests(unittest.TestCase):
    def test_full_mode_miss_record_already_signed_and_restored(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cache = SignCache(root / "cache", mode="full")
            ctx = make_context_key("ABC123", "sha256", "http://time.certum.pl")

            app = root / "app.exe"
            app.write_bytes(b"unsigned-binary-payload-v1")
            unsigned_sha = sha256_file(app)

            self.assertIsNone(cache.lookup(app, ctx))

            # Simulate signing modifying the file in place.
            signed_bytes = b"signed-binary-payload-v1-with-authenticode"
            app.write_bytes(signed_bytes)
            signed_sha = cache.record(
                unsigned_sha,
                app,
                ctx,
                thumbprint="ABC123",
                digest_algorithm="sha256",
                timestamp_url="http://time.certum.pl",
                backend="signtool",
            )
            self.assertEqual(signed_sha, sha256_file(app))

            # Looking up the already-signed file returns already_signed.
            hit_signed = cache.lookup(app, ctx)
            self.assertIsNotNone(hit_signed)
            self.assertEqual(hit_signed.kind, "already_signed")
            self.assertEqual(hit_signed.signed_sha256, signed_sha)

            # A fresh unsigned copy hits by_unsigned and restores signed bytes.
            fresh = root / "fresh" / "app.exe"
            fresh.parent.mkdir()
            fresh.write_bytes(b"unsigned-binary-payload-v1")
            hit_unsigned = cache.lookup(fresh, ctx)
            self.assertIsNotNone(hit_unsigned)
            self.assertEqual(hit_unsigned.kind, "restored")
            cache.restore(hit_unsigned, fresh)
            self.assertEqual(fresh.read_bytes(), signed_bytes)

    def test_hash_only_mode_skips_signed_without_storing_blobs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cache = SignCache(root / "cache", mode="hash-only")
            ctx = make_context_key("ABC123", "sha256", "http://time.certum.pl")

            dll = root / "lib.dll"
            dll.write_bytes(b"unsigned-dll")
            unsigned_sha = sha256_file(dll)

            dll.write_bytes(b"signed-dll")
            cache.record(
                unsigned_sha,
                dll,
                ctx,
                thumbprint="ABC123",
                digest_algorithm="sha256",
                timestamp_url="http://time.certum.pl",
                backend="ssign",
            )

            stats = cache.stats()
            self.assertEqual(stats["blob_count"], 0)
            self.assertEqual(stats["total_blob_bytes"], 0)
            self.assertEqual(stats["entries_signed"], 1)

            hit_signed = cache.lookup(dll, ctx)
            self.assertIsNotNone(hit_signed)
            self.assertEqual(hit_signed.kind, "already_signed")

            fresh = root / "fresh.dll"
            fresh.write_bytes(b"unsigned-dll")
            self.assertIsNone(cache.lookup(fresh, ctx))

    def test_context_key_invalidation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cache = SignCache(root / "cache", mode="full")
            ctx_base = make_context_key("AABBCC", "sha256", "http://time.certum.pl")

            target = root / "core.exe"
            target.write_bytes(b"unsigned-core")
            unsigned_sha = sha256_file(target)
            target.write_bytes(b"signed-core")
            cache.record(
                unsigned_sha,
                target,
                ctx_base,
                thumbprint="AABBCC",
                digest_algorithm="sha256",
                timestamp_url="http://time.certum.pl",
                backend="signtool",
            )

            self.assertIsNotNone(cache.lookup(target, make_context_key("aabbcc", "SHA256", "http://time.certum.pl")))
            self.assertIsNone(cache.lookup(target, make_context_key("DDEEFF", "sha256", "http://time.certum.pl")))
            self.assertIsNone(cache.lookup(target, make_context_key("AABBCC", "sha512", "http://time.certum.pl")))
            self.assertIsNone(cache.lookup(target, make_context_key("AABBCC", "sha256", "http://timestamp.digicert.com")))

    def test_corrupted_blob_triggers_miss_and_resign(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cache_dir = root / "cache"
            cache = SignCache(cache_dir, mode="full")
            ctx = make_context_key("AABBCC", "sha256", "http://time.certum.pl")

            unsigned_bytes = b"unsigned-payload"
            signed_bytes = b"signed-payload"

            f1 = root / "a.exe"
            f1.write_bytes(unsigned_bytes)
            u_sha = sha256_file(f1)
            f1.write_bytes(signed_bytes)
            s_sha = cache.record(
                u_sha,
                f1,
                ctx,
                thumbprint="AABBCC",
                digest_algorithm="sha256",
                timestamp_url="http://time.certum.pl",
                backend="signtool",
            )

            # Tamper with cached blob on disk.
            blob = cache_dir / "blobs" / s_sha
            blob.write_bytes(b"corrupted!")

            f2 = root / "b.exe"
            f2.write_bytes(unsigned_bytes)
            self.assertIsNone(cache.lookup(f2, ctx))

    def test_prune_evicts_orphans_and_oldest_blobs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cache = SignCache(root / "cache", mode="full")
            ctx = make_context_key("AABBCC", "sha256", "http://time.certum.pl")

            for idx in range(3):
                p = root / f"file{idx}.exe"
                p.write_bytes(f"u-{idx}".encode() * 200)
                u_sha = sha256_file(p)
                p.write_bytes(f"s-{idx}".encode() * 300)
                cache.record(
                    u_sha,
                    p,
                    ctx,
                    thumbprint="AABBCC",
                    digest_algorithm="sha256",
                    timestamp_url="http://time.certum.pl",
                    backend="signtool",
                )

            orphan = cache.blobs_dir / ("0" * 64)
            orphan.write_bytes(b"orphan" * 50)

            before = cache.stats()
            self.assertEqual(before["blob_count"], 4)

            # Allow space for roughly one 900-byte blob.
            res = cache.prune(max_bytes=1000)
            self.assertGreaterEqual(res["removed_blobs"], 3)
            self.assertLessEqual(res["remaining_bytes"], 1000)
            self.assertFalse(orphan.exists())


class SignerCacheIntegrationTests(unittest.TestCase):
    def test_mixed_batch_signtool_hit_and_miss(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cache_dir = root / "cache"
            f_cached = root / "cached.dll"
            f_new = root / "new.exe"
            f_cached.write_bytes(b"dll-unsigned")
            f_new.write_bytes(b"exe-unsigned")

            cfg = SignConfig(
                backend="signtool",
                thumbprint="TH123",
                signtool_path="C:\\SDK\\signtool.exe",
                cache_dir=str(cache_dir),
                cache_mode="full",
            )

            # Seed cache for f_cached.
            cache = SignCache(cache_dir, mode="full")
            ctx = make_context_key(cfg.thumbprint, cfg.digest_algorithm, cfg.timestamp_url)
            u_sha = sha256_file(f_cached)
            f_cached.write_bytes(b"dll-signed-cached")
            cache.record(
                u_sha,
                f_cached,
                ctx,
                thumbprint=cfg.thumbprint,
                digest_algorithm=cfg.digest_algorithm,
                timestamp_url=cfg.timestamp_url,
                backend="signtool",
            )
            # Reset f_cached to unsigned copy to test restore path.
            f_cached.write_bytes(b"dll-unsigned")

            called_cmds: list[list[str]] = []

            def fake_run(cmd, env=None):
                called_cmds.append(cmd)
                target = Path(cmd[-1])
                target.write_bytes(target.read_bytes() + b"-signed")
                return _completed(cmd, 0)

            with (
                mock.patch("win_sign_helper.signer.find_signtool", return_value="C:\\SDK\\signtool.exe"),
                mock.patch("win_sign_helper.signer._run", side_effect=fake_run),
            ):
                results = sign_files([f_cached, f_new], cfg)

            self.assertEqual(len(called_cmds), 1)
            self.assertEqual(Path(called_cmds[0][-1]), f_new)
            self.assertEqual(f_cached.read_bytes(), b"dll-signed-cached")
            self.assertEqual(f_new.read_bytes(), b"exe-unsigned-signed")
            self.assertEqual(results[0]["backend"], "cache")
            self.assertEqual(results[0]["cached"], "restored")
            self.assertEqual(results[1]["backend"], "signtool")

    def test_mixed_batch_ssign_with_output_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cache_dir = root / "cache"
            out_dir = root / "out"
            f_hit = root / "electron.dll"
            f_miss = root / "clash.exe"
            f_hit.write_bytes(b"electron-unsigned")
            f_miss.write_bytes(b"clash-unsigned")

            cfg = SignConfig(
                backend="ssign",
                thumbprint="TH123",
                ssign_path="/usr/local/bin/ssign",
                cache_dir=str(cache_dir),
                cache_mode="full",
            )

            cache = SignCache(cache_dir, mode="full")
            ctx = make_context_key(cfg.thumbprint, cfg.digest_algorithm, cfg.timestamp_url)
            u_sha = sha256_file(f_hit)
            tmp_signed = root / "electron.signed.dll"
            tmp_signed.write_bytes(b"electron-signed-blob")
            cache.record(
                u_sha,
                tmp_signed,
                ctx,
                thumbprint=cfg.thumbprint,
                digest_algorithm=cfg.digest_algorithm,
                timestamp_url=cfg.timestamp_url,
                backend="ssign",
            )

            called_cmds: list[list[str]] = []

            def fake_run(cmd, env=None):
                called_cmds.append(cmd)
                out_dir.mkdir(parents=True, exist_ok=True)
                for arg in cmd[1:]:
                    if arg in (str(out_dir), "-o", "--backup"):
                        continue
                    src = Path(arg)
                    (out_dir / src.name).write_bytes(src.read_bytes() + b"-ssigned")
                return _completed(cmd, 0)

            with (
                mock.patch("win_sign_helper.signer.find_ssign", return_value="/usr/local/bin/ssign"),
                mock.patch("win_sign_helper.signer._run", side_effect=fake_run),
                mock.patch.dict(os.environ, {"CERTUM_EMAIL": "a@b.c", "CERTUM_TOKEN": "123456"}, clear=True),
            ):
                results = sign_files([f_hit, f_miss], cfg, output_dir=out_dir)

            self.assertEqual(len(called_cmds), 1)
            self.assertNotIn(str(f_hit), called_cmds[0])
            self.assertIn(str(f_miss), called_cmds[0])
            self.assertEqual((out_dir / "electron.dll").read_bytes(), b"electron-signed-blob")
            self.assertEqual((out_dir / "clash.exe").read_bytes(), b"clash-unsigned-ssigned")
            self.assertEqual(results[0]["cached"], "restored")
            self.assertEqual(results[1]["backend"], "ssign")

            # Subsequent run with output_dir files hits already_signed.
            out_dir2 = root / "out2"
            with (
                mock.patch("win_sign_helper.signer.find_ssign", return_value="/usr/local/bin/ssign"),
                mock.patch("win_sign_helper.signer._run", side_effect=fake_run) as mrun,
                mock.patch.dict(os.environ, {"CERTUM_EMAIL": "a@b.c", "CERTUM_TOKEN": "123456"}, clear=True),
            ):
                results2 = sign_files([out_dir / "electron.dll", out_dir / "clash.exe"], cfg, output_dir=out_dir2)
            mrun.assert_not_called()
            self.assertTrue(all(r["cached"] == "already_signed" for r in results2))
            self.assertEqual((out_dir2 / "clash.exe").read_bytes(), b"clash-unsigned-ssigned")

    def test_no_cache_and_dry_run_do_not_mutate_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cache_dir = root / "cache"
            target = root / "app.exe"
            target.write_bytes(b"app-unsigned")

            cfg = SignConfig(
                backend="signtool",
                signtool_path="C:\\SDK\\signtool.exe",
                cache_dir=str(cache_dir),
            )

            with (
                mock.patch("win_sign_helper.signer.find_signtool", return_value="C:\\SDK\\signtool.exe"),
                mock.patch("win_sign_helper.signer._run") as mrun,
            ):
                res_dry = sign_files([target], cfg, dry_run=True)
            mrun.assert_not_called()
            self.assertTrue(res_dry[0]["dry_run"])
            self.assertFalse(cache_dir.exists())

            def fake_run(cmd, env=None):
                Path(cmd[-1]).write_bytes(b"app-signed")
                return _completed(cmd, 0)

            with (
                mock.patch("win_sign_helper.signer.find_signtool", return_value="C:\\SDK\\signtool.exe"),
                mock.patch("win_sign_helper.signer._run", side_effect=fake_run),
            ):
                res_nocache = sign_files([target], cfg, use_cache=False)
            self.assertEqual(res_nocache[0]["backend"], "signtool")
            self.assertFalse(cache_dir.exists())


class CliCacheTests(unittest.TestCase):
    def test_config_env_overrides_for_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "nope.json"
            with mock.patch.dict(
                os.environ,
                {"WIN_SIGN_CACHE_DIR": tmp, "WIN_SIGN_CACHE_MODE": "hash-only"},
                clear=True,
            ):
                cfg = load_config(missing)
            self.assertEqual(cfg.cache_dir, tmp)
            self.assertEqual(cfg.cache_mode, "hash-only")

            with mock.patch.dict(os.environ, {"WIN_SIGN_CACHE_MODE": "bogus"}, clear=True):
                with self.assertRaises(ValueError):
                    load_config(missing)

    def test_cli_cache_stats_prune_clear(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cache_dir = root / "cache"
            cache = SignCache(cache_dir, mode="full")
            ctx = make_context_key(None, "sha256", "http://time.certum.pl")
            f = root / "sample.exe"
            f.write_bytes(b"u" * 100)
            u_sha = sha256_file(f)
            f.write_bytes(b"s" * 2048)
            cache.record(
                u_sha,
                f,
                ctx,
                thumbprint=None,
                digest_algorithm="sha256",
                timestamp_url="http://time.certum.pl",
                backend="signtool",
            )

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli.main(["cache", "stats", "--cache-dir", str(cache_dir), "--json"])
            self.assertEqual(rc, 0)
            stats = json.loads(buf.getvalue())
            self.assertEqual(stats["blob_count"], 1)
            self.assertEqual(stats["total_blob_bytes"], 2048)

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli.main(["cache", "prune", "--cache-dir", str(cache_dir), "--max-mb", "0", "--json"])
            self.assertEqual(rc, 0)
            pruned = json.loads(buf.getvalue())
            self.assertEqual(pruned["removed_blobs"], 1)
            self.assertEqual(pruned["remaining_bytes"], 0)

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli.main(["cache", "clear", "--cache-dir", str(cache_dir)])
            self.assertEqual(rc, 0)
            self.assertIn("cleared: True", buf.getvalue())
            self.assertFalse((cache_dir / "index.json").exists())

    def test_cli_sign_output_dir_verifies_and_hashes_signed_outputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src_dir = root / "in"
            out_dir = root / "out"
            cache_dir = root / "cache"
            src_dir.mkdir()

            f_hit = src_dir / "helper.dll"
            f_miss = src_dir / "clash.exe"
            f_hit.write_bytes(b"helper-unsigned")
            f_miss.write_bytes(b"clash-unsigned")

            cfg = SignConfig(
                backend="ssign",
                thumbprint="TH123",
                ssign_path="/usr/local/bin/ssign",
                cache_dir=str(cache_dir),
                cache_mode="full",
            )
            cache = SignCache(cache_dir, mode="full")
            ctx = make_context_key(cfg.thumbprint, cfg.digest_algorithm, cfg.timestamp_url)
            u_sha = sha256_file(f_hit)
            tmp_signed = root / "helper.signed.dll"
            tmp_signed.write_bytes(b"helper-signed-from-cache")
            cache.record(
                u_sha,
                tmp_signed,
                ctx,
                thumbprint=cfg.thumbprint,
                digest_algorithm=cfg.digest_algorithm,
                timestamp_url=cfg.timestamp_url,
                backend="ssign",
            )

            def fake_run(cmd, env=None):
                out_dir.mkdir(parents=True, exist_ok=True)
                for arg in cmd[1:]:
                    if arg in (str(out_dir), "-o", "--backup"):
                        continue
                    src = Path(arg)
                    (out_dir / src.name).write_bytes(src.read_bytes() + b"-ssigned")
                return _completed(cmd, 0)

            verified_paths: list[str] = []

            def fake_verify(path, signtool_path=None):
                verified_paths.append(str(path))
                return {"file": str(path), "ok": True, "method": "mock"}

            manifest = out_dir / "SHA256SUMS.txt"
            buf = io.StringIO()
            with (
                mock.patch.object(cli, "load_config", return_value=cfg),
                mock.patch("win_sign_helper.signer.find_ssign", return_value="/usr/local/bin/ssign"),
                mock.patch("win_sign_helper.signer._run", side_effect=fake_run),
                mock.patch.object(cli, "verify_file", side_effect=fake_verify),
                mock.patch.dict(os.environ, {"CERTUM_EMAIL": "a@b.c", "CERTUM_TOKEN": "123456"}, clear=True),
                redirect_stdout(buf),
            ):
                rc = cli.main(
                    [
                        "sign",
                        str(f_hit),
                        str(f_miss),
                        "--backend",
                        "ssign",
                        "--output-dir",
                        str(out_dir),
                        "--verify",
                        "--checksums",
                        "--checksums-out",
                        str(manifest),
                        "--json",
                    ]
                )

            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertTrue(payload["ok"])
            self.assertEqual(
                verified_paths,
                [str(out_dir / "helper.dll"), str(out_dir / "clash.exe")],
            )
            sums_text = manifest.read_text(encoding="utf-8")
            self.assertIn(sha256_file(out_dir / "helper.dll"), sums_text)
            self.assertIn(sha256_file(out_dir / "clash.exe"), sums_text)
            self.assertNotIn(sha256_file(f_miss), sums_text)


if __name__ == "__main__":
    unittest.main()
