"""Unit tests for v0.2.0 features: directory discovery, --skip-signed, TSA fallback & retries."""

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

from win_sign_helper import __version__, cli
from win_sign_helper.config import SignConfig, load_config
from win_sign_helper.signer import discover_files, sign_files


def _completed(cmd, returncode=0, stdout="", stderr=""):
    return subprocess.CompletedProcess(cmd, returncode, stdout, stderr)


class DiscoverFilesTests(unittest.TestCase):
    def test_flat_vs_recursive_extensions_and_exclude(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sub = root / "resources" / "app.asar.unpacked"
            sub.mkdir(parents=True)

            top_exe = root / "Clash.exe"
            top_dll = root / "ffmpeg.dll"
            top_txt = root / "LICENSE.txt"
            skip_exe = root / "uninstall.exe"
            nested_node = sub / "native.node"
            nested_exe = sub / "mihomo.exe"
            nested_png = sub / "icon.png"

            for f in (top_exe, top_dll, top_txt, skip_exe, nested_node, nested_exe, nested_png):
                f.write_bytes(b"data")

            flat = discover_files([root], recursive=False, exclude=["uninstall*"])
            self.assertEqual([Path(p).name for p in flat], ["Clash.exe", "ffmpeg.dll"])

            rec = discover_files([root], recursive=True, exclude=["uninstall*"])
            self.assertEqual(
                [Path(p).name for p in rec],
                ["Clash.exe", "ffmpeg.dll", "mihomo.exe", "native.node"],
            )

            only_node = discover_files([root], recursive=True, extensions=["node"])
            self.assertEqual([Path(p).name for p in only_node], ["native.node"])

            # Explicit file + directory containing the same file deduplicates cleanly.
            dedup = discover_files([top_exe, root], recursive=False, exclude=["uninstall*"])
            self.assertEqual([Path(p).name for p in dedup], ["Clash.exe", "ffmpeg.dll"])


class SkipSignedTests(unittest.TestCase):
    def test_skip_signed_skips_valid_and_copies_to_output_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src_dir = root / "in"
            out_dir = root / "out"
            src_dir.mkdir()

            f_valid = src_dir / "vcruntime.dll"
            f_unsigned = src_dir / "clash.exe"
            f_valid.write_bytes(b"already-valid-signed-dll")
            f_unsigned.write_bytes(b"unsigned-clash-exe")

            cfg = SignConfig(
                backend="ssign",
                ssign_path="/usr/local/bin/ssign",
            )

            def fake_verify(path, signtool_path=None):
                ok = Path(path).name == "vcruntime.dll"
                return {"file": str(path), "ok": ok, "method": "mock"}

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
                mock.patch("win_sign_helper.signer.verify_file", side_effect=fake_verify),
                mock.patch("win_sign_helper.signer.find_ssign", return_value="/usr/local/bin/ssign"),
                mock.patch("win_sign_helper.signer._run", side_effect=fake_run),
                mock.patch.dict(os.environ, {"CERTUM_EMAIL": "a@b.c", "CERTUM_TOKEN": "123456"}, clear=True),
            ):
                results = sign_files(
                    [f_valid, f_unsigned],
                    cfg,
                    output_dir=out_dir,
                    skip_signed=True,
                )

            self.assertEqual(len(called_cmds), 1)
            self.assertNotIn(str(f_valid), called_cmds[0])
            self.assertIn(str(f_unsigned), called_cmds[0])
            self.assertEqual(results[0]["backend"], "skip")
            self.assertEqual(results[0]["skipped"], "already_signed_valid")
            self.assertEqual(results[1]["backend"], "ssign")
            self.assertEqual((out_dir / "vcruntime.dll").read_bytes(), b"already-valid-signed-dll")
            self.assertEqual((out_dir / "clash.exe").read_bytes(), b"unsigned-clash-exe-ssigned")


class RetryAndFallbackTests(unittest.TestCase):
    def test_signtool_falls_back_to_secondary_tsa(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = Path(tmp) / "app.exe"
            app.write_bytes(b"app")
            cfg = SignConfig(
                backend="signtool",
                signtool_path="C:\\SDK\\signtool.exe",
                timestamp_url="http://tsa1.example",
                fallback_timestamp_urls=("http://tsa2.example",),
                retries=0,
                retry_delay=0.5,
            )

            seen_tsas: list[str] = []

            def fake_run(cmd, env=None):
                tsa = cmd[cmd.index("/tr") + 1]
                seen_tsas.append(tsa)
                rc = 1 if tsa == "http://tsa1.example" else 0
                return _completed(cmd, rc)

            with (
                mock.patch("win_sign_helper.signer.find_signtool", return_value="C:\\SDK\\signtool.exe"),
                mock.patch("win_sign_helper.signer._run", side_effect=fake_run),
                mock.patch("win_sign_helper.signer.time.sleep") as msleep,
            ):
                results = sign_files([app], cfg)

            self.assertEqual(seen_tsas, ["http://tsa1.example", "http://tsa2.example"])
            self.assertEqual(results[0]["returncode"], 0)
            self.assertEqual(results[0]["attempts"], 2)
            msleep.assert_called_once_with(0.5)

    def test_ssign_retries_with_exponential_backoff(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = Path(tmp) / "app.exe"
            app.write_bytes(b"app")
            cfg = SignConfig(
                backend="ssign",
                ssign_path="/usr/local/bin/ssign",
                retries=2,
                retry_delay=1.5,
            )

            attempts = {"n": 0}

            def fake_run(cmd, env=None):
                attempts["n"] += 1
                rc = 0 if attempts["n"] == 3 else 1
                return _completed(cmd, rc)

            with (
                mock.patch("win_sign_helper.signer.find_ssign", return_value="/usr/local/bin/ssign"),
                mock.patch("win_sign_helper.signer._run", side_effect=fake_run),
                mock.patch("win_sign_helper.signer.time.sleep") as msleep,
                mock.patch.dict(os.environ, {"CERTUM_EMAIL": "a@b.c", "CERTUM_TOKEN": "123456"}, clear=True),
            ):
                results = sign_files([app], cfg)

            self.assertEqual(results[0]["returncode"], 0)
            self.assertEqual(results[0]["attempts"], 3)
            self.assertEqual(msleep.call_args_list, [mock.call(1.5), mock.call(3.0)])


class ConfigAndCliV020Tests(unittest.TestCase):
    def test_env_overrides_and_validation_for_retry_and_tsa(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "missing.json"
            with mock.patch.dict(
                os.environ,
                {
                    "WIN_SIGN_FALLBACK_TSA_URLS": "http://tsa-a.test, http://tsa-b.test",
                    "WIN_SIGN_RETRIES": "3",
                    "WIN_SIGN_RETRY_DELAY": "1.25",
                },
                clear=True,
            ):
                cfg = load_config(missing)
            self.assertEqual(cfg.fallback_timestamp_urls, ("http://tsa-a.test", "http://tsa-b.test"))
            self.assertEqual(cfg.retries, 3)
            self.assertEqual(cfg.retry_delay, 1.25)

            with mock.patch.dict(os.environ, {"WIN_SIGN_RETRIES": "-1"}, clear=True):
                with self.assertRaises(ValueError):
                    load_config(missing)

            with mock.patch.dict(os.environ, {"WIN_SIGN_RETRY_DELAY": "-0.1"}, clear=True):
                with self.assertRaises(ValueError):
                    load_config(missing)

    def test_cli_directory_recursive_skip_signed_and_version(self):
        self.assertRegex(__version__, r"^\d+\.\d+\.\d+")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app_dir = root / "win-unpacked"
            nested = app_dir / "resources"
            nested.mkdir(parents=True)
            f1 = app_dir / "ClashModern.exe"
            f2 = app_dir / "helper.dll"
            f3 = nested / "service.exe"
            for f in (f1, f2, f3):
                f.write_bytes(b"bin")

            cfg = SignConfig(backend="signtool", signtool_path="C:\\SDK\\signtool.exe")
            buf = io.StringIO()
            with (
                mock.patch.object(cli, "load_config", return_value=cfg),
                mock.patch("win_sign_helper.signer.find_signtool", return_value="C:\\SDK\\signtool.exe"),
                mock.patch("win_sign_helper.signer._run") as mrun,
                redirect_stdout(buf),
            ):
                rc = cli.main(
                    [
                        "sign",
                        str(app_dir),
                        "-r",
                        "--exclude",
                        "helper.dll",
                        "--skip-signed",
                        "--fallback-timestamp-url",
                        "http://timestamp.digicert.com",
                        "--retries",
                        "2",
                        "--dry-run",
                        "--json",
                    ]
                )
            mrun.assert_not_called()
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual([Path(p).name for p in payload["files"]], ["ClashModern.exe", "service.exe"])


if __name__ == "__main__":
    unittest.main()
