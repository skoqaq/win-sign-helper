"""Unit tests for win_sign_helper.cli, context_menu and gui importability."""

from __future__ import annotations

import contextlib
import importlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from win_sign_helper import cli, signer
from win_sign_helper.config import SignConfig


def _run(argv):
    """Run ``cli.main`` capturing stdout/stderr; returns (code, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(argv)
    return code, out.getvalue(), err.getvalue()


def _run_json(argv):
    code, out, err = _run(argv)
    return code, json.loads(out), err


class SignDryRunTests(unittest.TestCase):
    def setUp(self):
        self._config_patch = mock.patch.object(
            cli, "load_config", side_effect=lambda *a, **k: SignConfig()
        )
        self._config_patch.start()
        self.addCleanup(self._config_patch.stop)

    def test_signtool_dry_run_json(self):
        with mock.patch.object(signer, "find_signtool", return_value="C:/signtool.exe"):
            with mock.patch.object(signer.subprocess, "run") as run:
                code, payload, _ = _run_json(
                    ["sign", "app.exe", "--backend", "signtool", "--dry-run", "--json"]
                )
        run.assert_not_called()
        self.assertEqual(code, 0)
        self.assertEqual(payload["command"], "sign")
        self.assertTrue(payload["dry_run"])
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["files"], ["app.exe"])
        self.assertEqual(len(payload["results"]), 1)
        result = payload["results"][0]
        self.assertEqual(result["backend"], "signtool")
        self.assertEqual(result["returncode"], 0)
        self.assertIn("C:/signtool.exe", result["command"])

    def test_ssign_dry_run_json_batches_files(self):
        with mock.patch.object(signer, "find_ssign", return_value="ssign"):
            with mock.patch.object(signer.subprocess, "run") as run:
                code, payload, _ = _run_json(
                    [
                        "sign",
                        "a.exe",
                        "b.exe",
                        "--backend",
                        "ssign",
                        "--backup",
                        "--dry-run",
                        "--json",
                    ]
                )
        run.assert_not_called()
        self.assertEqual(code, 0)
        self.assertEqual(len(payload["results"]), 1)
        self.assertEqual(payload["results"][0]["files"], ["a.exe", "b.exe"])
        self.assertEqual(payload["results"][0]["command"], ["ssign", "--backup", "a.exe", "b.exe"])

    def test_dry_run_never_leaks_secrets(self):
        env = {
            "CERTUM_EMAIL": "user@example.com",
            "CERTUM_OTP": "super-secret-otp",
            "CERTUM_TOKEN": "super-secret-token",
        }
        with mock.patch.dict(os.environ, env, clear=False):
            with mock.patch.object(signer, "find_ssign", return_value="ssign"):
                code, out, err = _run(
                    ["sign", "a.exe", "--backend", "ssign", "--dry-run", "--json"]
                )
        self.assertEqual(code, 0)
        json.loads(out)  # output must be valid JSON
        blob = out + err
        for secret in ("super-secret-otp", "super-secret-token", "user@example.com"):
            self.assertNotIn(secret, blob)

    def test_thumbprint_and_digest_overrides_reach_the_command(self):
        with mock.patch.object(signer, "find_signtool", return_value="C:/signtool.exe"):
            _, payload, _ = _run_json(
                [
                    "sign",
                    "app.exe",
                    "--backend",
                    "signtool",
                    "--thumbprint",
                    "DEADBEEF",
                    "--digest",
                    "sha512",
                    "--dry-run",
                    "--json",
                ]
            )
        command = payload["results"][0]["command"]
        self.assertEqual(command[command.index("/sha1") + 1], "DEADBEEF")
        self.assertEqual(command[command.index("/fd") + 1], "sha512")


class BundleAndVerifyTests(unittest.TestCase):
    def setUp(self):
        self._config_patch = mock.patch.object(
            cli, "load_config", side_effect=lambda *a, **k: SignConfig()
        )
        self._config_patch.start()
        self.addCleanup(self._config_patch.stop)

    def _make_files(self, root: Path) -> list[str]:
        paths = []
        for name in ("a.bin", "b.bin"):
            path = root / name
            path.write_bytes(name.encode("utf-8"))
            paths.append(str(path))
        return paths

    def test_bundle_then_verify_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            files = self._make_files(root)
            manifest = root / "SHA256SUMS.txt"

            code, payload, _ = _run_json(
                ["bundle", *files, "--out", str(manifest), "--json"]
            )
            self.assertEqual(code, 0)
            self.assertTrue(manifest.exists())
            self.assertEqual(payload["manifest"], str(manifest))
            self.assertIsNone(payload["signature"])

            code, payload, _ = _run_json(["verify", "--checksums", str(manifest), "--json"])
            self.assertEqual(code, 0)
            self.assertTrue(payload["ok"])
            self.assertTrue(payload["checksums"]["ok"])
            self.assertEqual(len(payload["checksums"]["entries"]), 2)

    def test_bundle_with_mocked_gpg_sign(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            files = self._make_files(root)
            manifest = root / "SHA256SUMS.txt"
            fake_sig = root / "SHA256SUMS.txt.asc"

            def fake_sign(path, key_id=None, armor=True, gpg_path=None):
                fake_sig.write_text("-----BEGIN PGP SIGNATURE-----", encoding="utf-8")
                return fake_sig

            with mock.patch.object(cli, "gpg_detach_sign", side_effect=fake_sign) as sign:
                code, payload, _ = _run_json(
                    ["bundle", *files, "--out", str(manifest), "--gpg-sign", "--json"]
                )

            self.assertEqual(code, 0)
            sign.assert_called_once()
            self.assertEqual(payload["signature"], str(fake_sig))
            self.assertTrue(fake_sig.exists())

    def test_verify_detects_tampered_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            files = self._make_files(root)
            manifest = root / "SHA256SUMS.txt"
            _run(["bundle", *files, "--out", str(manifest)])

            (root / "a.bin").write_bytes(b"tampered")

            code, payload, _ = _run_json(["verify", "--checksums", str(manifest), "--json"])
            self.assertEqual(code, 1)
            self.assertFalse(payload["ok"])
            self.assertFalse(payload["checksums"]["ok"])

    def test_verify_without_anything_to_check_fails(self):
        code, _, err = _run(["verify"])
        self.assertEqual(code, 1)
        self.assertIn("nothing to verify", err)


class DoctorTests(unittest.TestCase):
    def test_doctor_json_reports_tools_and_never_leaks_secrets(self):
        env = {
            "CERTUM_EMAIL": "user@example.com",
            "CERTUM_OTP": "super-secret-otp",
            "CERTUM_TOKEN": "super-secret-token",
            "WIN_SIGN_REMOTE_TOKEN": "",
        }
        with mock.patch.dict(os.environ, env, clear=False):
            with mock.patch.object(cli, "load_config", side_effect=lambda *a, **k: SignConfig()):
                code, payload, err = _run_json(["doctor", "--json"])

        self.assertEqual(code, 0)
        self.assertEqual(payload["command"], "doctor")
        self.assertEqual(
            set(payload["tools"]), {"signtool", "ssign", "gpg", "osslsigncode"}
        )
        self.assertIn("path", payload["config"])
        self.assertIn("exists", payload["config"])
        self.assertEqual(
            payload["credentials"],
            {
                "CERTUM_EMAIL_set": True,
                "CERTUM_OTP_set": True,
                "CERTUM_TOKEN_set": True,
                "WIN_SIGN_REMOTE_TOKEN_set": False,
            },
        )

        blob = json.dumps(payload) + err
        for secret in ("super-secret-otp", "super-secret-token", "user@example.com"):
            self.assertNotIn(secret, blob)

    def test_doctor_plain_via_main(self):
        with mock.patch.object(cli, "load_config", side_effect=lambda *a, **k: SignConfig()):
            code, out, _ = _run(["doctor"])
        self.assertEqual(code, 0)
        self.assertIn("platform:", out)

    def test_version_flag_outputs_package_version(self):
        from win_sign_helper import __version__

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            with self.assertRaises(SystemExit) as ctx:
                cli.main(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertEqual(out.getvalue().strip(), f"win-sign-helper {__version__}")


class ContextMenuTests(unittest.TestCase):
    def test_install_dry_run_json(self):
        code, payload, _ = _run_json(
            ["context-menu", "install", "--thumbprint", "ABC123", "--dry-run", "--json"]
        )
        self.assertEqual(code, 0)
        self.assertTrue(payload["dry_run"])
        self.assertFalse(payload["installed"])
        self.assertEqual(payload["label"], "Sign with win-sign-helper")
        self.assertEqual(payload["key"], r"Software\Classes\*\shell\WinSignHelper")
        self.assertEqual(
            payload["command_key"], r"Software\Classes\*\shell\WinSignHelper\command"
        )
        self.assertIn("sign --verify", payload["command"])
        self.assertIn("--thumbprint ABC123", payload["command"])
        self.assertTrue(payload["command"].endswith('"%1"'))

    def test_uninstall_dry_run_json(self):
        code, payload, _ = _run_json(["context-menu", "uninstall", "--dry-run", "--json"])
        self.assertEqual(code, 0)
        self.assertTrue(payload["dry_run"])
        self.assertFalse(payload["uninstalled"])
        self.assertEqual(payload["key"], r"Software\Classes\*\shell\WinSignHelper")

    def test_spec_quotes_executable_with_spaces(self):
        from win_sign_helper import context_menu

        spec = context_menu.build_context_menu_spec(executable=r"C:\Program Files\wsh.exe")
        self.assertIn(r'"C:\Program Files\wsh.exe"', spec["command"])

    def test_install_without_dry_run_refuses_off_windows(self):
        from win_sign_helper import context_menu

        with mock.patch.object(context_menu.sys, "platform", "linux"):
            with self.assertRaises(RuntimeError):
                context_menu.install_context_menu()
            with self.assertRaises(RuntimeError):
                context_menu.uninstall_context_menu()


class GuiImportTests(unittest.TestCase):
    def test_gui_module_imports_without_tk_window(self):
        module = importlib.import_module("win_sign_helper.gui")
        self.assertTrue(callable(module.launch_gui))


if __name__ == "__main__":
    unittest.main()
