"""Unit tests for win_sign_helper.config and win_sign_helper.signer."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from win_sign_helper import signer
from win_sign_helper.config import SignConfig, load_config
from win_sign_helper.signer import (
    build_ps1_sign_cmd,
    build_signtool_sign_cmd,
    build_ssign_cmd,
    find_signtool,
    find_ssign,
    resolve_backend,
    sign_files,
    validate_ssign_env,
    verify_file,
)


def _completed(cmd, returncode=0, stdout="", stderr=""):
    return subprocess.CompletedProcess(cmd, returncode, stdout, stderr)


class ConfigTests(unittest.TestCase):
    def test_defaults_when_no_file_and_no_env(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "nope.json"
            with mock.patch.dict(os.environ, {}, clear=True):
                cfg = load_config(missing)
        self.assertEqual(cfg.backend, "auto")
        self.assertEqual(cfg.timestamp_url, "http://time.certum.pl")
        self.assertEqual(cfg.digest_algorithm, "sha256")
        self.assertIsNone(cfg.thumbprint)

    def test_json_file_then_env_override(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cfg.json"
            path.write_text(
                json.dumps(
                    {
                        "backend": "ssign",
                        "thumbprint": "ABC123",
                        "digest_algorithm": "sha512",
                    }
                ),
                encoding="utf-8",
            )
            env = {"WIN_SIGN_BACKEND": "signtool", "WIN_SIGN_TSA_URL": "http://tsa.example"}
            with mock.patch.dict(os.environ, env, clear=True):
                cfg = load_config(path)
        self.assertEqual(cfg.backend, "signtool")  # env wins over file
        self.assertEqual(cfg.thumbprint, "ABC123")
        self.assertEqual(cfg.timestamp_url, "http://tsa.example")
        self.assertEqual(cfg.digest_algorithm, "sha512")

    def test_secrets_never_read_from_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cfg.json"
            path.write_text(
                json.dumps({"CERTUM_OTP": "otp", "CERTUM_TOKEN": "tok", "backend": "ssign"}),
                encoding="utf-8",
            )
            with mock.patch.dict(os.environ, {}, clear=True):
                cfg = load_config(path)
        self.assertEqual(cfg.backend, "ssign")
        self.assertFalse(hasattr(cfg, "CERTUM_OTP"))
        self.assertFalse(hasattr(cfg, "CERTUM_TOKEN"))

    def test_invalid_backend_and_digest_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cfg.json"
            path.write_text(json.dumps({"backend": "powershell"}), encoding="utf-8")
            with mock.patch.dict(os.environ, {}, clear=True):
                with self.assertRaises(ValueError):
                    load_config(path)
            path.write_text(json.dumps({"digest_algorithm": "md5"}), encoding="utf-8")
            with mock.patch.dict(os.environ, {}, clear=True):
                with self.assertRaises(ValueError):
                    load_config(path)


class FindSigntoolTests(unittest.TestCase):
    def _make_kits(self, root: Path, versions, arch="x64"):
        for version in versions:
            arch_dir = root / version / arch
            arch_dir.mkdir(parents=True)
            (arch_dir / "signtool.exe").write_text("", encoding="utf-8")

    def test_highest_version_wins(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._make_kits(root, ["10.0.19041.0", "10.0.28000.0"])
            with mock.patch.object(signer.shutil, "which", return_value=None):
                found = find_signtool(kits_root=root)
            self.assertEqual(Path(found).parent.parent.name, "10.0.28000.0")

    def test_numeric_sort_not_lexicographic(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 10.0.9.0 sorts after 10.0.100.0 lexically but before it numerically.
            self._make_kits(root, ["10.0.9.0", "10.0.100.0"])
            with mock.patch.object(signer.shutil, "which", return_value=None):
                found = find_signtool(kits_root=root)
            self.assertEqual(Path(found).parent.parent.name, "10.0.100.0")

    def test_non_numeric_dirs_ignored_and_arch_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "not-a-version" / "x64").mkdir(parents=True)
            (root / "not-a-version" / "x64" / "signtool.exe").write_text("", encoding="utf-8")
            self._make_kits(root, ["10.0.22000.0"], arch="x86")
            with mock.patch.object(signer.shutil, "which", return_value=None):
                found = find_signtool(kits_root=root)
            self.assertEqual(Path(found).parent.name, "x86")
            self.assertEqual(Path(found).parent.parent.name, "10.0.22000.0")

    def test_explicit_path_used_when_present(self):
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "signtool.exe"
            exe.write_text("", encoding="utf-8")
            self.assertEqual(find_signtool(explicit_path=str(exe)), str(exe))

    def test_missing_kits_root_returns_none(self):
        with mock.patch.object(signer.shutil, "which", return_value=None):
            self.assertIsNone(find_signtool(kits_root=Path("/definitely/not/here")))


class FindSsignTests(unittest.TestCase):
    def test_explicit_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "ssign.exe"
            exe.write_text("", encoding="utf-8")
            self.assertEqual(find_ssign(str(exe)), str(exe))

    def test_path_lookup(self):
        with mock.patch.object(signer.shutil, "which", return_value="/usr/bin/ssign"):
            self.assertEqual(find_ssign(), "/usr/bin/ssign")

    def test_cwd_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "ssign").write_text("", encoding="utf-8")
            with mock.patch.object(signer.shutil, "which", return_value=None):
                with mock.patch.object(Path, "cwd", staticmethod(lambda: Path(tmp))):
                    self.assertEqual(Path(find_ssign()).name, "ssign")


class ResolveBackendTests(unittest.TestCase):
    def test_explicit_backends_returned_as_is(self):
        self.assertEqual(resolve_backend("signtool"), "signtool")
        self.assertEqual(resolve_backend("ssign"), "ssign")
        self.assertEqual(resolve_backend("SignTool"), "signtool")

    def test_unknown_backend_raises(self):
        with self.assertRaises(ValueError):
            resolve_backend("powershell")

    def test_auto_windows_prefers_signtool(self):
        with mock.patch.object(signer, "find_signtool", return_value="C:/signtool.exe"):
            with mock.patch.object(signer, "find_ssign", return_value="C:/ssign.exe"):
                self.assertEqual(resolve_backend("auto", platform_name="win32"), "signtool")

    def test_auto_windows_falls_back_to_ssign(self):
        with mock.patch.object(signer, "find_signtool", return_value=None):
            with mock.patch.object(signer, "find_ssign", return_value="C:/ssign.exe"):
                self.assertEqual(resolve_backend("auto", platform_name="win32"), "ssign")

    def test_auto_windows_with_nothing_found_defaults_signtool(self):
        with mock.patch.object(signer, "find_signtool", return_value=None):
            with mock.patch.object(signer, "find_ssign", return_value=None):
                self.assertEqual(resolve_backend("auto", platform_name="win32"), "signtool")

    def test_auto_non_windows_prefers_ssign(self):
        with mock.patch.object(signer, "find_signtool", return_value="C:/signtool.exe"):
            with mock.patch.object(signer, "find_ssign", return_value=None):
                self.assertEqual(resolve_backend("auto", platform_name="linux"), "ssign")


class BuildCommandTests(unittest.TestCase):
    def test_signtool_auto_select(self):
        cmd = build_signtool_sign_cmd("signtool.exe", "dist/app.exe")
        self.assertEqual(
            cmd,
            [
                "signtool.exe",
                "sign",
                "/fd",
                "sha256",
                "/tr",
                "http://time.certum.pl",
                "/td",
                "sha256",
                "/a",
                "dist/app.exe",
            ],
        )

    def test_signtool_thumbprint_select(self):
        cmd = build_signtool_sign_cmd(
            "signtool.exe",
            Path("dist/app.exe"),
            thumbprint="DEADBEEF",
            timestamp_url="http://tsa.example",
            digest_alg="sha512",
        )
        self.assertEqual(cmd[-3:], ["/sha1", "DEADBEEF", str(Path("dist/app.exe"))])
        self.assertEqual(cmd[cmd.index("/fd") + 1], "sha512")
        self.assertEqual(cmd[cmd.index("/td") + 1], "sha512")
        self.assertIn("http://tsa.example", cmd)
        self.assertNotIn("/a", cmd)

    def test_ps1_command_uses_powershell_and_timestamp(self):
        with mock.patch.object(signer.shutil, "which", return_value="C:/pwsh.exe"):
            cmd = build_ps1_sign_cmd("install.ps1", thumbprint="ABC")
        self.assertEqual(cmd[0], "C:/pwsh.exe")
        self.assertIn("-NoProfile", cmd)
        self.assertEqual(cmd[-1], "install.ps1")
        script = cmd[cmd.index("-Command") + 1]
        self.assertIn("Set-AuthenticodeSignature", script)
        self.assertIn("-TimestampServer", script)
        self.assertIn("-HashAlgorithm 'SHA256'", script)
        self.assertIn("Cert:\\CurrentUser\\My\\ABC", script)
        self.assertIn("$args[0]", script)

    def test_ps1_command_without_thumbprint_uses_first_code_signing_cert(self):
        with mock.patch.object(signer.shutil, "which", return_value=None):
            cmd = build_ps1_sign_cmd("install.ps1")
        self.assertEqual(cmd[0], "powershell")
        script = cmd[cmd.index("-Command") + 1]
        self.assertIn("-CodeSigningCert", script)
        self.assertIn("Select-Object -First 1", script)

    def test_ssign_cmd_shape_and_no_secrets_in_argv(self):
        cmd = build_ssign_cmd("ssign", ["a.exe", "b.exe"], output_dir="out", backup=True)
        self.assertEqual(cmd, ["ssign", "-o", "out", "--backup", "a.exe", "b.exe"])
        joined = " ".join(cmd)
        for secret in ("CERTUM_EMAIL", "CERTUM_OTP", "CERTUM_TOKEN"):
            self.assertNotIn(secret, joined)

    def test_ssign_cmd_minimal(self):
        cmd = build_ssign_cmd("ssign", [Path("a.exe")])
        self.assertEqual(cmd, ["ssign", "a.exe"])


class ValidateSsignEnvTests(unittest.TestCase):
    def test_missing_everything(self):
        with self.assertRaises(ValueError) as ctx:
            validate_ssign_env({})
        self.assertIn("CERTUM_EMAIL", str(ctx.exception))
        self.assertIn("CERTUM_OTP or CERTUM_TOKEN", str(ctx.exception))

    def test_missing_token(self):
        with self.assertRaises(ValueError):
            validate_ssign_env({"CERTUM_EMAIL": "a@b.c"})

    def test_empty_values_count_as_missing(self):
        with self.assertRaises(ValueError):
            validate_ssign_env({"CERTUM_EMAIL": " ", "CERTUM_TOKEN": "  "})

    def test_otp_accepted(self):
        env = validate_ssign_env({"CERTUM_EMAIL": "a@b.c", "CERTUM_OTP": "seed"})
        self.assertEqual(env["CERTUM_EMAIL"], "a@b.c")

    def test_token_accepted(self):
        env = validate_ssign_env({"CERTUM_EMAIL": "a@b.c", "CERTUM_TOKEN": "123456"})
        self.assertEqual(env["CERTUM_TOKEN"], "123456")

    def test_defaults_to_os_environ(self):
        with mock.patch.dict(os.environ, {"CERTUM_EMAIL": "x@y.z", "CERTUM_OTP": "s"}):
            self.assertEqual(validate_ssign_env()["CERTUM_EMAIL"], "x@y.z")


class SignFilesTests(unittest.TestCase):
    def test_dry_run_signtool_builds_without_executing(self):
        cfg = SignConfig(backend="signtool", thumbprint="ABC")
        with mock.patch.object(signer, "find_signtool", return_value="C:/signtool.exe"):
            with mock.patch.object(signer.subprocess, "run") as run:
                results = sign_files(["dist/app.exe"], cfg, dry_run=True)
        run.assert_not_called()
        self.assertEqual(len(results), 1)
        res = results[0]
        self.assertTrue(res["dry_run"])
        self.assertEqual(res["returncode"], 0)
        self.assertEqual(res["backend"], "signtool")
        self.assertEqual(res["file"], "dist/app.exe")
        self.assertEqual(res["files"], ["dist/app.exe"])
        self.assertIn("/sha1", res["command"])
        self.assertEqual(res["stdout"], "")
        self.assertEqual(res["stderr"], "")

    def test_dry_run_ssign_batches_all_files(self):
        cfg = SignConfig(backend="ssign")
        with mock.patch.object(signer, "find_ssign", return_value="ssign"):
            with mock.patch.object(signer.subprocess, "run") as run:
                results = sign_files(["a.exe", "b.exe"], cfg, dry_run=True, backup=True)
        run.assert_not_called()
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["files"], ["a.exe", "b.exe"])
        self.assertEqual(results[0]["command"], ["ssign", "--backup", "a.exe", "b.exe"])

    def test_ssign_executes_with_credentials_in_env_only(self):
        cfg = SignConfig(backend="ssign")
        captured = {}

        def fake_run(cmd, **kwargs):
            captured["cmd"] = cmd
            captured["kwargs"] = kwargs
            return _completed(cmd, 0, "signed", "")

        env = {"CERTUM_EMAIL": "a@b.c", "CERTUM_TOKEN": "123456"}
        with mock.patch.object(signer, "find_ssign", return_value="ssign"):
            with mock.patch.object(signer.subprocess, "run", side_effect=fake_run):
                results = sign_files(["a.exe"], cfg, env=env)

        self.assertEqual(results[0]["returncode"], 0)
        self.assertEqual(results[0]["stdout"], "signed")
        self.assertFalse(results[0]["dry_run"])

        argv = " ".join(captured["cmd"])
        for secret in ("CERTUM_EMAIL", "CERTUM_OTP", "CERTUM_TOKEN", "a@b.c", "123456"):
            self.assertNotIn(secret, argv)

        passed_env = captured["kwargs"]["env"]
        self.assertEqual(passed_env["CERTUM_EMAIL"], "a@b.c")
        self.assertEqual(passed_env["CERTUM_TOKEN"], "123456")

    def test_ssign_missing_env_raises_before_running(self):
        cfg = SignConfig(backend="ssign")
        with mock.patch.object(signer, "find_ssign", return_value="ssign"):
            with mock.patch.object(signer.subprocess, "run") as run:
                with self.assertRaises(ValueError):
                    sign_files(["a.exe"], cfg, env={})
        run.assert_not_called()

    def test_ps1_goes_through_powershell(self):
        cfg = SignConfig(backend="signtool")
        captured = {}

        def fake_run(cmd, **kwargs):
            captured["cmd"] = cmd
            return _completed(cmd, 0)

        with mock.patch.object(signer, "find_signtool", return_value="C:/signtool.exe"):
            with mock.patch.object(signer, "_powershell_shell", return_value="pwsh"):
                with mock.patch.object(signer.subprocess, "run", side_effect=fake_run):
                    results = sign_files(["setup.ps1"], cfg)

        self.assertEqual(results[0]["backend"], "powershell")
        self.assertEqual(captured["cmd"][0], "pwsh")

    def test_missing_signtool_raises(self):
        cfg = SignConfig(backend="signtool")
        with mock.patch.object(signer, "find_signtool", return_value=None):
            with self.assertRaises(FileNotFoundError):
                sign_files(["a.exe"], cfg, dry_run=True)

    def test_missing_ssign_raises(self):
        cfg = SignConfig(backend="ssign")
        with mock.patch.object(signer, "find_ssign", return_value=None):
            with self.assertRaises(FileNotFoundError):
                sign_files(["a.exe"], cfg, dry_run=True)


class VerifyFileTests(unittest.TestCase):
    def test_windows_signtool_success(self):
        with mock.patch.object(signer, "find_signtool", return_value="C:/signtool.exe"):
            with mock.patch.object(
                signer, "_run", return_value=_completed([], 0, "Verified", "")
            ):
                res = verify_file("app.exe", platform_name="win32")
        self.assertTrue(res["ok"])
        self.assertEqual(res["method"], "signtool")
        self.assertEqual(
            res["command"], ["C:/signtool.exe", "verify", "/pa", "/v", "app.exe"]
        )

    def test_windows_signtool_failure(self):
        with mock.patch.object(signer, "find_signtool", return_value="C:/signtool.exe"):
            with mock.patch.object(
                signer, "_run", return_value=_completed([], 1, "", "not signed")
            ):
                res = verify_file("app.exe", platform_name="win32")
        self.assertFalse(res["ok"])
        self.assertEqual(res["returncode"], 1)
        self.assertEqual(res["stderr"], "not signed")

    def test_windows_powershell_fallback(self):
        captured = {}

        def fake_run(cmd, **kwargs):
            captured["cmd"] = cmd
            return _completed(cmd, 0, "Valid\n", "")

        with mock.patch.object(signer, "find_signtool", return_value=None):
            with mock.patch.object(signer, "_powershell_shell", return_value="pwsh"):
                with mock.patch.object(signer, "_run", side_effect=fake_run):
                    res = verify_file("app.exe", platform_name="win32")
        self.assertTrue(res["ok"])
        self.assertEqual(res["method"], "powershell")
        self.assertIn("Get-AuthenticodeSignature", captured["cmd"][-2])
        self.assertEqual(captured["cmd"][-1], "app.exe")

    def test_windows_powershell_invalid_status(self):
        with mock.patch.object(signer, "find_signtool", return_value=None):
            with mock.patch.object(signer, "_powershell_shell", return_value="pwsh"):
                with mock.patch.object(
                    signer, "_run", return_value=_completed([], 1, "NotSigned\n", "")
                ):
                    res = verify_file("app.exe", platform_name="win32")
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], "NotSigned")

    def test_non_windows_osslsigncode(self):
        with mock.patch.object(signer.shutil, "which", return_value="/usr/bin/osslsigncode"):
            with mock.patch.object(signer, "_run", return_value=_completed([], 0, "ok", "")):
                res = verify_file("app.exe", platform_name="linux")
        self.assertTrue(res["ok"])
        self.assertEqual(res["method"], "osslsigncode")
        self.assertEqual(res["command"], ["/usr/bin/osslsigncode", "verify", "app.exe"])

    def test_non_windows_without_osslsigncode_reports_error(self):
        with mock.patch.object(signer.shutil, "which", return_value=None):
            res = verify_file("app.exe", platform_name="linux")
        self.assertFalse(res["ok"])
        self.assertEqual(res["method"], "osslsigncode")
        self.assertIn("osslsigncode", res["error"])


if __name__ == "__main__":
    unittest.main()
