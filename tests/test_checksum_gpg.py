"""Unit tests for win_sign_helper.checksum and win_sign_helper.gpg_sign."""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from win_sign_helper import gpg_sign
from win_sign_helper.checksum import sha256_file, verify_sha256sums, write_sha256sums
from win_sign_helper.gpg_sign import gpg_detach_sign, gpg_verify

EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def _completed(cmd, returncode=0, stdout="", stderr=""):
    return subprocess.CompletedProcess(cmd, returncode, stdout, stderr)


class ChecksumTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)

    def _write(self, name: str, data: bytes) -> Path:
        path = self.dir / name
        path.write_bytes(data)
        return path

    def test_sha256_file_known_digest(self):
        path = self._write("empty.bin", b"")
        self.assertEqual(sha256_file(path), EMPTY_SHA256)

    def test_sha256_file_multibyte_streaming(self):
        data = b"x" * (3 * 1024 * 1024)  # exceeds the 1 MiB chunk size
        path = self._write("big.bin", data)
        import hashlib

        self.assertEqual(sha256_file(path), hashlib.sha256(data).hexdigest())

    def test_write_and_verify_roundtrip_sorted_by_basename(self):
        b = self._write("b.txt", b"bee")
        a = self._write("a.txt", b"ay")
        out = self.dir / "SHA256SUMS.txt"

        write_sha256sums([b, a], out)

        lines = out.read_bytes().decode("utf-8").splitlines()
        self.assertEqual(len(lines), 2)
        self.assertTrue(lines[0].endswith("  a.txt"))
        self.assertTrue(lines[1].endswith("  b.txt"))
        self.assertNotIn(b"\r", out.read_bytes())
        self.assertFalse(out.read_bytes().startswith(b"\xef\xbb\xbf"))

        all_ok, results = verify_sha256sums(out)
        self.assertTrue(all_ok)
        self.assertEqual([r["file"] for r in results], ["a.txt", "b.txt"])
        self.assertTrue(all(r["ok"] for r in results))
        self.assertTrue(all(r["error"] is None for r in results))
        self.assertEqual(results[0]["actual"], sha256_file(a))

    def test_verify_detects_tampering(self):
        path = self._write("app.exe", b"original")
        out = self.dir / "SHA256SUMS.txt"
        write_sha256sums([path], out)

        path.write_bytes(b"tampered")

        all_ok, results = verify_sha256sums(out)
        self.assertFalse(all_ok)
        self.assertFalse(results[0]["ok"])
        self.assertEqual(results[0]["file"], "app.exe")
        self.assertNotEqual(results[0]["expected"], results[0]["actual"])

    def test_verify_reports_missing_file(self):
        path = self._write("gone.bin", b"data")
        out = self.dir / "SHA256SUMS.txt"
        write_sha256sums([path], out)
        path.unlink()

        all_ok, results = verify_sha256sums(out)
        self.assertFalse(all_ok)
        self.assertIsNone(results[0]["actual"])
        self.assertFalse(results[0]["ok"])
        self.assertIsInstance(results[0]["error"], str)

    def test_verify_uses_explicit_base_dir(self):
        path = self._write("app.exe", b"data")
        out = self.dir / "SHA256SUMS.txt"
        write_sha256sums([path], out)

        elsewhere = self.dir / "other"
        elsewhere.mkdir()
        (elsewhere / "app.exe").write_bytes(b"data")

        all_ok, _ = verify_sha256sums(out, base_dir=elsewhere)
        self.assertTrue(all_ok)

    def test_verify_ignores_blank_and_comment_lines(self):
        path = self._write("app.exe", b"data")
        out = self.dir / "SHA256SUMS.txt"
        write_sha256sums([path], out)
        with open(out, "a", encoding="utf-8", newline="\n") as handle:
            handle.write("\n# comment\n")

        all_ok, results = verify_sha256sums(out)
        self.assertTrue(all_ok)
        self.assertEqual(len(results), 1)


class GpgSignTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)
        self.file = self.dir / "SHA256SUMS.txt"
        self.file.write_text("digest  app.exe\n", encoding="utf-8")

        patcher = mock.patch.object(gpg_sign, "find_gpg", return_value="gpg")
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_detach_sign_armored(self):
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(cmd)
            return _completed(cmd, 0)

        with mock.patch.object(gpg_sign.subprocess, "run", side_effect=fake_run):
            out = gpg_detach_sign(self.file, key_id="KEYID")

        self.assertEqual(out, self.dir / "SHA256SUMS.txt.asc")
        self.assertEqual(
            calls[0],
            [
                "gpg",
                "--batch",
                "--yes",
                "--armor",
                "--detach-sign",
                "--local-user",
                "KEYID",
                "-o",
                str(out),
                str(self.file),
            ],
        )

    def test_detach_sign_binary_without_key(self):
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(cmd)
            return _completed(cmd, 0)

        with mock.patch.object(gpg_sign.subprocess, "run", side_effect=fake_run):
            out = gpg_detach_sign(self.file, armor=False)

        self.assertEqual(out.name, "SHA256SUMS.txt.sig")
        self.assertNotIn("--armor", calls[0])
        self.assertNotIn("--local-user", calls[0])
        self.assertIn("--detach-sign", calls[0])

    def test_detach_sign_keyboxd_recovery_retries_once(self):
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(cmd)
            if len(calls) == 1:
                return _completed(cmd, 2, "", "gpg: error reading keybox: IPC error (keyboxd)")
            return _completed(cmd, 0)

        with mock.patch.object(gpg_sign.subprocess, "run", side_effect=fake_run):
            with mock.patch.object(gpg_sign, "_kill_keyboxd") as kill:
                out = gpg_detach_sign(self.file)

        kill.assert_called_once_with("gpg")
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0], calls[1])
        self.assertEqual(out.name, "SHA256SUMS.txt.asc")

    def test_detach_sign_keyboxd_recovery_is_case_insensitive(self):
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(cmd)
            if len(calls) == 1:
                return _completed(cmd, 2, "", "KEYBOXD is unavailable")
            return _completed(cmd, 0)

        with mock.patch.object(gpg_sign.subprocess, "run", side_effect=fake_run):
            with mock.patch.object(gpg_sign, "_kill_keyboxd") as kill:
                gpg_detach_sign(self.file)
        kill.assert_called_once()
        self.assertEqual(len(calls), 2)

    def test_detach_sign_raises_after_retry_still_failing(self):
        def fake_run(cmd, **kwargs):
            return _completed(cmd, 2, "", "gpg: signing failed: No secret key")

        with mock.patch.object(gpg_sign.subprocess, "run", side_effect=fake_run):
            with mock.patch.object(gpg_sign, "_kill_keyboxd") as kill:
                with self.assertRaises(RuntimeError) as ctx:
                    gpg_detach_sign(self.file)
        kill.assert_not_called()
        self.assertIn("No secret key", str(ctx.exception))

    def test_detach_sign_raises_after_keyboxd_retry_exhausted(self):
        def fake_run(cmd, **kwargs):
            return _completed(cmd, 2, "", "keyboxd still broken")

        with mock.patch.object(gpg_sign.subprocess, "run", side_effect=fake_run):
            with mock.patch.object(gpg_sign, "_kill_keyboxd") as kill:
                with self.assertRaises(RuntimeError):
                    gpg_detach_sign(self.file)
        kill.assert_called_once()

    def test_kill_keyboxd_uses_sibling_gpgconf(self):
        gpg_exe = self.dir / "gpg.exe"
        gpg_exe.write_text("", encoding="utf-8")
        gpgconf = self.dir / "gpgconf.exe"
        gpgconf.write_text("", encoding="utf-8")

        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(cmd)
            return _completed(cmd, 0)

        with mock.patch.object(gpg_sign.subprocess, "run", side_effect=fake_run):
            gpg_sign._kill_keyboxd(str(gpg_exe))

        self.assertEqual(calls[0][1:], ["--kill", "keyboxd"])
        self.assertEqual(Path(calls[0][0]).name, "gpgconf.exe")

    def test_verify_success(self):
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(cmd)
            return _completed(cmd, 0, "", "gpg: Good signature")

        sig = self.dir / "SHA256SUMS.txt.asc"
        with mock.patch.object(gpg_sign.subprocess, "run", side_effect=fake_run):
            res = gpg_verify(sig, self.file)

        self.assertTrue(res["ok"])
        self.assertEqual(res["returncode"], 0)
        self.assertIn("Good signature", res["stderr"])
        self.assertEqual(calls[0], ["gpg", "--batch", "--verify", str(sig), str(self.file)])

    def test_verify_without_file_uses_signature_metadata(self):
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(cmd)
            return _completed(cmd, 0)

        sig = self.dir / "SHA256SUMS.txt.asc"
        with mock.patch.object(gpg_sign.subprocess, "run", side_effect=fake_run):
            gpg_verify(sig)
        self.assertEqual(calls[0], ["gpg", "--batch", "--verify", str(sig)])

    def test_verify_failure(self):
        def fake_run(cmd, **kwargs):
            return _completed(cmd, 1, "", "gpg: BAD signature")

        with mock.patch.object(gpg_sign.subprocess, "run", side_effect=fake_run):
            res = gpg_verify(self.dir / "x.asc", self.file)
        self.assertFalse(res["ok"])
        self.assertEqual(res["returncode"], 1)
        self.assertIn("BAD signature", res["stderr"])

    def test_verify_keyboxd_recovery(self):
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(cmd)
            if len(calls) == 1:
                return _completed(cmd, 2, "", "keyboxd IPC error")
            return _completed(cmd, 0)

        with mock.patch.object(gpg_sign.subprocess, "run", side_effect=fake_run):
            with mock.patch.object(gpg_sign, "_kill_keyboxd") as kill:
                res = gpg_verify(self.dir / "x.asc", self.file)
        kill.assert_called_once()
        self.assertTrue(res["ok"])
        self.assertEqual(len(calls), 2)

    def test_missing_gpg_raises(self):
        with mock.patch.object(gpg_sign, "find_gpg", return_value=None):
            with self.assertRaises(FileNotFoundError):
                gpg_detach_sign(self.file)


if __name__ == "__main__":
    unittest.main()
