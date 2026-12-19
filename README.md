# win-sign-helper

English | [简体中文](README.ZH.MD)

`win-sign-helper` is a Windows Authenticode and GPG release-signing helper. It supports two Authenticode backends: the local Windows SDK `signtool.exe` (SimplySign Desktop or local certificates), and headless Certum SimplySign cloud signing through [`Le-Syl21/ssign`](https://github.com/Le-Syl21/ssign). It also generates `SHA256SUMS.txt` manifests with GPG detached `.asc` signatures, provides a minimal Tkinter GUI, and integrates with the Windows Explorer context menu through HKCU registry entries.

## Features

- **Dual Authenticode backends**:
  - `signtool`: discovers the newest Windows Kits 10 `signtool.exe` (x64/arm64/x86) and signs with an RFC 3161 timestamp (`http://time.certum.pl` by default). It also signs PowerShell `.ps1` scripts through `signtool` or `Set-AuthenticodeSignature`.
  - `ssign`: performs headless Certum SimplySign cloud signing over HTTPS on Windows, Linux, and macOS through [`Le-Syl21/ssign`](https://github.com/Le-Syl21/ssign). The credentials `CERTUM_EMAIL`, `CERTUM_OTP`, and `CERTUM_TOKEN` pass strictly through environment variables, never through command-line arguments.
- **Verification**: verifies signatures with `signtool verify /pa /v` (or PowerShell `Get-AuthenticodeSignature`) on Windows, and with `osslsigncode verify` on Linux and macOS.
- **Release bundling**: generates standard `SHA256SUMS.txt` manifests and GPG detached signatures (`--armor --detach-sign`), and retries automatically after Windows `keyboxd` failures.
- **Content-addressed signing cache**: avoids re-signing unchanged binaries across incremental builds. In `full` mode, the tool restores cached signed blobs by unsigned SHA-256 and skips already-signed files; in `hash-only` mode, it skips already-signed files without storing blobs.
- **Directory scanning and `--skip-signed`**: pass unpacked directories with `-r` / `--recursive`, `--extensions`, `--exclude`, and `--skip-signed`. Valid upstream third-party signatures stay untouched.
- **TSA fallback and retries**: set `--fallback-timestamp-url`, `--retries`, and `--retry-delay` with exponential backoff to handle transient RFC 3161 TSA or network errors in CI.
- **GUI and Explorer context menu**: launch the optional Tkinter GUI with `win-sign-helper gui`, or add right-click signing to Windows Explorer with `win-sign-helper context-menu install` (HKCU scope, no administrator rights required).

## Installation

```bash
pip install .
```

## Quick start

```bash
# Inspect detected tools and environment status
win-sign-helper doctor

# Sign locally with Windows SDK signtool + verify + SHA256SUMS.txt + GPG .asc
win-sign-helper sign dist/app.exe --verify --checksums --gpg-sign

# Sign headlessly with Certum SimplySign (ssign) using environment variables
export CERTUM_EMAIL="you@example.com"
export CERTUM_TOKEN="123456"   # or CERTUM_OTP for CI automation
win-sign-helper sign --backend ssign dist/app.exe

# Generate SHA256SUMS.txt and sign it with GPG
win-sign-helper bundle dist/app.exe --out SHA256SUMS.txt --gpg-sign

# Launch the minimal GUI
win-sign-helper gui

# Sign with a local or CI hash cache to skip unchanged DLLs and EXEs
win-sign-helper sign dist/*.exe dist/*.dll --cache-dir .sign-cache --verify

# Recursively sign an unpacked Electron directory, skipping existing valid signatures
win-sign-helper sign dist/win-unpacked -r --skip-signed --exclude "Uninstall*" \
  --fallback-timestamp-url http://timestamp.digicert.com --retries 2 --cache-dir .sign-cache --verify

# Inspect, prune, or clear the signing cache
win-sign-helper cache stats --cache-dir .sign-cache
win-sign-helper cache prune --cache-dir .sign-cache --max-mb 256
win-sign-helper cache clear --cache-dir .sign-cache
```

## Multi-file signing cache (GitHub Actions example)

Electron and desktop apps (for example, Clash for Windows or ClashModern) ship many unchanged helper DLLs and EXEs across releases. For such projects, enable `WIN_SIGN_CACHE_DIR` with `actions/cache`:

```yaml
- name: Restore signing hash cache
  uses: actions/cache@v4
  with:
    path: .sign-cache
    key: win-sign-cache-${{ runner.os }}-${{ hashFiles('dist/**/*.exe', 'dist/**/*.dll') }}
    restore-keys: |
      win-sign-cache-${{ runner.os }}-

- name: Sign release binaries
  env:
    WIN_SIGN_CACHE_DIR: .sign-cache
    WIN_SIGN_CACHE_MODE: full
    CERTUM_EMAIL: ${{ secrets.CERTUM_EMAIL }}
    CERTUM_OTP: ${{ secrets.CERTUM_OTP }}
  run: |
    win-sign-helper sign --backend ssign dist/*.exe dist/*.dll --verify --checksums
```

## GitHub Actions `signing` environment setup

The repository includes `.github/workflows/ssign-cloud-test.yml`, which tests cloud signing with `ssign` in GitHub Actions without storing long-lived secrets at the repository root. To set up the environment:

1. Open **Settings -> Environments -> `signing`**.
2. If manual approval is desired, enable **Required reviewers** and add the repository owner so every cloud signing run requires approval.
3. Add the following **Environment secrets**:
   - `CERTUM_EMAIL`: your Certum SimplySign account email.
   - `CERTUM_OTP`: your Base32 TOTP seed (or `otpauth://` URI). **Warning:** Never store `CERTUM_OTP` in repository files or commit history.
4. Trigger **Actions -> SimplySign (ssign) Cloud Signing Test & Release -> Run workflow**, or push a `v*` tag.

## Remote signing server and client (`serve` and `--backend remote`)

Keep `CERTUM_OTP` or hardware certificates on your own host or VPS, and issue revocable Bearer tokens to CI or local machines:

```powershell
# On the signing host (for example, a headless Linux VPS with ssign, or Windows with signtool)
$env:WIN_SIGN_REMOTE_TOKEN = "your-long-random-token"
win-sign-helper serve --host 127.0.0.1 --port 8787 --backend ssign --cache-dir /var/cache/win-sign --audit-log /var/log/win-sign-audit.jsonl

# On the client (full-file mode, or digest mode via signtool /dg + /ds + /di when the server runs signtool)
$env:WIN_SIGN_REMOTE_TOKEN = "your-long-random-token"
win-sign-helper sign --backend remote --remote-url https://sign.example.com --remote-mode auto dist/app.exe --verify
```

- Set `WIN_SIGN_REMOTE_URL`, `WIN_SIGN_REMOTE_MODE` (`auto`, `digest`, or `file`), `WIN_SIGN_REMOTE_TIMEOUT`, and `WIN_SIGN_REMOTE_CERT` through environment variables or `~/.win-sign-helper.json`.
- The tool reads `WIN_SIGN_REMOTE_TOKEN` and `WIN_SIGN_REMOTE_TOKENS` only from process environment variables and never persists them to disk.
- If you serve over a network, expose `127.0.0.1:8787` behind HTTPS through a reverse proxy such as Nginx.
