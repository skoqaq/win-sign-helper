# win-sign-helper

English | [简体中文](README.ZH.MD)

Windows Authenticode + GPG release signing helper supporting both local Windows SDK `signtool.exe` (SimplySign Desktop / local certs) and headless [`Le-Syl21/ssign`](https://github.com/Le-Syl21/ssign) Certum SimplySign cloud signing, with `SHA256SUMS.txt` + GPG detached `.asc` bundling, a minimal Tkinter GUI, and Windows Explorer HKCU context menu integration.

## Features

- **Dual Authenticode backends**:
  - `signtool`: Auto-discovers the newest Windows Kits 10 `signtool.exe` (x64/arm64/x86) and signs with RFC 3161 timestamping (`http://time.certum.pl` by default). Also supports PowerShell `.ps1` scripts via `signtool` or `Set-AuthenticodeSignature`.
  - `ssign`: Headless Certum SimplySign cloud signing over HTTPS via [`Le-Syl21/ssign`](https://github.com/Le-Syl21/ssign) on Windows, Linux, and macOS. Credentials (`CERTUM_EMAIL`, `CERTUM_OTP`, `CERTUM_TOKEN`) are passed strictly via environment variables, never CLI arguments.
- **Verification**: Verifies signatures via `signtool verify /pa /v` (or PowerShell `Get-AuthenticodeSignature`) on Windows and `osslsigncode verify` on Linux/macOS.
- **Release bundling**: Generates standard `SHA256SUMS.txt` manifests and GPG detached signatures (`--armor --detach-sign`), with automatic Windows `keyboxd` recovery retry.
- **Content-addressed signing cache**: Avoids re-signing unchanged binaries across incremental builds (`full` mode restores cached signed blobs by unsigned SHA-256 and skips already-signed files; `hash-only` mode skips already-signed files without storing blobs).
- **Directory scanning & `--skip-signed`**: Pass unpacked directories directly with `-r` / `--recursive`, `--extensions`, `--exclude`, and `--skip-signed` to leave valid upstream third-party signatures untouched.
- **TSA fallback & retries**: Configure `--fallback-timestamp-url` and `--retries` / `--retry-delay` with exponential backoff to handle transient RFC 3161 TSA or network errors in CI.
- **GUI & Explorer Context Menu**: Optional Tkinter GUI (`win-sign-helper gui`) and HKCU-scoped right-click signing (`win-sign-helper context-menu install`).

## Installation

```bash
pip install .
```

## Quick Start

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

# Launch minimal GUI
win-sign-helper gui

# Sign with a local/CI hash cache to skip unchanged DLLs/EXEs
win-sign-helper sign dist/*.exe dist/*.dll --cache-dir .sign-cache --verify

# Recursively sign an unpacked Electron directory, skipping existing valid signatures
win-sign-helper sign dist/win-unpacked -r --skip-signed --exclude "Uninstall*" \
  --fallback-timestamp-url http://timestamp.digicert.com --retries 2 --cache-dir .sign-cache --verify

# Inspect, prune, or clear the signing cache
win-sign-helper cache stats --cache-dir .sign-cache
win-sign-helper cache prune --cache-dir .sign-cache --max-mb 256
win-sign-helper cache clear --cache-dir .sign-cache
```

## Multi-File Signing Cache (GitHub Actions Example)

For Electron / desktop apps (such as Clash for Windows or ClashModern) that ship many unchanged helper DLLs/EXEs across releases, enable `WIN_SIGN_CACHE_DIR` with `actions/cache`:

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

## GitHub Actions `signing` Environment Setup

The repository includes `.github/workflows/ssign-cloud-test.yml` to test cloud signing with `ssign` in GitHub Actions without storing long-lived secrets at the repository root:

1. Open **Settings -> Environments -> `signing`**.
2. Optionally enable **Required reviewers** and add the repository owner so every cloud signing run requires manual approval.
3. Add the following **Environment secrets**:
   - `CERTUM_EMAIL`: Your Certum SimplySign account email.
   - `CERTUM_OTP`: Your Base32 TOTP seed (or `otpauth://` URI). Never store `CERTUM_OTP` in repository files or commit history.
4. Trigger **Actions -> SimplySign (ssign) Cloud Signing Test & Release -> Run workflow** (or push a `v*` tag).

## Remote Signing Server & Client (`serve` / `--backend remote`)

Keep `CERTUM_OTP` or hardware certificates on your own host/VPS and issue revocable Bearer tokens to CI or local machines:

```powershell
# On the signing host (e.g. headless Linux VPS with ssign, or Windows with signtool)
$env:WIN_SIGN_REMOTE_TOKEN = "your-long-random-token"
win-sign-helper serve --host 127.0.0.1 --port 8787 --backend ssign --cache-dir /var/cache/win-sign --audit-log /var/log/win-sign-audit.jsonl

# On the client (full-file mode, or digest mode via signtool /dg + /ds + /di when server runs signtool)
$env:WIN_SIGN_REMOTE_TOKEN = "your-long-random-token"
win-sign-helper sign --backend remote --remote-url https://sign.example.com --remote-mode auto dist/app.exe --verify
```

- `WIN_SIGN_REMOTE_URL`, `WIN_SIGN_REMOTE_MODE` (`auto` | `digest` | `file`), `WIN_SIGN_REMOTE_TIMEOUT`, and `WIN_SIGN_REMOTE_CERT` can be configured via env or `~/.win-sign-helper.json`.
- `WIN_SIGN_REMOTE_TOKEN` / `WIN_SIGN_REMOTE_TOKENS` are only read from process environment variables and never persisted to disk.
- Expose `127.0.0.1:8787` behind HTTPS (such as Nginx reverse proxy) when serving over the network.
