# win-sign-helper

English | [简体中文](README.ZH.MD)

Windows Authenticode + GPG release signing helper supporting both local Windows SDK `signtool.exe` (SimplySign Desktop / local certs) and headless [`Le-Syl21/ssign`](https://github.com/Le-Syl21/ssign) Certum SimplySign cloud signing, with `SHA256SUMS.txt` + GPG detached `.asc` bundling, a minimal Tkinter GUI, and Windows Explorer HKCU context menu integration.

## Features

- **Dual Authenticode backends**:
  - `signtool`: Auto-discovers the newest Windows Kits 10 `signtool.exe` (x64/arm64/x86) and signs with RFC 3161 timestamping (`http://time.certum.pl` by default). Also supports PowerShell `.ps1` scripts via `signtool` or `Set-AuthenticodeSignature`.
  - `ssign`: Headless Certum SimplySign cloud signing over HTTPS via [`Le-Syl21/ssign`](https://github.com/Le-Syl21/ssign) on Windows, Linux, and macOS. Credentials (`CERTUM_EMAIL`, `CERTUM_OTP`, `CERTUM_TOKEN`) are passed strictly via environment variables, never CLI arguments.
- **Verification**: Verifies signatures via `signtool verify /pa /v` (or PowerShell `Get-AuthenticodeSignature`) on Windows and `osslsigncode verify` on Linux/macOS.
- **Release bundling**: Generates standard `SHA256SUMS.txt` manifests and GPG detached signatures (`--armor --detach-sign`), with automatic Windows `keyboxd` recovery retry.
- **GUI & Explorer Context Menu**: Optional Tkinter GUI (`win-sign-helper gui`) and HKCU-scoped right-click signing (`win-sign-helper context-menu install`).

## Installation

```bash
pip install -e .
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
```

## GitHub Actions `signing` Environment Setup

The repository includes `.github/workflows/ssign-cloud-test.yml` to test cloud signing with `ssign` in GitHub Actions without storing long-lived secrets at the repository root:

1. Open **Settings -> Environments -> `signing`**.
2. Optionally enable **Required reviewers** and add the repository owner so every cloud signing run requires manual approval.
3. Add the following **Environment secrets**:
   - `CERTUM_EMAIL`: Your Certum SimplySign account email.
   - `CERTUM_OTP`: Your Base32 TOTP seed (or `otpauth://` URI). Never store `CERTUM_OTP` in repository files or commit history.
4. Trigger **Actions -> SimplySign (ssign) Cloud Signing Test & Release -> Run workflow** (or push a `v*` tag).
