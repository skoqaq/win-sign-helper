# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.3.x` | Yes |
| `< 0.3.0` | No (please upgrade to the latest release) |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Instead, report them privately via one of the following channels:

1. **GitHub Security Advisories** (preferred):
   https://github.com/skoqaq/win-sign-helper/security/advisories/new
2. **Email**: `security-notice@corp.sko.pm`

Please include:
- A description of the vulnerability and its potential impact.
- Steps to reproduce or a minimal proof of concept.
- Affected version(s), OS, and backend (`signtool`, `ssign`, or `remote`).

You can expect an initial acknowledgment within 72 hours and a coordinated
remediation plan before public disclosure.

## Credential & Deployment Best Practices

- Never commit `CERTUM_OTP`, `CERTUM_TOKEN`, `WIN_SIGN_REMOTE_TOKEN`, or
  `WIN_SIGN_REMOTE_TOKENS` to a repository or store them in
  `~/.win-sign-helper.json`.
- In GitHub Actions, protect cloud-signing secrets inside a dedicated
  Environment (such as `signing`) with **Required reviewers** enabled, and do
  not run `pull_request_target` on untrusted PR code.
- When running `win-sign-helper serve`, bind to `127.0.0.1` behind an HTTPS
  reverse proxy (such as Nginx) and enable `--audit-log`. Do not expose
  `--allow-no-auth` outside loopback interfaces.
