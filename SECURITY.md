# Security policy

## Supported versions

| Version | Supported |
| :--- | :--- |
| `0.3.x` | Yes |
| `< 0.3.0` | No. Upgrade to the latest release. |

## Report a vulnerability

**Do not** report security vulnerabilities through public GitHub issues.

Report vulnerabilities privately through either of the following channels:

1. **[GitHub Security Advisories](https://github.com/skoqaq/win-sign-helper/security/advisories/new)** (preferred)
2. Email `security-notice@corp.sko.pm`

Include the following information:

- A description of the vulnerability and its potential impact.
- Steps to reproduce, or a minimal proof of concept.
- The affected versions, operating system, and backend (`signtool`, `ssign`, or
  `remote`).

You receive an initial acknowledgment within 72 hours and a coordinated
remediation plan before public disclosure.

## Credential and deployment best practices

- Never commit `CERTUM_OTP`, `CERTUM_TOKEN`, `WIN_SIGN_REMOTE_TOKEN`, or
  `WIN_SIGN_REMOTE_TOKENS` to a repository, and never store them in
  `~/.win-sign-helper.json`.
- In GitHub Actions, keep cloud-signing secrets in a dedicated environment (for
  example, `signing`) with **Required reviewers** enabled, and do not run
  `pull_request_target` against untrusted pull request code.
- If you run `win-sign-helper serve`, bind to `127.0.0.1` behind an HTTPS
  reverse proxy (for example, Nginx) and enable `--audit-log`. Never expose
  `--allow-no-auth` beyond loopback interfaces.
