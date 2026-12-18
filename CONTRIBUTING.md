# Contributing to win-sign-helper

Thank you for considering contributing to `win-sign-helper`.

## Design Principles

- **Zero third-party runtime dependencies**: The package uses Python 3.10+
  standard library modules only. Keep new features dependency-free unless
  discussed in an issue first.
- **Cross-platform clarity**: Windows-only features (`signtool.exe`, PowerShell
  `.ps1` signing, Explorer context menu) must degrade cleanly or be testable via
  mocks on Linux and macOS.
- **No secrets on disk or in argv**: Never pass `CERTUM_OTP`, `CERTUM_TOKEN`,
  or `WIN_SIGN_REMOTE_TOKEN` on command lines, never persist them into
  `~/.win-sign-helper.json`, and never log them in `--json` output or audit
  logs.

## Development Setup

```bash
git clone https://github.com/skoqaq/win-sign-helper.git
cd win-sign-helper
python -m pip install -e .
```

Run the full unit test suite (Windows, Linux, or macOS):

```bash
python -B -m unittest discover -s tests -v
```

Check CLI diagnostics without touching live signing credentials:

```bash
win-sign-helper doctor --json
```

## Pull Request Guidelines

1. Open or reference an issue for new features or behavioral changes.
2. Keep commits focused and well-scoped; use clear English commit messages
   (Conventional Commits style such as `feat:`, `fix:`, `docs:`, `test:`).
3. Add or update unit tests under `tests/` for all code changes, and verify the
   entire test suite passes before pushing.
4. Update `README.md` and `README.ZH.MD` when adding CLI flags, environment
   variables, or configuration fields.
5. Never include real certificates, TOTP seeds, Bearer tokens, or private logs
   in commits, PR descriptions, or test fixtures.
