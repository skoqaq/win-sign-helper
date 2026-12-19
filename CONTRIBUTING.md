# Contribute to win-sign-helper

## Design principles

- **Zero third-party runtime dependencies**: the package uses Python 3.10+
  standard library modules only. Before you add a dependency, discuss the
  change in an issue.
- **Cross-platform clarity**: Windows-only features (`signtool.exe`, PowerShell
  `.ps1` signing, and the Explorer context menu) degrade cleanly or are testable
  through mocks on Linux and macOS.
- **No secrets on disk or in argv**: pass `CERTUM_OTP`, `CERTUM_TOKEN`, and
  `WIN_SIGN_REMOTE_TOKEN` only through environment variables. Never write them
  to `~/.win-sign-helper.json`, and never include them in `--json` output or
  audit logs.

## Development setup

1. Clone the repository and install the package in editable mode:

   ```bash
   git clone https://github.com/skoqaq/win-sign-helper.git
   cd win-sign-helper
   python -m pip install -e .
   ```

2. Run the full unit test suite (Windows, Linux, or macOS):

   ```bash
   python -B -m unittest discover -s tests -v
   ```

3. Check CLI diagnostics without touching live signing credentials:

   ```bash
   win-sign-helper doctor --json
   ```

## Pull request guidelines

1. Open or reference an issue for new features or behavioral changes.
2. Keep each commit focused and well-scoped. Write commit messages in English
   with a Conventional Commits prefix (`feat:`, `fix:`, `docs:`, or `test:`).
3. Add or update unit tests under `tests/` for every code change, and run the
   full test suite before you push.
4. If you add CLI flags, environment variables, or configuration fields, update
   `README.md` and `README.ZH.MD`.
5. Never include real certificates, TOTP seeds, Bearer tokens, or private logs
   in commits, pull request descriptions, or test fixtures.
