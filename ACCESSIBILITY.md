# Accessibility statement

`win-sign-helper` supports assistive technologies, terminal workflows, and
automation pipelines.

## Supported environments

- **CLI (`win-sign-helper`)**: works in Windows, Linux, and macOS terminals
  (PowerShell 7, Windows Terminal, bash, and zsh).
  - All primary subcommands (`sign`, `verify`, `bundle`, `doctor`, and `cache`)
    accept `--json` for structured machine-readable output.
  - Plain-text output avoids ANSI color-only status cues and returns explicit
    exit codes: `0` for success and non-zero for errors.
- **GUI (`win-sign-helper gui`)**: built with the Python standard library
  `tkinter` and `ttk` on Windows, Linux, and macOS desktop environments.

## Known limitations

- The `tkinter` GUI relies on the platform Tk accessibility bridge (MSAA and
  UIA on Windows, AT-SPI on Linux, and NSAccessibility on macOS). Screen-reader
  support for custom widget layouts is limited on some Linux desktops.
- If you rely on a screen reader, high contrast, or keyboard-only workflows,
  use the CLI with `--json` or plain-text output. The CLI provides feature
  parity for signing, verification, caching, and remote serving.

## Report accessibility barriers

If you encounter an accessibility barrier in the CLI, the GUI, or the
documentation, [open an issue](https://github.com/skoqaq/win-sign-helper/issues)
or email `sko@corp.sko.pm`. Include your operating system, assistive
technology, and reproduction steps.
