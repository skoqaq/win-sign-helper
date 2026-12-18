# Accessibility Statement

`win-sign-helper` is committed to remaining usable across assistive
technologies, terminal workflows, and automation pipelines.

## Supported Environments

- **CLI (`win-sign-helper`)**: Supported on Windows, Linux, and macOS terminals
  (PowerShell 7, Windows Terminal, bash/zsh).
  - All primary subcommands (`sign`, `verify`, `bundle`, `doctor`, `cache`)
    support `--json` for structured machine-readable output.
  - Plain-text output avoids ANSI color-only status cues and uses explicit
    exit codes (`0` for success, non-zero for errors).
- **GUI (`win-sign-helper gui`)**: Built with Python's standard `tkinter` /
  `ttk` on Windows, Linux, and macOS desktop environments.

## Known Limitations

- The `tkinter` GUI relies on the platform's native Tk accessibility bridge
  (MSAA/UIA on Windows, AT-SPI on Linux, NSAccessibility on macOS), which has
  limited screen-reader support for custom widget layouts on some Linux
  desktops.
- For full screen-reader, high-contrast, and keyboard-only workflows, the CLI
  with `--json` or plain-text output is recommended and provides complete
  feature parity for signing, verification, caching, and remote serving.

## Reporting Accessibility Barriers

If you encounter an accessibility barrier in the CLI, GUI, or documentation,
please open an issue at https://github.com/skoqaq/win-sign-helper/issues or
contact `sko@corp.sko.pm` with details of your operating system, assistive
technology, and reproduction steps.
