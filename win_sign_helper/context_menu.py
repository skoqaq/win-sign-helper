"""Windows Explorer context-menu registration.

The registry layout lives under the current user's hive so no elevation is
required:

``HKCU\\Software\\Classes\\*\\shell\\WinSignHelper``
    ``(Default)`` = ``"Sign with win-sign-helper"``

``HKCU\\Software\\Classes\\*\\shell\\WinSignHelper\\command``
    ``(Default)`` = ``"<exe> sign --verify [--thumbprint <tp>] "%1""``

:func:`build_context_menu_spec` is pure and therefore testable on any
platform; only :func:`install_context_menu` and :func:`uninstall_context_menu`
touch the registry, and they refuse to run off Windows unless ``dry_run``.
"""

from __future__ import annotations

import shutil
import sys
from typing import Any

__all__ = [
    "build_context_menu_spec",
    "install_context_menu",
    "uninstall_context_menu",
    "MENU_LABEL",
    "KEY_PATH",
    "COMMAND_KEY_PATH",
]

MENU_LABEL = "Sign with win-sign-helper"

KEY_PATH = r"Software\Classes\*\shell\WinSignHelper"
COMMAND_KEY_PATH = KEY_PATH + r"\command"


def _quote_executable(executable: str) -> str:
    """Quote ``executable`` for a registry command string when needed.

    Already-quoted command prefixes (such as the ``python -m`` fallback) are
    returned untouched.
    """
    text = str(executable).strip()
    if not text or '"' in text:
        return text
    if " " in text:
        return f'"{text}"'
    return text


def _default_executable() -> str:
    found = shutil.which("win-sign-helper")
    if found:
        return _quote_executable(found)
    return f'"{sys.executable}" -m win_sign_helper'


def build_context_menu_spec(
    thumbprint: str | None = None,
    executable: str | None = None,
) -> dict[str, Any]:
    """Build the registry spec for the context menu without writing anything."""
    exe = _quote_executable(executable) if executable else _default_executable()

    parts = [exe, "sign", "--verify"]
    if thumbprint:
        parts.extend(["--thumbprint", str(thumbprint)])
    parts.append('"%1"')

    return {
        "key": KEY_PATH,
        "command_key": COMMAND_KEY_PATH,
        "label": MENU_LABEL,
        "executable": exe,
        "thumbprint": thumbprint,
        "command": " ".join(parts),
    }


def _require_windows() -> None:
    if sys.platform != "win32":
        raise RuntimeError("Windows Explorer context menu is only supported on Windows")


def install_context_menu(
    thumbprint: str | None = None,
    executable: str | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Register the context menu under ``HKEY_CURRENT_USER``.

    With ``dry_run=True`` the spec is returned unchanged and no registry
    access happens, which is what the tests and the CLI preview rely on.
    """
    spec = build_context_menu_spec(thumbprint=thumbprint, executable=executable)
    if dry_run:
        return {**spec, "dry_run": True, "installed": False}

    _require_windows()
    import winreg  # Windows-only, imported lazily on purpose.

    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, spec["key"]) as key:
        winreg.SetValueEx(key, None, 0, winreg.REG_SZ, spec["label"])
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, spec["command_key"]) as key:
        winreg.SetValueEx(key, None, 0, winreg.REG_SZ, spec["command"])

    return {**spec, "dry_run": False, "installed": True}


def uninstall_context_menu(dry_run: bool = False) -> dict[str, Any]:
    """Remove the context menu keys, ignoring anything already absent."""
    result: dict[str, Any] = {
        "key": KEY_PATH,
        "command_key": COMMAND_KEY_PATH,
        "dry_run": dry_run,
        "uninstalled": False,
    }
    if dry_run:
        return result

    _require_windows()
    import winreg  # Windows-only, imported lazily on purpose.

    for path in (COMMAND_KEY_PATH, KEY_PATH):
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, path)
        except FileNotFoundError:
            pass

    result["uninstalled"] = True
    return result
