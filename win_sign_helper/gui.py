"""Minimal Tk front-end for signing and release bundling.

``tkinter`` is imported lazily inside :func:`launch_gui` so that importing
this module (or running the test-suite on a headless Linux box) never fails
when Tk is unavailable.

Certum credentials are never persisted: the OTP / token entered in the form
is copied into an in-memory environment mapping that is handed to
``sign_files`` for the duration of a single run.
"""

from __future__ import annotations

import os
import threading
from pathlib import Path
from typing import Sequence

from .checksum import write_sha256sums
from .config import SignConfig, load_config
from .gpg_sign import gpg_detach_sign
from .signer import sign_files, verify_file

__all__ = ["launch_gui", "DEFAULT_TIMESTAMP_URL"]

DEFAULT_TIMESTAMP_URL = "http://time.certum.pl"

CHECKSUMS_NAME = "SHA256SUMS.txt"


def launch_gui(initial_files: Sequence[str | Path] = ()) -> int:
    """Open the signing window and block until it is closed.

    Returns the process exit code (always ``0`` for a clean close).
    """
    import tkinter as tk
    from tkinter import filedialog, messagebox, scrolledtext, ttk

    base_config = load_config()

    root = tk.Tk()
    root.title("win-sign-helper")
    root.geometry("760x560")

    files: list[str] = [str(f) for f in initial_files]

    # --- file list -----------------------------------------------------
    list_frame = ttk.Frame(root, padding=8)
    list_frame.pack(fill="both", expand=False)

    listbox = tk.Listbox(list_frame, height=6, selectmode="extended")
    listbox.pack(side="left", fill="both", expand=True)
    for path in files:
        listbox.insert("end", path)

    list_buttons = ttk.Frame(list_frame, padding=(8, 0, 0, 0))
    list_buttons.pack(side="left", fill="y")

    # --- options -------------------------------------------------------
    options = ttk.LabelFrame(root, text="Signing", padding=8)
    options.pack(fill="x", padx=8, pady=4)

    backend_var = tk.StringVar(value=base_config.backend)
    backend_frame = ttk.Frame(options)
    backend_frame.grid(row=0, column=0, columnspan=2, sticky="w")
    ttk.Label(backend_frame, text="Backend:").pack(side="left")
    for name in ("auto", "signtool", "ssign"):
        ttk.Radiobutton(
            backend_frame, text=name, value=name, variable=backend_var
        ).pack(side="left", padx=4)

    ttk.Label(options, text="Thumbprint:").grid(row=1, column=0, sticky="w", pady=2)
    thumbprint_var = tk.StringVar(value=base_config.thumbprint or "")
    ttk.Entry(options, textvariable=thumbprint_var, width=48).grid(
        row=1, column=1, sticky="we", pady=2
    )

    ttk.Label(options, text="Timestamp URL:").grid(row=2, column=0, sticky="w", pady=2)
    timestamp_var = tk.StringVar(value=base_config.timestamp_url or DEFAULT_TIMESTAMP_URL)
    ttk.Entry(options, textvariable=timestamp_var, width=48).grid(
        row=2, column=1, sticky="we", pady=2
    )

    ttk.Label(options, text="Certum email:").grid(row=3, column=0, sticky="w", pady=2)
    email_var = tk.StringVar(value=os.environ.get("CERTUM_EMAIL", ""))
    ttk.Entry(options, textvariable=email_var, width=48).grid(
        row=3, column=1, sticky="we", pady=2
    )

    ttk.Label(options, text="Certum OTP / token:").grid(row=4, column=0, sticky="w", pady=2)
    secret_var = tk.StringVar(value="")
    ttk.Entry(options, textvariable=secret_var, width=48, show="*").grid(
        row=4, column=1, sticky="we", pady=2
    )
    options.columnconfigure(1, weight=1)

    extras = ttk.LabelFrame(root, text="After signing", padding=8)
    extras.pack(fill="x", padx=8, pady=4)

    verify_var = tk.BooleanVar(value=True)
    checksums_var = tk.BooleanVar(value=False)
    gpg_var = tk.BooleanVar(value=False)
    ttk.Checkbutton(extras, text="Verify signature", variable=verify_var).pack(anchor="w")
    ttk.Checkbutton(
        extras, text=f"Generate {CHECKSUMS_NAME}", variable=checksums_var
    ).pack(anchor="w")
    ttk.Checkbutton(
        extras, text=f"GPG-sign {CHECKSUMS_NAME} (.asc)", variable=gpg_var
    ).pack(anchor="w")

    # --- output --------------------------------------------------------
    output_frame = ttk.LabelFrame(root, text="Output", padding=8)
    output_frame.pack(fill="both", expand=True, padx=8, pady=4)

    log = scrolledtext.ScrolledText(output_frame, height=12, wrap="word")
    log.pack(fill="both", expand=True)
    log.configure(state="disabled")

    def write_line(text: str) -> None:
        log.configure(state="normal")
        log.insert("end", text.rstrip("\n") + "\n")
        log.see("end")
        log.configure(state="disabled")

    def emit(text: str) -> None:
        """Thread-safe log append."""
        root.after(0, write_line, text)

    # --- callbacks -----------------------------------------------------
    def add_files() -> None:
        chosen = filedialog.askopenfilenames(title="Select files to sign")
        for path in chosen:
            if path not in files:
                files.append(path)
                listbox.insert("end", path)

    def clear_files() -> None:
        files.clear()
        listbox.delete(0, "end")

    ttk.Button(list_buttons, text="Add Files...", command=add_files).pack(fill="x", pady=2)
    ttk.Button(list_buttons, text="Clear", command=clear_files).pack(fill="x", pady=2)

    def build_config() -> SignConfig:
        return SignConfig(
            backend=backend_var.get(),
            thumbprint=thumbprint_var.get().strip() or None,
            timestamp_url=timestamp_var.get().strip() or DEFAULT_TIMESTAMP_URL,
            digest_algorithm=base_config.digest_algorithm,
            gpg_key=base_config.gpg_key,
            signtool_path=base_config.signtool_path,
            ssign_path=base_config.ssign_path,
            gpg_path=base_config.gpg_path,
        )

    def build_env() -> dict[str, str]:
        """In-memory environment; the secret never leaves this process."""
        env = dict(os.environ)
        email = email_var.get().strip()
        if email:
            env["CERTUM_EMAIL"] = email
        secret = secret_var.get().strip()
        if secret:
            if secret.isdigit() and len(secret) <= 8:
                env["CERTUM_TOKEN"] = secret
                env.pop("CERTUM_OTP", None)
            else:
                env["CERTUM_OTP"] = secret
                env.pop("CERTUM_TOKEN", None)
        return env

    def worker(targets: list[str], config: SignConfig, env: dict[str, str]) -> None:
        try:
            results = sign_files(targets, config, env=env)
        except Exception as exc:  # noqa: BLE001 - surfaced in the log
            emit(f"signing failed: {exc}")
            return

        for res in results:
            label = res["file"] or ", ".join(res["files"])
            emit(f"[{res['backend']}] {label} -> exit {res['returncode']}")
            if res.get("stdout"):
                emit(res["stdout"])
            if res.get("stderr"):
                emit(res["stderr"])

        if verify_var.get():
            for target in targets:
                try:
                    ver = verify_file(target)
                except Exception as exc:  # noqa: BLE001
                    emit(f"verify failed for {target}: {exc}")
                    continue
                emit(f"verify {target}: {'ok' if ver.get('ok') else 'FAILED'}")
                if ver.get("error"):
                    emit(str(ver["error"]))

        if checksums_var.get() or gpg_var.get():
            try:
                manifest = write_sha256sums(targets, CHECKSUMS_NAME)
            except Exception as exc:  # noqa: BLE001
                emit(f"checksum generation failed: {exc}")
                return
            emit(f"wrote {manifest}")

            if gpg_var.get():
                try:
                    sig = gpg_detach_sign(manifest, key_id=config.gpg_key, gpg_path=config.gpg_path)
                except Exception as exc:  # noqa: BLE001
                    emit(f"gpg signing failed: {exc}")
                    return
                emit(f"wrote {sig}")

        emit("done")

    def start() -> None:
        targets = list(files)
        if not targets:
            messagebox.showwarning("win-sign-helper", "Add at least one file first.")
            return

        env = build_env()
        sign_button.configure(state="disabled")
        emit(f"signing {len(targets)} file(s)...")

        thread = threading.Thread(
            target=lambda: _run_worker(worker, targets, build_config(), env),
            daemon=True,
        )
        thread.start()

    def _run_worker(fn, targets: list[str], config: SignConfig, env: dict[str, str]) -> None:
        try:
            fn(targets, config, env)
        finally:
            root.after(0, lambda: sign_button.configure(state="normal"))

    sign_button = ttk.Button(root, text="Sign", command=start)
    sign_button.pack(pady=8)

    root.mainloop()
    return 0
