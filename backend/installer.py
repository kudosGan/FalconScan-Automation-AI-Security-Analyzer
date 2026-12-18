"""Setup.exe for the desktop download: copies Falcon Scan into the user's programs folder and adds shortcuts.

No administrator rights are needed. Windows does not let a program pin itself to the taskbar, so the last screen says how.
Built into Setup.exe by build_desktop.py and placed beside FalconScan.exe.
"""
from __future__ import annotations

import argparse
import os
import pathlib
import shutil
import subprocess
import sys

NAME = "Falcon Scan"
PIN = ("To keep Falcon Scan on the taskbar: right-click the Falcon Scan icon on your desktop, choose Show more options, "
       "then Pin to taskbar.")


def source() -> pathlib.Path:
    return pathlib.Path(sys.executable if getattr(sys, "frozen", False) else __file__).resolve().parent


def default_target() -> pathlib.Path:
    return pathlib.Path(os.environ.get("LOCALAPPDATA") or pathlib.Path.home()) / "Programs" / "FalconScan"


def shortcut_folder(kind: str) -> pathlib.Path:
    """The user's Desktop or Start menu folder, which may have been moved (for example into cloud storage)."""
    done = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", f"[Environment]::GetFolderPath('{kind}')"],
                          capture_output=True, text=True, check=True, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    return pathlib.Path(done.stdout.strip())


def shortcut(link: pathlib.Path, exe: pathlib.Path) -> None:
    # Paths are passed as environment values, so a quote in a user name cannot become part of the command.
    script = ("$s = (New-Object -ComObject WScript.Shell).CreateShortcut($env:FS_LINK); $s.TargetPath = $env:FS_EXE; "
              "$s.WorkingDirectory = $env:FS_DIR; $s.IconLocation = $env:FS_EXE + ',0'; $s.WindowStyle = 7; "
              "$s.Description = 'Falcon Scan'; $s.Save()")
    subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script], check=True,
                   env={**os.environ, "FS_LINK": str(link), "FS_EXE": str(exe), "FS_DIR": str(exe.parent)},
                   capture_output=True, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))


def install(start: pathlib.Path, target: pathlib.Path, links: list[pathlib.Path]) -> pathlib.Path:
    """Copy the program (and any key file saved beside it) and make a shortcut in each folder. Returns the installed exe."""
    if not (start / "FalconScan.exe").is_file():
        raise ValueError("Extract the whole zip first, then run Setup.exe from the FalconScan folder.")
    if start.resolve() != target.resolve():
        try:
            shutil.copytree(start, target, dirs_exist_ok=True, ignore=shutil.ignore_patterns("Setup.exe"))
        except (OSError, shutil.Error):
            raise ValueError("The files could not be copied. Close Falcon Scan if it is running, then try again.") from None
    exe = target / "FalconScan.exe"
    for folder in links:
        folder.mkdir(parents=True, exist_ok=True)
        shortcut(folder / f"{NAME}.lnk", exe)
    return exe


def window() -> None:
    import tkinter as tk
    from tkinter import messagebox

    root = tk.Tk()
    root.title("Falcon Scan setup")
    root.resizable(False, False)
    want = {kind: tk.BooleanVar(value=True) for kind in ("Desktop", "Programs")}
    frame = tk.Frame(root, padx=24, pady=18)
    frame.pack()
    tk.Label(frame, text="Install Falcon Scan for your Windows account", font=("Segoe UI", 12, "bold")).pack(anchor="w")
    tk.Label(frame, text=f"Folder: {default_target()}", wraplength=420, justify="left").pack(anchor="w", pady=(6, 10))
    tk.Checkbutton(frame, text="Add a Desktop icon", variable=want["Desktop"]).pack(anchor="w")
    tk.Checkbutton(frame, text="Add to the Start menu", variable=want["Programs"]).pack(anchor="w")

    def go() -> None:
        try:
            links = [shortcut_folder(kind) for kind, on in want.items() if on.get()]
            exe = install(source(), default_target(), links)
        except (ValueError, OSError, subprocess.SubprocessError) as e:
            messagebox.showerror("Falcon Scan setup", str(e))
            return
        if messagebox.askyesno("Falcon Scan setup", f"Falcon Scan is installed.\n\n{PIN}\n\nStart Falcon Scan now?"):
            os.startfile(exe)                                    # type: ignore[attr-defined]  (Windows only)
        root.destroy()

    tk.Button(frame, text="Install", width=14, command=go).pack(anchor="e", pady=(14, 0))
    root.mainloop()


def main() -> None:
    ap = argparse.ArgumentParser(description="Install Falcon Scan.")
    ap.add_argument("--quiet", action="store_true", help="install without a window")
    ap.add_argument("--target", type=pathlib.Path, default=default_target())
    ap.add_argument("--links", type=pathlib.Path, action="append", help="folder for a shortcut (default: Desktop and Start menu)")
    a = ap.parse_args()
    if a.quiet:
        install(source(), a.target, a.links or [shortcut_folder("Desktop"), shortcut_folder("Programs")])
    else:
        window()


if __name__ == "__main__":
    main()
