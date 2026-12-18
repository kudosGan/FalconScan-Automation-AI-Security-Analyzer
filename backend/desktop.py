"""Falcon Scan as a desktop program: it runs on this computer only and opens in the browser.

Built into a Windows .exe by build_desktop.py. Data is kept in the user's local application data folder. When it starts,
and again every day it stays open, it shows a message if the licence is missing, has ended or ends soon.
"""
from __future__ import annotations

import json
import os
import pathlib
import socket
import sys
import threading
import time
import urllib.request
import webbrowser

BUNDLE = pathlib.Path(getattr(sys, "_MEIPASS", pathlib.Path(__file__).resolve().parent))


def _settings() -> None:
    home = pathlib.Path(os.environ.get("LOCALAPPDATA") or pathlib.Path.home()) / "FalconScan"
    home.mkdir(parents=True, exist_ok=True)
    os.environ.setdefault("FALCON_DB", str(home / "falconscan.db"))
    os.environ["FALCON_AUTH"] = "off"               # one person on their own computer
    os.environ["FALCON_STATIC"] = str(BUNDLE / "web")


def running(first: int = 8000) -> str:
    """The address of a Falcon Scan already running here, so clicking the icon again opens it instead of starting another."""
    for port in range(first, first + 20):
        with socket.socket() as s:
            s.settimeout(0.2)
            if s.connect_ex(("127.0.0.1", port)):
                continue
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/plans", timeout=2) as r:
                if json.load(r).get("selling") is False:            # only the desktop program answers this way
                    return f"http://127.0.0.1:{port}"
        except (OSError, ValueError, AttributeError):
            continue
    return ""


def _port(first: int = 8000) -> int:
    for port in range(first, first + 20):
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    raise SystemExit("No free port was found on this computer.")


def notice() -> str:
    """What to tell the person about their licence, or nothing."""
    import licensing
    now = licensing.status()
    if not now["active"]:
        return now["message"]
    return now["warning"]


def folder() -> pathlib.Path:
    """The folder holding FalconScan.exe, where a buyer saves the key file."""
    return pathlib.Path(sys.executable if getattr(sys, "frozen", False) else __file__).resolve().parent


def load_key_file(where: pathlib.Path | None = None) -> bool:
    """Activate from a licence-key*.txt file saved next to the program. A file already used is not read in again, so it
    does not replace a newer key entered on the screen."""
    import licensing
    import store
    if not licensing.enforced():
        return False
    best = None
    for f in (where or folder()).glob("licence-key*.txt"):
        try:
            key = "".join(f.read_text(encoding="utf-8-sig")[:4000].split())
            info = licensing.read(key)
        except (OSError, ValueError):
            continue
        ends = info["ends"] or "9999-12-31"
        if best is None or ends > best[0]:
            best = (ends, key)
    if best is None or store.get_setting("license_file") == best[1]:
        return False
    licensing.activate(best[1])
    store.set_setting("license_file", best[1])
    return True


def _remind(address: str) -> None:
    shown = 0.0
    while True:
        if load_key_file():
            print("Licence key read from the program folder.", flush=True)
        text = notice()
        if text and time.time() - shown >= 24 * 3600:
            shown = time.time()
            print(text, flush=True)
            if sys.platform == "win32" and not os.environ.get("FALCON_NO_POPUP"):
                import ctypes
                ctypes.windll.user32.MessageBoxW(None, f"{text}\n\nSave your key file in the FalconScan folder, or enter the key at {address}/plans", "Falcon Scan licence", 0x30)
        time.sleep(60)


def main() -> None:
    already = running()
    if already:
        if not os.environ.get("FALCON_NO_BROWSER"):
            webbrowser.open(already)
        print(f"Falcon Scan is already running at {already}", flush=True)
        return
    _settings()
    import uvicorn
    from starlette.middleware.trustedhost import TrustedHostMiddleware

    from server import app
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])
    load_key_file()
    port = _port()
    address = f"http://127.0.0.1:{port}"
    print(f"Falcon Scan is running at {address}\nKeep this window open. Close it to stop Falcon Scan.", flush=True)
    threading.Thread(target=_remind, args=(address,), daemon=True).start()
    if not os.environ.get("FALCON_NO_BROWSER"):
        threading.Timer(2.0, webbrowser.open, (address,)).start()
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")


if __name__ == "__main__":
    main()
