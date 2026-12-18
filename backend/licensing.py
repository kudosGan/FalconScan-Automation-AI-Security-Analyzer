"""Trial and Premium licences.

Both plans open every feature; the difference is the end date. A licence is a short text signed with the vendor's private key
(see make_license.py), so it can be checked without any server and cannot be edited. Licensing is switched on by placing the
vendor's public key in license_public.txt; without that file nothing is restricted.

This keeps an honest user to the agreed time. It cannot stop someone who has the source code from removing the check.
"""
from __future__ import annotations

import base64
import binascii
import json
import pathlib
from datetime import date

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import HTTPException

import store

PUBLIC_KEY_FILE = pathlib.Path(__file__).resolve().parent / "license_public.txt"
PREFIX = "FS1"
PLANS = ("trial", "premium")


def encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def enforced() -> bool:
    return PUBLIC_KEY_FILE.is_file()


def read(key: str) -> dict:
    """The details inside a licence key. Raises ValueError unless the vendor signed it."""
    try:
        prefix, body, signature = "".join(str(key).split()).split(".")
        if prefix != PREFIX:
            raise ValueError
        public = Ed25519PublicKey.from_public_bytes(_decode(PUBLIC_KEY_FILE.read_text(encoding="ascii").strip()))
        public.verify(_decode(signature), body.encode())
        info = json.loads(_decode(body))
        ends = date.fromisoformat(info["ends"]) if info.get("ends") else None
        if info.get("plan") not in PLANS or (info["plan"] == "trial" and ends is None):
            raise ValueError
    except (ValueError, KeyError, TypeError, OSError, binascii.Error, InvalidSignature):
        raise ValueError("This licence key is not valid.") from None
    return {"plan": info["plan"], "name": str(info.get("name", ""))[:100], "ends": info.get("ends") or None}


def status(today: date | None = None) -> dict:
    out = {"enforced": enforced(), "plan": None, "name": "", "ends": None, "daysLeft": None, "active": True, "message": ""}
    if not out["enforced"]:
        out["message"] = "Licensing is not switched on, so nothing is restricted."
        return out
    try:
        info = read(store.get_setting("license") or "")
    except ValueError:
        return {**out, "active": False, "message": "No valid licence. Enter a Trial or Premium licence key to scan."}
    left = (date.fromisoformat(info["ends"]) - (today or date.today())).days if info["ends"] else None
    out.update(info, daysLeft=left, active=left is None or left >= 0)
    name = info["plan"].title()
    out["message"] = (f"{name} licence ended on {info['ends']}. Saved results can still be read; enter a new key to scan." if not out["active"]
                      else f"{name} licence, no end date." if left is None else f"{name} licence until {info['ends']} ({left} day(s) left).")
    return out


def activate(key: str) -> dict:
    if not enforced():
        raise ValueError("Licensing is not switched on for this installation.")
    read(key)
    store.set_setting("license", "".join(key.split()))
    return status()


def require() -> None:
    """Used by every route that starts a scan."""
    now = status()
    if not now["active"]:
        raise HTTPException(402, now["message"])
