"""Trial and Premium licences.

Both plans open every feature; the difference is the end date. A licence is a short text signed with the vendor's private key
(see make_license.py), so it can be checked without any server and cannot be edited. Licensing is switched on by placing the
vendor's public key in license_public.txt; without that file nothing is restricted.

This keeps an honest user to the agreed time. It cannot stop someone who has the source code from removing the check.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import pathlib
from datetime import date

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import HTTPException

import store

PUBLIC_KEY_FILE = pathlib.Path(__file__).resolve().parent / "license_public.txt"
# Owner and tester access: keys of 21 letters and digits with no end date. Only their SHA-256 fingerprints are stored here, so this file
# does not reveal them. Delete a line and rebuild to withdraw that key.
ACCESS_KEYS_FILE = pathlib.Path(__file__).resolve().parent / "access_keys.sha256"
ACCESS_LENGTH = 21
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
    text = "".join(str(key).split()).replace("-", "")
    if len(text) == ACCESS_LENGTH and text.isascii() and text.isalnum():          # spaces and hyphens are only for reading
        return _access(text)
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
    return {"plan": info["plan"], "name": str(info.get("name", ""))[:100], "ends": info.get("ends") or None, "issued": info.get("issued") or None}


def _today() -> date:
    """The latest date this installation has seen, so turning the computer's clock back does not reopen an ended licence."""
    now = date.today()
    try:
        seen = date.fromisoformat(store.get_setting("license_seen") or "")
    except ValueError:
        seen = None
    if seen is None or now > seen:
        store.set_setting("license_seen", now.isoformat())
        return now
    return seen


def _warning(info: dict, left: int | None) -> str:
    """A reminder to renew: a week before a monthly licence ends, a month before a longer one."""
    if left is None or left < 0:
        return ""
    try:
        length = (date.fromisoformat(info["ends"]) - date.fromisoformat(info["issued"])).days
    except (ValueError, TypeError):
        length = 365
    if left > (7 if length <= 45 else 30):
        return ""
    when = "today" if left == 0 else f"in {left} day(s)"
    return f"Your {info['plan'].title()} licence ends {when}, on {info['ends']}. Renew your payment to keep scanning."


def _access(text: str) -> dict:
    try:
        known = ACCESS_KEYS_FILE.read_text(encoding="ascii").split()
    except OSError:
        known = []
    if hashlib.sha256(text.encode()).hexdigest() not in known:
        raise ValueError("This licence key is not valid.")
    return {"plan": "premium", "name": "Owner access key", "ends": None, "issued": None}


def status(today: date | None = None) -> dict:
    out = {"enforced": enforced(), "plan": None, "name": "", "ends": None, "daysLeft": None, "active": True, "message": "", "warning": ""}
    if not out["enforced"]:
        out["message"] = "Licensing is not switched on, so nothing is restricted."
        return out
    try:
        info = read(store.get_setting("license") or "")
    except ValueError:
        return {**out, "active": False, "message": "No valid licence. Enter a Trial or Premium licence key to scan."}
    left = (date.fromisoformat(info["ends"]) - (today or _today())).days if info["ends"] else None
    out.update(info, daysLeft=left, active=left is None or left >= 0, warning=_warning(info, left))
    del out["issued"]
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
