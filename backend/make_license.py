"""Vendor tool: create the signing key once, then issue Trial or Premium licence keys.

    python make_license.py init
    python make_license.py issue --plan trial --name "Panda Test Company"            (30 days)
    python make_license.py issue --plan premium --name "Panda Test Company" --ends 2027-12-31
    python make_license.py access                   (once: five owner and tester keys with no end date)

The private key is kept outside the project, in your user folder. Keep a safe copy and never share or commit it.
"""
import argparse
import hashlib
import json
import pathlib
import secrets
import sys
from datetime import date, timedelta

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import licensing

PRIVATE_KEY_FILE = pathlib.Path.home() / ".falconscan" / "license_private.pem"


def init() -> None:
    if PRIVATE_KEY_FILE.exists() or licensing.PUBLIC_KEY_FILE.exists():
        sys.exit("A licence key already exists. Replacing it would make every issued licence stop working, so nothing was changed.")
    key = Ed25519PrivateKey.generate()
    PRIVATE_KEY_FILE.parent.mkdir(parents=True, exist_ok=True)
    PRIVATE_KEY_FILE.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    PRIVATE_KEY_FILE.chmod(0o600)
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    licensing.PUBLIC_KEY_FILE.write_text(licensing.encode(public) + "\n", encoding="ascii")
    print(f"Licensing is now ON.\nPrivate key (keep secret, back it up): {PRIVATE_KEY_FILE}\nPublic key: {licensing.PUBLIC_KEY_FILE}")


ACCESS_KEY_LIST = pathlib.Path.home() / ".falconscan" / "access-keys.txt"
ACCESS_KEY_COUNT = 5
# Without 0, O, 1, l and I, which are easy to mistake for each other. Capital and small letters count as different.
ACCESS_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
ACCESS_GROUPS = (4, 4, 4, 4, 5)


def _spaced(key: str) -> str:
    parts, at = [], 0
    for size in ACCESS_GROUPS:
        parts.append(key[at:at + size])
        at += size
    return " ".join(parts)


def access() -> None:
    """The keys themselves stay in your user folder; the project gets only their fingerprints."""
    if ACCESS_KEY_LIST.exists() or licensing.ACCESS_KEYS_FILE.exists():
        sys.exit("Access keys already exist, so nothing was changed.")
    keys = ["".join(secrets.choice(ACCESS_ALPHABET) for _ in range(licensing.ACCESS_LENGTH)) for _ in range(ACCESS_KEY_COUNT)]
    ACCESS_KEY_LIST.parent.mkdir(parents=True, exist_ok=True)
    ACCESS_KEY_LIST.write_text("".join(f"{n}. {_spaced(k)}\n" for n, k in enumerate(keys, 1)), encoding="ascii")
    licensing.ACCESS_KEYS_FILE.write_text("".join(hashlib.sha256(k.encode()).hexdigest() + "\n" for k in keys), encoding="ascii")
    print(f"{ACCESS_KEY_COUNT} access keys saved in {ACCESS_KEY_LIST}")


def issue(plan: str, name: str, ends: str | None) -> str:
    if not PRIVATE_KEY_FILE.exists():
        sys.exit("Run 'python make_license.py init' first.")
    if ends:
        date.fromisoformat(ends)
    elif plan == "trial":
        ends = (date.today() + timedelta(days=30)).isoformat()
    key = serialization.load_pem_private_key(PRIVATE_KEY_FILE.read_bytes(), password=None)
    body = licensing.encode(json.dumps({"plan": plan, "name": name, "issued": date.today().isoformat(), "ends": ends}).encode())
    return f"{licensing.PREFIX}.{body}.{licensing.encode(key.sign(body.encode()))}"


def main() -> None:
    ap = argparse.ArgumentParser(description="Create Falcon Scan licence keys.")
    sub = ap.add_subparsers(dest="command", required=True)
    sub.add_parser("init")
    sub.add_parser("access")
    i = sub.add_parser("issue")
    i.add_argument("--plan", choices=licensing.PLANS, required=True)
    i.add_argument("--name", required=True)
    i.add_argument("--ends", help="last day, YYYY-MM-DD (a trial without one gets 30 days)")
    a = ap.parse_args()
    if a.command == "init":
        init()
    elif a.command == "access":
        access()
    else:
        print(issue(a.plan, a.name, a.ends))


if __name__ == "__main__":
    main()
