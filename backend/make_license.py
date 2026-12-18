"""Vendor tool: create the signing key once, then issue Trial or Premium licence keys.

    python make_license.py init
    python make_license.py issue --plan trial --name "Panda Test Company"            (30 days)
    python make_license.py issue --plan premium --name "Panda Test Company" --ends 2027-12-31

The private key is kept outside the project, in your user folder. Keep a safe copy and never share or commit it.
"""
import argparse
import json
import pathlib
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
    i = sub.add_parser("issue")
    i.add_argument("--plan", choices=licensing.PLANS, required=True)
    i.add_argument("--name", required=True)
    i.add_argument("--ends", help="last day, YYYY-MM-DD (a trial without one gets 30 days)")
    a = ap.parse_args()
    if a.command == "init":
        init()
    else:
        print(issue(a.plan, a.name, a.ends))


if __name__ == "__main__":
    main()
