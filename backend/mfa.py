"""Two-step sign-in for local accounts: a 6-digit code from an authenticator app (TOTP, RFC 6238), or a one-time recovery code.

Directory and GitHub accounts use their own provider's sign-in, so this applies to local accounts only.

FALCON_MFA_REQUIRED decides who must use it:
  off     nobody has to (default); anyone may turn it on for their own account
  admins  administrators must set it up before they can do anything else
  all     every local account must
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
import time
from urllib.parse import quote

import db

ISSUER = "Falcon Scan"
STEP = 30
DIGITS = 6
WINDOW = 1                     # accept the code before and after the current one, for clocks a little out
RECOVERY_CODES = 10
_now = time.time               # tests replace this


class MfaError(Exception):
    pass


def policy() -> str:
    v = os.environ.get("FALCON_MFA_REQUIRED", "off").strip().lower()
    return v if v in ("off", "admins", "all") else "off"


def required_for(user: dict) -> bool:
    if user.get("source", "local") != "local":
        return False
    p = policy()
    return p == "all" or (p == "admins" and user.get("role") == "admin")


def _code(secret: str, step: int) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    number = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(number % 10 ** DIGITS).zfill(DIGITS)


def _match(secret: str, code: str, last_step: int) -> int | None:
    """The time step the code belongs to, or None. A step already used is refused, so a seen code cannot be replayed."""
    code = "".join(ch for ch in code if ch.isdigit())
    if len(code) != DIGITS:
        return None
    now = int(_now() // STEP)
    for step in range(now - WINDOW, now + WINDOW + 1):
        if step > last_step and hmac.compare_digest(_code(secret, step), code):
            return step
    return None


def _hash(code: str) -> str:
    return hashlib.sha256(code.strip().lower().replace("-", "").encode()).hexdigest()


def _row(user_id: int):
    return db.conn().execute("SELECT id, username, mfa_secret, mfa_enabled, mfa_last_step, mfa_recovery_json FROM users WHERE id=?",
                             (user_id,)).fetchone()


def start(user_id: int) -> dict:
    """A new secret, kept as pending until confirm() checks a code made from it."""
    row = _row(user_id)
    if row is None:
        raise MfaError("Unknown account.")
    if row["mfa_enabled"]:
        raise MfaError("Two-step sign-in is already on. Turn it off first to set up a new app.")
    secret = base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")
    with db.tx() as c:
        c.execute("UPDATE users SET mfa_secret=?, mfa_last_step=0 WHERE id=?", (secret, user_id))
    label = quote(f"{ISSUER}:{row['username']}")
    uri = f"otpauth://totp/{label}?secret={secret}&issuer={quote(ISSUER)}&digits={DIGITS}&period={STEP}"
    return {"secret": " ".join(secret[i:i + 4] for i in range(0, len(secret), 4)), "uri": uri}


def confirm(user_id: int, code: str) -> list[str]:
    """Turns two-step sign-in on when the code matches the pending secret. Returns recovery codes, shown once."""
    row = _row(user_id)
    if row is None or row["mfa_enabled"] or not row["mfa_secret"]:
        raise MfaError("Start the set-up first.")
    step = _match(row["mfa_secret"], code, 0)
    if step is None:
        raise MfaError("That code is not right. Check the time on your phone, and type the newest code.")
    codes = [f"{secrets.token_hex(2)}-{secrets.token_hex(2)}" for _ in range(RECOVERY_CODES)]
    with db.tx() as c:
        c.execute("UPDATE users SET mfa_enabled=1, mfa_last_step=?, mfa_recovery_json=? WHERE id=?",
                  (step, json.dumps([_hash(x) for x in codes]), user_id))
    return codes


def check(user_id: int, code: str) -> str | None:
    """'code' or 'recovery' when the code is accepted (and used up), None when it is not."""
    row = _row(user_id)
    if row is None or not row["mfa_enabled"]:
        return None
    step = _match(row["mfa_secret"], code, row["mfa_last_step"])
    if step is not None:
        with db.tx() as c:
            c.execute("UPDATE users SET mfa_last_step=? WHERE id=?", (step, user_id))
        return "code"
    left = json.loads(row["mfa_recovery_json"] or "[]")
    h = _hash(code)
    if any(hmac.compare_digest(h, x) for x in left):
        with db.tx() as c:
            c.execute("UPDATE users SET mfa_recovery_json=? WHERE id=?", (json.dumps([x for x in left if x != h]), user_id))
        return "recovery"
    return None


def recovery_left(user_id: int) -> int:
    row = _row(user_id)
    return len(json.loads(row["mfa_recovery_json"] or "[]")) if row and row["mfa_enabled"] else 0


def turn_off(user_id: int) -> None:
    with db.tx() as c:
        c.execute("UPDATE users SET mfa_secret='', mfa_enabled=0, mfa_last_step=0, mfa_recovery_json='[]' WHERE id=?", (user_id,))
