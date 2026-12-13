"""Encryption of the database file (SQLCipher, AES-256) and where its key is kept.

On by default. FALCON_DB_ENCRYPTION=off keeps a plain SQLite file.

The key is 32 random bytes, taken from the first of:
  1. FALCON_DB_KEY: 64 hexadecimal characters, for servers that hand out secrets (a vault, the service's protected settings).
  2. The key file FALCON_DB_KEY_FILE (default: the database path + ".key"), created on first start.
     On Windows the file is locked to the Windows account that created it (DPAPI), so a copy of the database and the key file
     cannot be opened by another account or on another computer. Elsewhere the file can be read by its owner only.

A database written by an older version (plain SQLite) is encrypted once, at the first start; the plain file is then overwritten
and deleted. Without the right key the program stops instead of starting with an empty database, and it never makes a new key for a
database that is already encrypted.

Keep a copy of the key apart from the database backups: `python dbcrypt.py show-key` prints it. Without the key a backup cannot be
read. To restore on another computer, start with FALCON_DB_KEY set to that value.
"""
import base64
import os
import pathlib
import secrets
import sqlite3
import sys
import threading

HEADER = b"SQLite format 3\x00"
_lock = threading.Lock()
migrated: list[str] = []                   # databases encrypted by this process; the server writes this to the audit log


class DbKeyError(RuntimeError):
    """The database cannot be opened with the key available. Never fixed by starting a new database."""


def enabled() -> bool:
    return os.environ.get("FALCON_DB_ENCRYPTION", "on").strip().lower() not in ("off", "0", "false", "no")


def key_path(db_path: str) -> str:
    return os.environ.get("FALCON_DB_KEY_FILE", "").strip() or db_path + ".key"


# ---- Windows DPAPI: the key file can only be opened by the same Windows account --------------------------------------------
def _dpapi(data: bytes, protect: bool) -> bytes:
    import ctypes
    from ctypes import wintypes

    class Blob(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    crypt32, kernel32 = ctypes.windll.crypt32, ctypes.windll.kernel32
    fn = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    fn.argtypes = [ctypes.POINTER(Blob), wintypes.LPCWSTR if protect else ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                   ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(Blob)]
    fn.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    buf = ctypes.create_string_buffer(data, len(data))
    src, out = Blob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), Blob()
    if not fn(ctypes.byref(src), "Falcon Scan database key" if protect else None, None, None, None, 0x1, ctypes.byref(out)):
        raise DbKeyError("Windows could not " + ("protect" if protect else "open") + " the database key file. It opens only for the "
                         "Windows account that created it; set FALCON_DB_KEY to use the key elsewhere")
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        kernel32.LocalFree(ctypes.cast(out.pbData, ctypes.c_void_p))


def _encode(raw: bytes) -> str:
    if sys.platform == "win32":
        return "dpapi:" + base64.b64encode(_dpapi(raw, True)).decode("ascii") + "\n"
    return "raw:" + raw.hex() + "\n"


def _decode(text: str, where: str) -> bytes:
    kind, _, value = text.strip().partition(":")
    try:
        if kind == "dpapi" and sys.platform == "win32":
            raw = _dpapi(base64.b64decode(value), False)
        elif kind == "raw":
            raw = bytes.fromhex(value)
        else:
            raise ValueError
    except ValueError:
        raise DbKeyError(f"The database key file {where} cannot be read on this computer") from None
    if len(raw) != 32:
        raise DbKeyError(f"The database key file {where} is damaged")
    return raw


def load_key(db_path: str, create: bool) -> bytes | None:
    env = os.environ.get("FALCON_DB_KEY", "").strip()
    if env:
        try:
            raw = bytes.fromhex(env)
        except ValueError:
            raw = b""
        if len(raw) != 32:
            raise DbKeyError("FALCON_DB_KEY must be 64 hexadecimal characters (32 bytes)")
        return raw
    kp = key_path(db_path)
    try:
        with open(kp, encoding="ascii") as f:
            return _decode(f.read(), kp)
    except FileNotFoundError:
        pass
    if not create:
        return None
    raw = secrets.token_bytes(32)
    pathlib.Path(kp).parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(kp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)          # owner only; never overwrite an existing key
    with os.fdopen(fd, "w", encoding="ascii", newline="\n") as f:
        f.write(_encode(raw))
        f.flush()
        os.fsync(f.fileno())
    return raw


# ---- Opening and the one-time encryption of a plain database ----------------------------------------------------------------
def _driver():
    try:
        from sqlcipher3 import dbapi2
    except ImportError:
        raise DbKeyError("Database encryption needs the sqlcipher3-wheels package (pip install -r requirements.txt). "
                         "FALCON_DB_ENCRYPTION=off keeps a plain database instead") from None
    return dbapi2


def _is_plain(p: str) -> bool:
    try:
        with open(p, "rb") as f:
            return f.read(16) == HEADER
    except FileNotFoundError:
        return False


def _keyed(dbapi2, p: str, key: bytes):
    c = dbapi2.connect(p, timeout=15, isolation_level=None, check_same_thread=True)
    c.execute(f"PRAGMA key = \"x'{key.hex()}'\"")                   # a raw key: no password stretching needed
    try:
        c.execute("SELECT count(*) FROM sqlite_master").fetchone()
    except dbapi2.DatabaseError:
        c.close()
        raise DbKeyError(f"The database {p} cannot be opened with this key. Check FALCON_DB_KEY or the key file "
                         f"{key_path(p)}; the program does not start a new database in its place") from None
    return c


def _wipe(path: str) -> None:
    """Overwrite a file with zeros and delete it. On SSDs and copy-on-write disks old blocks can survive: use BitLocker too."""
    try:
        size = os.path.getsize(path)
        with open(path, "r+b") as f:
            for _ in range(0, size, 1 << 20):
                f.write(b"\0" * min(1 << 20, size - f.tell()))
            f.flush()
            os.fsync(f.fileno())
        os.remove(path)
    except FileNotFoundError:
        pass


def _encrypt_plain(dbapi2, p: str) -> None:
    key = load_key(p, create=True)
    plain = sqlite3.connect(p)
    plain.execute("PRAGMA wal_checkpoint(TRUNCATE)")                  # everything in the main file before copying
    tables = [r[0] for r in plain.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
    counts = {t: plain.execute(f'SELECT count(*) FROM "{t}"').fetchone()[0] for t in tables}
    plain.close()
    tmp, old = p + ".encrypting", p + ".plain-old"
    for leftover in (tmp, tmp + "-wal", tmp + "-shm"):
        _wipe(leftover)
    c = dbapi2.connect(p, isolation_level=None)                       # opened without a key: reads the plain file
    c.execute(f"ATTACH DATABASE ? AS enc KEY \"x'{key.hex()}'\"", (tmp,))
    c.execute("SELECT sqlcipher_export('enc')")
    c.execute("DETACH DATABASE enc")
    c.close()
    check = _keyed(dbapi2, tmp, key)
    try:
        for t, n in counts.items():
            if check.execute(f'SELECT count(*) FROM "{t}"').fetchone()[0] != n:
                raise DbKeyError(f"Encrypting the database failed: table {t} differs. The plain database was kept")
    finally:
        check.close()
    for side in (p + "-wal", p + "-shm"):
        _wipe(side)
    os.replace(p, old)
    os.replace(tmp, p)
    _wipe(old)
    migrated.append(p)


def connect(p: str):
    """An open, keyed connection to the database at p, creating or encrypting it as needed."""
    dbapi2 = _driver()
    with _lock:
        if _is_plain(p):
            _encrypt_plain(dbapi2, p)
        elif os.path.exists(p + ".plain-old"):                         # a start that stopped half way: finish the clean-up
            _wipe(p + ".plain-old")
        exists = os.path.exists(p) and os.path.getsize(p) > 0
        key = load_key(p, create=not exists)
        if key is None:
            raise DbKeyError(f"The database {p} is encrypted, but its key was not found (FALCON_DB_KEY or {key_path(p)})")
    c = _keyed(dbapi2, p, key)
    try:
        c.execute("PRAGMA cipher_log_level = NONE")                   # wrong-key attempts are reported by the program instead
    except dbapi2.DatabaseError:
        pass
    return c


if __name__ == "__main__":
    import db
    if sys.argv[1:] == ["show-key"]:
        k = load_key(db.path(), create=False)
        if k is None:
            sys.exit("No key yet: the database has not been created.")
        print(k.hex())
        print("Keep this apart from the database backups. To open the database elsewhere, set FALCON_DB_KEY to it.", file=sys.stderr)
    else:
        sys.exit("Usage: python dbcrypt.py show-key")
