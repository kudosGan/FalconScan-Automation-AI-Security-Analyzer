"""Append-only audit log with a hash chain.

Every entry stores the hash of the one before it, so editing or removing an entry in the middle breaks the chain and verify()
reports where. Removing the newest entries, or putting back an older copy of the database, cannot be seen from inside the
database alone. For that, set FALCON_AUDIT_ANCHOR to a file outside the database folder (another disk or a network share that
only this program may add to). The newest entry number and its hash are added to that file at start-up, at shut-down and, when
the log has changed, every FALCON_AUDIT_ANCHOR_MINUTES (60). verify() then checks each saved anchor against the database.
"""
import hashlib
import json
import os
import threading
from datetime import datetime, timezone

import db

_lock = threading.Lock()
GENESIS = "0" * 64
SECRET_WORDS = ("password", "passwd", "token", "secret", "api_key", "apikey", "authorization", "cookie")


def _scrub(detail: dict | None) -> dict:
    """Never write credentials into the log, whatever the caller passes."""
    out = {}
    for k, v in (detail or {}).items():
        if str(k).lower() == "pat" or any(w in str(k).lower() for w in SECRET_WORDS):
            continue
        out[str(k)] = v if isinstance(v, (int, float, bool, type(None))) else str(v)[:500]
    return out


def _digest(prev: str, ts, actor, role, action, target, detail, ip) -> str:
    body = json.dumps([prev, ts, actor, role, action, target, detail, ip], separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def log(actor: str, action: str, target: str = "", detail: dict | None = None, ip: str = "", role: str = "") -> int:
    ts = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
    d = json.dumps(_scrub(detail), sort_keys=True, ensure_ascii=True)
    with _lock, db.tx() as c:
        last = c.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
        prev = last["hash"] if last else GENESIS
        h = _digest(prev, ts, actor, role, action, target, d, ip)
        cur = c.execute("INSERT INTO audit(ts, actor, role, action, target, detail, ip, prev_hash, hash) VALUES (?,?,?,?,?,?,?,?,?)",
                        (ts, actor, role, action, target, d, ip, prev, h))
        return cur.lastrowid


def _entry(row) -> dict:
    return {**dict(row), "detail": json.loads(row["detail"] or "{}")}


COLUMNS = "id, ts, actor, role, action, target, detail, ip, hash"


def entries(limit: int = 200, before_id: int | None = None, actor: str = "", action: str = "") -> list[dict]:
    """One page for the screen, newest first. At most 1,000 at a time."""
    q, args = f"SELECT {COLUMNS} FROM audit WHERE 1=1", []
    if before_id:
        q += " AND id < ?"; args.append(before_id)
    if actor:
        q += " AND actor = ?"; args.append(actor)
    if action:
        q += " AND action LIKE ?"; args.append(action + "%")
    q += " ORDER BY id DESC LIMIT ?"; args.append(max(1, min(limit, 1000)))
    return [_entry(r) for r in db.conn().execute(q, args)]


def _chain() -> dict:
    prev, n, last_id = GENESIS, 0, 0
    for r in db.conn().execute("SELECT * FROM audit ORDER BY id"):
        n += 1
        if r["prev_hash"] != prev or r["hash"] != _digest(r["prev_hash"], r["ts"], r["actor"], r["role"], r["action"], r["target"], r["detail"], r["ip"]):
            return {"ok": False, "checked": n, "brokenAt": r["id"], "head": prev, "lastId": last_id}
        prev, last_id = r["hash"], r["id"]
    return {"ok": True, "checked": n, "brokenAt": None, "head": prev, "lastId": last_id}


def verify() -> dict:
    """Check the chain inside the database, then the saved anchors outside it (when FALCON_AUDIT_ANCHOR is set)."""
    out = _chain()
    a = check_anchors()
    out["anchors"] = a
    if out["ok"] and a["problem"]:
        out["ok"], out["brokenAt"] = False, a["brokenAt"]
    return out


# ---- Anchors: the head hash copied to a file outside the database -----------------------------------------------------------
_anchor_lock = threading.Lock()


def anchor_path() -> str:
    return os.environ.get("FALCON_AUDIT_ANCHOR", "").strip()


def anchor_minutes() -> int:
    try:
        return max(1, int(os.environ.get("FALCON_AUDIT_ANCHOR_MINUTES", "60")))
    except ValueError:
        return 60


def _line_hash(line: str) -> str:
    return hashlib.sha256(line.encode("utf-8")).hexdigest()


def _read_anchors(path: str) -> tuple[list[dict], str | None, str]:
    """The saved anchors, a problem if the file itself was edited (each line holds the hash of the line before it), and the
    hash of the last line, which the next anchor refers to."""
    items, prev = [], GENESIS
    try:
        with open(path, encoding="utf-8") as f:
            lines = [ln.rstrip("\r\n") for ln in f if ln.strip()]
    except FileNotFoundError:
        return [], None, GENESIS
    for i, line in enumerate(lines, 1):
        try:
            a = json.loads(line)
        except ValueError:
            return items, f"Line {i} of the anchor file cannot be read", prev
        if not isinstance(a, dict) or a.get("prev") != prev:
            return items, f"The anchor file was changed at line {i}", prev
        items.append(a)
        prev = _line_hash(line)
    return items, None, prev


def anchor(reason: str = "timer") -> dict | None:
    """Add the current head to the anchor file if it changed since the last anchor. Returns the new anchor, or None.
    Refuses (ValueError) when the file was edited, so a damaged file is reported instead of being written over."""
    path = anchor_path()
    if not path:
        return None
    with _anchor_lock:
        items, problem, prev = _read_anchors(path)
        if not problem and items:
            problem, _ = _mismatch(items[-1])
        if problem:
            raise ValueError(problem + ". No new anchor is written until an administrator has looked into it")
        row = db.conn().execute("SELECT id, hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
        last_id, head = (row["id"], row["hash"]) if row else (0, GENESIS)
        if items and items[-1].get("lastId") == last_id and items[-1].get("head") == head:
            return None
        if not items:
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        a = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"), "lastId": last_id, "head": head,
             "reason": reason, "prev": prev}
        with open(path, "a", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(a, separators=(",", ":")) + "\n")
            f.flush()
            os.fsync(f.fileno())
        return a


def check_anchors() -> dict:
    """The newest saved anchor must still match the database: the same entry number with the same hash. Because every entry
    holds the hash of the one before it, a match also vouches for every earlier entry."""
    path = anchor_path()
    out = {"configured": bool(path), "checked": 0, "last": None, "lastId": None, "problem": None, "brokenAt": None}
    if not path:
        return out
    try:
        items, problem, _ = _read_anchors(path)
    except (OSError, UnicodeDecodeError) as e:
        out["problem"] = f"The anchor file cannot be read: {getattr(e, 'strerror', None) or e}"
        return out
    out["checked"], out["problem"] = len(items), problem
    if not items:
        return out
    a = items[-1]
    out["last"], out["lastId"] = a.get("ts"), int(a.get("lastId") or 0)
    if not out["problem"]:
        out["problem"], out["brokenAt"] = _mismatch(a)
    return out


def _mismatch(a: dict) -> tuple[str | None, int | None]:
    """Why the database no longer matches a saved anchor, or (None, None) when it does."""
    n = int(a.get("lastId") or 0)
    if not n:
        return None, None
    row = db.conn().execute("SELECT hash FROM audit WHERE id = ?", (n,)).fetchone()
    if row is None:
        return f"Entries up to {n} were saved at {a.get('ts')} but are no longer in the log", n
    if row["hash"] != a.get("head"):
        return f"Entry {n} differs from the copy saved at {a.get('ts')}", n
    return None, None


def to_csv() -> str:
    q = lambda v: '"' + str(v if v is not None else "").replace('"', '""') + '"'
    rows = ["id,time,actor,role,action,target,detail,ip,hash"]
    for e in map(_entry, db.conn().execute(f"SELECT {COLUMNS} FROM audit ORDER BY id")):     # every entry, oldest first
        rows.append(",".join(q(e[k]) if k != "detail" else q(json.dumps(e[k], sort_keys=True)) for k in
                            ("id", "ts", "actor", "role", "action", "target", "detail", "ip", "hash")))
    return "﻿" + "\r\n".join(rows) + f"\r\n# head hash: {verify()['head']}\r\n"
