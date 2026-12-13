"""The database file is encrypted (SQLCipher), and its key is handled safely."""
import os
import sqlite3
import sys

import pytest

import db
import dbcrypt
import store

SECRET = b"Panda Test confidential flow"


def _file_bytes(p):
    out = b""
    for f in (p, p + "-wal"):
        if os.path.exists(f):
            with open(f, "rb") as h:
                out += h.read()
    return out


def test_new_database_is_encrypted_and_has_a_key_file():
    db.conn()
    store.save_application({"id": "panda-app", "name": SECRET.decode(), "flows": []}, "tester")
    assert db.conn().execute("SELECT name FROM applications").fetchone()["name"] == SECRET.decode()
    p = db.path()
    assert not _file_bytes(p).startswith(dbcrypt.HEADER) and SECRET not in _file_bytes(p)
    with open(p + ".key") as f:
        stored = f.read()
    assert stored.startswith("dpapi:" if sys.platform == "win32" else "raw:")
    if sys.platform == "win32":
        assert dbcrypt.load_key(p, create=False).hex() not in stored            # the key itself is not in the file
    with pytest.raises(sqlite3.DatabaseError):
        sqlite3.connect(p).execute("SELECT * FROM applications").fetchall()      # plain SQLite cannot read it


def test_a_plain_database_from_an_older_version_is_encrypted_once():
    p = db.path()
    c = sqlite3.connect(p)
    c.execute("CREATE TABLE applications (id TEXT PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', "
              "working_dir TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL, "
              "updated_by TEXT NOT NULL DEFAULT '', flows_json TEXT NOT NULL DEFAULT '[]')")
    c.execute("INSERT INTO applications(id, name, created_at, updated_at) VALUES ('a1', ?, '2026', '2026')", (SECRET.decode(),))
    c.commit()
    c.close()
    assert db.conn().execute("SELECT name FROM applications WHERE id='a1'").fetchone()["name"] == SECRET.decode()
    assert p in dbcrypt.migrated
    assert SECRET not in _file_bytes(p) and not os.path.exists(p + ".plain-old") and not os.path.exists(p + ".encrypting")


def test_missing_or_wrong_key_stops_instead_of_starting_empty(monkeypatch):
    db.conn().execute("SELECT 1")
    p = db.path()
    db.close_all()
    os.replace(p + ".key", p + ".key.moved")
    with pytest.raises(dbcrypt.DbKeyError, match="key was not found"):
        db.conn()
    assert not os.path.exists(p + ".key")                                       # no new key made over the database
    monkeypatch.setenv("FALCON_DB_KEY", "ab" * 32)
    with pytest.raises(dbcrypt.DbKeyError, match="cannot be opened with this key"):
        db.conn()
    monkeypatch.delenv("FALCON_DB_KEY")
    os.replace(p + ".key.moved", p + ".key")
    db.close_all()
    assert db.conn().execute("SELECT count(*) FROM users").fetchone()[0] == 0


def test_the_key_can_be_given_by_the_server(monkeypatch):
    monkeypatch.setenv("FALCON_DB_KEY", "cd" * 32)
    db.conn().execute("SELECT 1")
    assert not os.path.exists(db.path() + ".key")
    monkeypatch.setenv("FALCON_DB_KEY", "too-short")
    db.close_all()
    with pytest.raises(dbcrypt.DbKeyError, match="64 hexadecimal"):
        db.conn()


def test_encryption_can_be_turned_off(monkeypatch):
    monkeypatch.setenv("FALCON_DB_ENCRYPTION", "off")
    db.conn().execute("SELECT 1")
    assert _file_bytes(db.path()).startswith(dbcrypt.HEADER)
