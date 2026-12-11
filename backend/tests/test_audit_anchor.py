"""The audit log's head copied to a file outside the database (FALCON_AUDIT_ANCHOR), and what that copy catches."""
import json
import shutil

import pytest

import audit
import db
import scheduler


@pytest.fixture
def anchor_file(tmp_path, monkeypatch):
    path = tmp_path / "elsewhere" / "audit-anchors.jsonl"
    monkeypatch.setenv("FALCON_AUDIT_ANCHOR", str(path))
    return path


def test_nothing_happens_without_a_file(monkeypatch):
    monkeypatch.delenv("FALCON_AUDIT_ANCHOR", raising=False)
    audit.log("tester", "panda.test")
    assert audit.anchor() is None
    v = audit.verify()
    assert v["ok"] and v["anchors"]["configured"] is False


def test_anchor_written_only_when_the_log_changed(anchor_file):
    audit.log("tester", "panda.test", "one")
    first = audit.anchor("start-up")
    assert first and first["lastId"] == audit.verify()["lastId"] and first["head"] == audit.verify()["head"]
    assert audit.anchor() is None                                    # nothing new: no extra line
    audit.log("tester", "panda.test", "two")
    second = audit.anchor()
    lines = anchor_file.read_text().splitlines()
    assert len(lines) == 2 and json.loads(lines[1]) == second and second["lastId"] == first["lastId"] + 1
    v = audit.verify()
    assert v["ok"] and v["anchors"]["checked"] == 2 and v["anchors"]["lastId"] == second["lastId"]


def test_removing_the_newest_entries_is_caught(anchor_file):
    for n in range(5):
        audit.log("tester", "panda.test", f"entry-{n}")
    saved = audit.anchor()
    assert audit._chain()["ok"]
    with db.tx() as c:                                                 # someone with the database file deletes the tail
        c.execute("DELETE FROM audit WHERE id > ?", (saved["lastId"] - 2,))
    assert audit._chain()["ok"]                                        # the chain alone cannot see it
    v = audit.verify()
    assert not v["ok"] and v["brokenAt"] == saved["lastId"] and "no longer in the log" in v["anchors"]["problem"]


def test_putting_back_an_older_copy_of_the_database_is_caught(anchor_file, tmp_path):
    audit.log("tester", "panda.test", "before the copy")
    db.close_all()
    shutil.copy(tmp_path / "falcon-test.db", tmp_path / "old-copy.db")
    audit.log("tester", "panda.test", "deleted later")
    audit.anchor()
    db.close_all()
    shutil.copy(tmp_path / "old-copy.db", tmp_path / "falcon-test.db")
    audit.log("tester", "panda.test", "written after the restore")    # same entry number, different content
    v = audit.verify()
    assert not v["ok"] and "differs" in v["anchors"]["problem"]


def test_no_new_anchor_covers_up_a_problem(anchor_file):
    for n in range(3):
        audit.log("tester", "panda.test", f"entry-{n}")
    saved = audit.anchor()
    with db.tx() as c:
        c.execute("DELETE FROM audit WHERE id = ?", (saved["lastId"],))
    with pytest.raises(ValueError):
        audit.anchor()
    scheduler.anchor_now("start-up")                                   # the failure is written to the log itself
    assert audit.entries(action="audit.anchor_failed")
    assert len(anchor_file.read_text().splitlines()) == 1
    assert not audit.verify()["ok"]


def test_app_start_and_stop_each_add_a_line(anchor_file):
    from fastapi.testclient import TestClient
    import main
    with TestClient(main.app) as client:
        assert client.get("/admin/audit/verify").json()["anchors"]["checked"] == 1
        audit.log("tester", "panda.test", "while running")
    reasons = [json.loads(x)["reason"] for x in anchor_file.read_text().splitlines()]
    assert reasons == ["start-up", "shut-down"] and audit.verify()["ok"]


def test_editing_the_anchor_file_is_caught(anchor_file):
    audit.log("tester", "panda.test", "one")
    audit.anchor()
    audit.log("tester", "panda.test", "two")
    audit.anchor()
    lines = anchor_file.read_text().splitlines()
    anchor_file.write_text(lines[1] + "\n")                            # the older line removed
    v = audit.verify()
    assert not v["ok"] and "anchor file was changed" in v["anchors"]["problem"]
    with pytest.raises(ValueError):
        audit.anchor()
