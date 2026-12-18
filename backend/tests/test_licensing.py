from datetime import date

import pytest
from fastapi.testclient import TestClient

import licensing
import make_license
from main import app

SCAN = {"files": []}


@pytest.fixture
def on(tmp_path, monkeypatch):
    monkeypatch.setattr(licensing, "PUBLIC_KEY_FILE", tmp_path / "public.txt")
    monkeypatch.setattr(make_license, "PRIVATE_KEY_FILE", tmp_path / "private.pem")
    make_license.init()
    return TestClient(app)


def test_nothing_is_restricted_until_licensing_is_switched_on():
    client = TestClient(app)
    assert client.get("/license").json()["active"]
    assert client.post("/scan/upload", json=SCAN).status_code == 200


def test_trial_and_premium_open_scanning_until_the_end_date(on):
    assert on.post("/scan/upload", json=SCAN).status_code == 402
    for plan in licensing.PLANS:
        key = make_license.issue(plan, "Panda Test Company", "2099-01-01")
        assert on.put("/admin/license", json={"key": key}).json()["plan"] == plan
        assert on.post("/scan/upload", json=SCAN).status_code == 200
    on.put("/admin/license", json={"key": make_license.issue("trial", "Panda Test Company", "2020-01-01")})
    assert on.post("/scan/upload", json=SCAN).status_code == 402
    assert licensing.status(date(2019, 12, 31))["active"]


def test_an_edited_or_made_up_key_is_refused(on):
    prefix, body, signature = make_license.issue("trial", "Panda Test Company", "2099-01-01").split(".")
    other = make_license.issue("premium", "Panda Test Company", None).split(".")[1]
    for key in (f"{prefix}.{other}.{signature}", "FS1.abc.def", ""):
        assert on.put("/admin/license", json={"key": key}).status_code == 400


def test_five_access_keys_open_the_app_and_only_their_fingerprints_are_kept(on, tmp_path, monkeypatch):
    monkeypatch.setattr(make_license, "ACCESS_KEY_LIST", tmp_path / "access-keys.txt")
    make_license.access()
    keys = [line.split(". ", 1)[1] for line in (tmp_path / "access-keys.txt").read_text().splitlines()]
    assert len(keys) == 5 and all([len(g) for g in k.split()] == [4, 4, 4, 4, 5] and k.replace(" ", "").isalnum() for k in keys)
    assert not any(k.replace(" ", "") in licensing.ACCESS_KEYS_FILE.read_text() for k in keys)
    for key in keys:
        assert on.put("/admin/license", json={"key": key}).json()["active"]
    assert on.put("/admin/license", json={"key": "A" * 21}).status_code == 400
