"""Two-step sign-in with an authenticator app code or a recovery code."""
import base64

import pytest
from fastapi.testclient import TestClient

import accounts
import audit
import main
import mfa

PW = "correct horse battery"


@pytest.fixture
def secure(monkeypatch):
    monkeypatch.setenv("FALCON_AUTH", "on")
    clock = {"t": 1_800_000_000.0}
    monkeypatch.setattr(mfa, "_now", lambda: clock["t"])
    return clock


def client() -> TestClient:
    c = TestClient(main.app)
    c.headers["X-Falcon-CSRF"] = "1"
    return c


def code_now(secret: str) -> str:
    return mfa._code(secret.replace(" ", ""), int(mfa._now() // mfa.STEP))


def enrol(c: TestClient, clock) -> tuple[str, list[str]]:
    started = c.post("/account/mfa/start").json()
    assert started["uri"].startswith("otpauth://totp/Falcon%20Scan%3A")
    secret = started["secret"]
    r = c.post("/account/mfa/confirm", json={"code": code_now(secret)})
    assert r.status_code == 200, r.text
    clock["t"] += mfa.STEP                       # the next sign-in uses a newer code
    return secret, r.json()["recoveryCodes"]


def test_codes_match_the_published_test_values(monkeypatch):
    secret = base64.b32encode(b"12345678901234567890").decode()          # RFC 6238 appendix B, SHA-1
    for t, want in ((59, "287082"), (1111111109, "081804"), (1234567890, "005924"), (2000000000, "279037")):
        assert mfa._code(secret, t // 30) == want


def test_sign_in_needs_the_code_once_it_is_on(secure):
    accounts.create_user("alice", PW, "assessor")
    c = client()
    assert c.post("/account/login", json={"username": "alice", "password": PW}).status_code == 200
    secret, recovery = enrol(c, secure)
    assert len(recovery) == 10 and c.get("/account/state").json()["user"]["mfa"] is True

    d = client()
    r = d.post("/account/login", json={"username": "alice", "password": PW})
    assert r.json() == {"mfaRequired": True} and "set-cookie" not in r.headers           # no session from the password alone
    assert d.get("/rules").status_code == 401
    assert d.post("/account/login", json={"username": "alice", "password": PW, "code": "000000"}).status_code == 401
    ok = d.post("/account/login", json={"username": "alice", "password": PW, "code": code_now(secret)})
    assert ok.status_code == 200 and d.get("/rules").status_code == 200
    # the same code cannot be used twice
    assert client().post("/account/login", json={"username": "alice", "password": PW, "code": code_now(secret)}).status_code == 401
    # a wrong password never reaches the code step
    assert client().post("/account/login", json={"username": "alice", "password": "wrong one here", "code": "123456"}).status_code == 401


def test_recovery_codes_work_once(secure):
    accounts.create_user("bob", PW, "viewer")
    c = client()
    c.post("/account/login", json={"username": "bob", "password": PW})
    _, recovery = enrol(c, secure)
    assert client().post("/account/login", json={"username": "bob", "password": PW, "code": recovery[0].upper()}).status_code == 200
    assert client().post("/account/login", json={"username": "bob", "password": PW, "code": recovery[0]}).status_code == 401
    assert any(e["action"] == "mfa.recovery_code_used" for e in audit.entries())


def test_wrong_codes_lock_the_account(secure):
    accounts.create_user("carol", PW, "viewer")
    c = client()
    c.post("/account/login", json={"username": "carol", "password": PW})
    enrol(c, secure)
    for _ in range(accounts.MAX_FAILS):
        client().post("/account/login", json={"username": "carol", "password": PW, "code": "111111"})
    assert accounts.public(accounts.get_user(1))["locked"] is True


def test_required_for_admins_blocks_everything_until_set_up(secure, monkeypatch):
    monkeypatch.setenv("FALCON_MFA_REQUIRED", "admins")
    accounts.create_user("root", PW, "admin")
    accounts.create_user("dave", PW, "viewer")
    viewer = client()
    viewer.post("/account/login", json={"username": "dave", "password": PW})
    assert viewer.get("/rules").status_code == 200                                     # not an administrator
    a = client()
    user = a.post("/account/login", json={"username": "root", "password": PW}).json()["user"]
    assert user["mfaSetupRequired"] is True
    assert a.get("/rules").status_code == 403 and a.get("/admin/users").status_code == 403
    secret, _ = enrol(a, secure)
    assert a.get("/rules").status_code == 200
    off = a.post("/account/mfa/off", json={"password": PW, "code": code_now(secret)})
    assert off.status_code == 403                                                      # required, so it stays on


def test_turning_off_needs_password_and_code(secure):
    accounts.create_user("erin", PW, "assessor")
    c = client()
    c.post("/account/login", json={"username": "erin", "password": PW})
    secret, _ = enrol(c, secure)
    assert c.post("/account/mfa/off", json={"password": PW, "code": "000000"}).status_code == 400
    assert c.post("/account/mfa/off", json={"password": PW, "code": code_now(secret)}).json()["user"]["mfa"] is False
    assert client().post("/account/login", json={"username": "erin", "password": PW}).json()["user"]["username"] == "erin"


def test_administrator_can_reset_a_lost_phone(secure):
    accounts.create_user("root", PW, "admin")
    uid = accounts.create_user("fred", PW, "viewer")["id"]
    f = client()
    f.post("/account/login", json={"username": "fred", "password": PW})
    enrol(f, secure)
    a = client()
    a.post("/account/login", json={"username": "root", "password": PW})
    r = a.post(f"/admin/users/{uid}/mfa/reset")
    assert r.status_code == 200 and r.json()["mfa"] is False
    assert f.get("/rules").status_code == 401                                          # their sessions were ended
    assert client().post("/account/login", json={"username": "fred", "password": PW}).json()["user"]["mfa"] is False
    assert any(e["action"] == "mfa.reset" for e in audit.entries())
