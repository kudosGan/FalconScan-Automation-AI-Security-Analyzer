"""Directory sign-in, identity upkeep and per-application access, against ldap3's built-in pretend server."""
import json

import ldap3
import pytest

import access
import accounts
import audit
import directory
import store
from test_enterprise import PW, RISKY, new_client, secure, signin  # noqa: F401  (secure is a fixture)

BASE = "dc=panda,dc=test"
SERVICE = f"cn=svc,{BASE}"
ADMINS, REVIEWERS, OTHERS = f"cn=falcon-admins,ou=groups,{BASE}", f"cn=falcon-reviewers,ou=groups,{BASE}", f"cn=everyone,ou=groups,{BASE}"
RULES = {ADMINS: "admin", REVIEWERS: "assessor"}


class Pretend:
    """One directory: people {name: password}, groups {group dn: [names]}."""

    def __init__(self, people, groups, extra=None):
        self.people, self.groups, self.extra, self.binds, self.down = dict(people), {k: list(v) for k, v in groups.items()}, extra or {}, [], False

    def dn(self, name):
        return f"uid={name},ou=people,{BASE}"

    def open(self, cfg, user, password):
        if self.down:
            raise ldap3.core.exceptions.LDAPSocketOpenError("down")
        self.binds.append(user)
        c = ldap3.Connection(ldap3.Server("pretend"), user=user, password=password, client_strategy=ldap3.MOCK_SYNC, raise_exceptions=False)
        c.strategy.add_entry(SERVICE, {"userPassword": "service-pass", "cn": "svc", "objectClass": "person"})
        for name, pw in self.people.items():
            c.strategy.add_entry(self.dn(name), {"uid": name, "userPassword": pw, "cn": name.title(), "objectClass": "person",
                                                 "entryUUID": self.extra.get(name, f"uuid-{name}")})
        for group, members in self.groups.items():
            c.strategy.add_entry(group, {"objectClass": "groupOfNames", "cn": group.split(",")[0][3:], "member": [self.dn(m) for m in members] or [SERVICE]})
        return c


def config(name="corp", **extra):
    return {"name": name, "type": "ldap", "url": "ldaps://ldap.panda.test", "baseDn": BASE, "bindDn": SERVICE, "bindPasswordEnv": "PANDA_BIND",
            "groupRoles": RULES, **extra}


@pytest.fixture
def ldap(secure, monkeypatch, tmp_path):  # noqa: F811
    pretend = {"corp": Pretend({"ann": "ann-pass-123", "bob": "bob-pass-123", "nog": "nog-pass-123"},
                               {ADMINS: ["ann"], REVIEWERS: ["ann", "bob"], OTHERS: ["nog"]})}

    def use(*configs):
        path = tmp_path / "directories.json"
        path.write_text(json.dumps({"directories": list(configs)}), encoding="utf-8")
        monkeypatch.setenv("FALCON_DIRECTORIES", str(path))

    monkeypatch.setenv("PANDA_BIND", "service-pass")
    monkeypatch.setattr(directory, "_open", lambda cfg, user, password: pretend[cfg["name"]].open(cfg, user, password))
    accounts._unknown_fails.clear()
    use(config())
    pretend["use"] = use
    return pretend


def login(name, password):
    c = new_client()
    return c, c.post("/account/login", json={"username": name, "password": password})


# ---- settings ------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("change,message", [
    ({"url": "ldap://ldap.panda.test"}, "ldaps"), ({"url": "http://x"}, "url"), ({"bindPassword": "x"}, "do not put the password"),
    ({"groupRoles": {"Falcon Admins": "admin"}}, "full DN"), ({"groupRoles": {ADMINS: "root"}}, "full DN"), ({"groupRoles": {}}, "full DN"),
    ({"userFilter": "(uid=x)"}, "{name}"), ({"baseDn": ""}, "baseDn"), ({"name": "Not Allowed"}, "short name")])
def test_unsafe_or_incomplete_settings_are_refused(ldap, change, message):
    ldap["use"](config(**change))
    with pytest.raises(directory.DirectoryError, match=message.replace("{", r"\{")):
        directory.load()


def test_unencrypted_ldap_needs_starttls_or_an_explicit_lab_setting(ldap):
    for extra in ({"startTls": True}, {"allowInsecure": True}):
        ldap["use"](config(url="ldap://ldap.panda.test", **extra))
        assert directory.load()


def test_the_real_connection_checks_the_certificate_and_ignores_referrals():
    cfg = directory._check(config(), set())
    c = directory._open(cfg, "someone", "x")
    assert c.server.ssl and c.server.tls.validate == 2 and c.auto_referrals is False      # 2 is ssl.CERT_REQUIRED


# ---- signing in ------------------------------------------------------------------------------------------------
def test_first_sign_in_creates_the_account_with_the_highest_group_role(ldap):
    c, r = login("ann", "ann-pass-123")
    assert r.status_code == 200, r.text
    user = r.json()["user"]
    assert user["username"] == "ann@corp" and user["role"] == "admin" and user["source"] == "corp" and f"corp/{ADMINS}" in user["groups"]
    assert c.get("/admin/users").status_code == 200
    assert login("ann@corp", "ann-pass-123")[1].status_code == 200 and len(accounts.list_users()) == 1
    assert accounts.get_user(user["id"])["password_hash"] == "directory"


@pytest.mark.parametrize("name,password", [("bob", ""), ("bob", "wrong"), ("nobody", "x" * 12), ("nog", "nog-pass-123"), ("*", "x"), ("bo*", "bob-pass-123"),
                                           ("bob)(uid=*", "bob-pass-123")])
def test_refused_sign_ins_all_look_the_same_and_create_nothing(ldap, name, password):
    r = login(name, password)[1]
    assert r.status_code == 401 and r.json()["detail"] == "Incorrect username or password."
    assert accounts.list_users() == []


def test_an_empty_password_never_reaches_the_directory(ldap):
    login("bob", "")
    assert ldap["corp"].binds == []


def test_a_disabled_active_directory_account_is_refused():
    cfg = {"type": "ad"}
    assert directory._disabled(cfg, {"userAccountControl": "514"}) and not directory._disabled(cfg, {"userAccountControl": "512"})
    assert directory._disabled(cfg, {"userAccountControl": "512", "accountExpires": "116444736000000001"})
    assert not directory._disabled(cfg, {"userAccountControl": "512", "accountExpires": "9223372036854775807"})


def test_repeated_wrong_passwords_stop_reaching_the_directory(ldap):
    for _ in range(accounts.MAX_FAILS):
        login("bob", "wrong")
    before = len(ldap["corp"].binds)
    r = login("bob", "bob-pass-123")[1]
    assert r.status_code == 401 and "Too many" in r.json()["detail"] and len(ldap["corp"].binds) == before


def test_a_local_account_cannot_be_taken_over_by_a_directory_name(ldap):
    accounts.create_user("bob", PW, "viewer")
    assert login("bob", "bob-pass-123")[1].status_code == 401
    assert login("bob", PW)[1].json()["user"]["role"] == "viewer"


def test_several_directories_work_together(ldap):
    ldap["lab"] = Pretend({"ann": "lab-pass-123", "zed": "zed-pass-123"}, {REVIEWERS: ["ann", "zed"]})
    ldap["use"](config(), config("lab"))
    assert login("zed", "zed-pass-123")[1].json()["user"]["username"] == "zed@lab"
    r = login("ann", "ann-pass-123")[1]
    assert r.status_code == 401 and "name@directory" in r.json()["detail"]
    assert login("ann@lab", "lab-pass-123")[1].json()["user"]["role"] == "assessor"
    assert login("ann@corp", "ann-pass-123")[1].json()["user"]["role"] == "admin"
    assert login("ann@corp", "lab-pass-123")[1].status_code == 401


def test_an_unreachable_directory_says_so_and_local_administrators_still_get_in(ldap):
    accounts.create_user("rescue", PW, "admin")
    ldap["corp"].down = True
    r = login("bob", "bob-pass-123")[1]
    assert r.status_code == 401 and "could not be reached" in r.json()["detail"]
    assert login("rescue", PW)[1].status_code == 200


# ---- keeping identities up to date --------------------------------------------------------------------------------
def test_sync_removes_leavers_and_applies_role_changes(ldap):
    ann, bob = login("ann", "ann-pass-123")[0], login("bob", "bob-pass-123")[0]
    del ldap["corp"].people["bob"]
    ldap["corp"].groups[ADMINS] = []
    result = accounts.sync_directories()
    assert result["removed"] == 1 and result["updated"] == 1 and result["errors"] == []
    assert bob.get("/rules").status_code == 401 and ann.get("/rules").status_code == 401
    assert login("ann", "ann-pass-123")[1].json()["user"]["role"] == "assessor"
    assert {"identity.deprovisioned", "identity.updated"} <= {e["action"] for e in audit.entries(50)}


def test_sync_changes_nothing_when_the_directory_is_down(ldap):
    bob = login("bob", "bob-pass-123")[0]
    ldap["corp"].down = True
    result = accounts.sync_directories()
    assert result["removed"] == 0 and result["errors"] and bob.get("/rules").status_code == 200


def test_a_new_person_with_an_old_name_does_not_inherit_name_based_access(ldap):
    login("bob", "bob-pass-123")
    store.save_application({"id": "secret", "name": "Secret", "flows": []}, "x")
    access.set_list("secret", ["user:bob@corp"])
    ldap["corp"].extra["bob"] = "a-different-person"
    assert accounts.sync_directories()["removed"] == 1
    login("bob", "bob-pass-123")
    assert access.get("secret") == []


def test_directory_accounts_are_managed_in_the_directory_and_can_be_blocked_here(ldap):
    accounts.create_user("rescue", PW, "admin")
    login("bob", "bob-pass-123")
    bob = next(u for u in accounts.list_users() if u["username"] == "bob@corp")
    for change in ({"role": "admin"}, {"password": "another long password 1"}):
        with pytest.raises(ValueError, match="directory"):
            accounts.update_user(bob["id"], **change)
    accounts.update_user(bob["id"], active=False)
    accounts.sync_directories()
    assert login("bob", "bob-pass-123")[1].status_code == 401


def test_a_directory_administrator_does_not_count_as_the_way_in(ldap):
    accounts.create_user("rescue", PW, "admin")
    login("ann", "ann-pass-123")
    rescue = next(u for u in accounts.list_users() if u["username"] == "rescue")
    with pytest.raises(ValueError, match="at least one"):
        accounts.update_user(rescue["id"], active=False)


def test_turning_directory_sign_in_off_ends_its_sessions(ldap, monkeypatch):
    bob = login("bob", "bob-pass-123")[0]
    monkeypatch.delenv("FALCON_DIRECTORIES")
    assert bob.get("/rules").status_code == 401


def test_the_admin_screen_never_shows_passwords_or_the_service_account(ldap):
    ann = login("ann", "ann-pass-123")[0]
    shown = ann.get("/admin/directory").text
    assert "service-pass" not in shown and SERVICE not in shown and "PANDA_BIND" not in shown and ADMINS in shown
    assert ann.post("/admin/directory/corp/test").status_code == 200


# ---- who may see which application ----------------------------------------------------------------------------------
@pytest.fixture
def restricted(secure):  # noqa: F811
    for app_id, name in (("open", "Open app"), ("hidden", "Hidden app")):
        store.save_application({"id": app_id, "name": name, "flows": [{"filename": "f.json", "content": RISKY}]}, "x")
        store.add_assessment({"id": f"rec-{app_id}", "appId": app_id, "appName": name, "response": {"results": []}}, "x")
        store.set_issue(f"{app_id}|abc", "x", "Open", "note")
    access.set_list("hidden", ["user:inside"])
    return {"admin": signin("root1", "admin"), "inside": signin("inside", "assessor"), "outside": signin("outsider", "assessor")}


def seen(client):
    d = client.get("/data/bootstrap").json()
    return ({a["id"] for a in d["applications"]}, {a["id"] for a in d["assessments"]}, set(d["issues"]))


def test_only_listed_people_and_administrators_see_a_restricted_application(restricted):
    everything = ({"open", "hidden"}, {"rec-open", "rec-hidden"}, {"open|abc", "hidden|abc"})
    assert seen(restricted["admin"]) == everything and seen(restricted["inside"]) == everything
    assert seen(restricted["outside"]) == ({"open"}, {"rec-open"}, {"open|abc"})
    assert "Hidden app" not in restricted["outside"].get("/data/bootstrap").text


@pytest.mark.parametrize("method,path,body", [
    ("post", "/data/applications", {"id": "hidden", "name": "mine now", "flows": []}),
    ("put", "/data/applications/hidden", {"name": "mine now", "flows": []}),
    ("delete", "/data/applications/hidden", None),
    ("post", "/data/assessments", {"id": "new", "appId": "hidden", "response": {"results": []}}),
    ("post", "/data/assessments", {"id": "rec-hidden", "appId": "open", "response": {"results": []}}),
    ("patch", "/data/assessments/rec-hidden", None),
    ("delete", "/data/assessments/rec-hidden", None),
    ("put", "/data/issues", {"key": "hidden|abc", "status": "Noise"}),
    ("post", "/data/import", {"issues": {"hidden|new": {"status": "Noise"}}}),
    ("post", "/data/import", {"assessments": [{"id": "z", "appId": "hidden", "response": {}}]}),
    ("post", "/schedules", {"name": "s", "sourceType": "application", "sourceRef": "hidden", "intervalMinutes": 60, "failOn": "High"}),
    ("post", "/tickets", {"issueKey": "hidden|abc", "title": "t"}),
    ("post", "/data/report-events", {"report": "saa", "appId": "hidden"}),
])
def test_every_way_into_a_restricted_application_is_closed(restricted, method, path, body):
    client = restricted["outside"]
    r = getattr(client, method)(path, **({"json": body} if body is not None else {}))
    assert r.status_code == 404, (r.status_code, r.text)
    assert seen(restricted["admin"]) == ({"open", "hidden"}, {"rec-open", "rec-hidden"}, {"open|abc", "hidden|abc"})
    assert store.list_applications()[1]["name"] == "Hidden app"
    assert any(e["action"] == "access.denied" and e["actor"] == "outsider" for e in audit.entries(20))


def test_schedules_of_a_restricted_application_are_hidden_and_protected(restricted):
    made = restricted["inside"].post("/schedules", json={"name": "private", "sourceType": "application", "sourceRef": "hidden", "intervalMinutes": 60}).json()
    outside = restricted["outside"]
    assert outside.get("/schedules").json()["schedules"] == [] and restricted["inside"].get("/schedules").json()["schedules"]
    assert outside.post(f"/schedules/{made['id']}/run").status_code == 404
    assert outside.patch(f"/schedules/{made['id']}", json={"enabled": False}).status_code == 404
    assert outside.delete(f"/schedules/{made['id']}").status_code == 404


def test_deleting_the_application_keeps_its_saved_results_restricted(restricted):
    assert restricted["inside"].delete("/data/applications/hidden").status_code == 200
    assert "rec-hidden" not in seen(restricted["outside"])[1] and "rec-hidden" in seen(restricted["inside"])[1]


def test_report_exports_are_recorded_and_viewers_can_record_them(restricted):
    viewer = signin("vera", "viewer")
    assert viewer.post("/data/report-events", json={"report": "csv", "appId": "open", "assessmentId": "rec-open"}).status_code == 200
    assert viewer.post("/data/report-events", json={"report": "anything"}).status_code == 400
    assert viewer.post("/data/report-events", json={"report": "csv", "appId": "hidden"}).status_code == 404
    entry = next(e for e in audit.entries(20) if e["action"] == "report.export")
    assert entry["actor"] == "vera" and entry["detail"]["report"] == "csv"


def test_only_administrators_change_access_and_each_change_is_logged(restricted):
    assert restricted["inside"].put("/admin/access/hidden", json={"principals": []}).status_code == 403
    bad = restricted["admin"].put("/admin/access/hidden", json={"principals": ["everyone"]})
    assert bad.status_code == 400
    r = restricted["admin"].put("/admin/access/hidden", json={"principals": ["user:Outsider", f"group:corp/{REVIEWERS}"]})
    assert r.json()["principals"] == [f"group:corp/{REVIEWERS}", "user:outsider"]
    assert "hidden" in seen(restricted["outside"])[0] and "hidden" not in seen(restricted["inside"])[0]
    assert next(e for e in audit.entries(20) if e["action"] == "access.change")["detail"]["entries"] == 2


def test_group_entries_follow_directory_membership(ldap):
    store.save_application({"id": "team", "name": "Team app", "flows": []}, "x")
    access.set_list("team", [f"group:corp/{REVIEWERS}"])
    bob = login("bob", "bob-pass-123")[0]
    assert "team" in seen(bob)[0]
    ldap["corp"].groups[REVIEWERS] = ["ann"]
    ldap["corp"].groups[OTHERS] = ["bob"]
    accounts.sync_directories()
    assert bob.get("/data/bootstrap").status_code == 401


def test_an_existing_database_gets_the_new_columns(tmp_path, monkeypatch):
    import sqlite3
    old = tmp_path / "old.db"
    c = sqlite3.connect(old)
    c.executescript("CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE, display_name TEXT NOT NULL DEFAULT '', "
                    "password_hash TEXT NOT NULL, role TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1, failed_count INTEGER NOT NULL DEFAULT 0, "
                    "locked_until REAL NOT NULL DEFAULT 0, created_at TEXT NOT NULL, last_login TEXT);"
                    "INSERT INTO users(username, password_hash, role, created_at) VALUES ('old', 'x', 'admin', '2026');")
    c.commit()
    c.close()
    monkeypatch.setenv("FALCON_DB", str(old))
    assert [(u["username"], u["source"], u["groups"]) for u in accounts.list_users()] == [("old", "local", [])]
