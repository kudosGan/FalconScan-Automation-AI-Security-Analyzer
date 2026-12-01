"""Signed-in penetration runs and the two-account permission test, on a practice shop started by the test on this computer.
Every account, password and token here is made up."""
import html
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

import activetest
import audit
import signin
from test_enterprise import secure, signin as app_user  # noqa: F401  (secure is a fixture)

KEY = "panda-test-key-0123456789"
USERS = {"anna": "PandaTest-anna-pass", "ben": "PandaTest-ben-pass"}
SESSIONS = {"anna": "sess-anna-4f9c2b7d10e8", "ben": "sess-ben-8a31e6c5f2b9"}
TOKENS = {"anna": "tok-anna-0c9d8e7f6a5b4c3d", "ben": "tok-ben-1a2b3c4d5e6f7a8b"}
ORDERS = {"101": ("anna", "Panda Test order 101, made-up address of Anna"), "202": ("ben", "Panda Test order 202, made-up address of Ben")}
SECRETS = [*USERS.values(), *SESSIONS.values(), *TOKENS.values()]


class Shop:
    def __init__(self, secure_orders=False, expire_after=None, form_action="/login", form_method="post"):
        self.secure_orders, self.expire_after = secure_orders, expire_after
        self.form_action, self.form_method = form_action, form_method
        self.seen, self.posts, self.proof, self.signed_requests = [], [], "", 0
        shop = self

        class Handler(BaseHTTPRequestHandler):
            def who(self):
                cookie = dict(p.strip().split("=", 1) for p in self.headers.get("Cookie", "").split(";") if "=" in p)
                user = next((u for u, s in SESSIONS.items() if cookie.get("shop_session") == s), None)
                if user is None:
                    bearer = self.headers.get("Authorization", "").removeprefix("Bearer ")
                    user = next((u for u, t in TOKENS.items() if bearer == t), None)
                if user:
                    shop.signed_requests += 1
                    if shop.expire_after is not None and shop.signed_requests > shop.expire_after:
                        return None
                return user

            def do_GET(self):
                parts = urlsplit(self.path)
                query = {k: v[0] for k, v in parse_qs(parts.query).items()}
                shop.seen.append((self.path, self.headers.get("Cookie"), self.headers.get("Authorization")))
                path, user = parts.path, self.who()
                if path == activetest.PROOF_PATH:
                    return self.answer(200, shop.proof, "text/plain")
                if path == "/login":
                    return self.answer(200, f'<form action="{shop.form_action}" method="{shop.form_method}"><input type="hidden" name="csrf" value="form-token-77">'
                                            '<input type="text" name="user"><input type="password" name="pass"></form>', cookies=["pre=visit-1; Path=/"])
                if path == "/account":
                    return self.answer(200, f"<h1>My account</h1><p>Signed in as {user}</p>") if user else self.answer(302, "", location="/login")
                if path == "/shop":
                    return self.answer(200, "<h1>Public shop page</h1><p>Everyone sees the same long list of made-up products here.</p>")
                if path == "/search":
                    return self.answer(200, f"<html>Results for {query.get('q', '')}</html>") if user else self.answer(401, "sign in")
                if path.startswith("/orders/"):
                    owner, text = ORDERS.get(path.rsplit("/", 1)[1], (None, ""))
                    if not owner:
                        return self.answer(404, "no")
                    if not user:
                        return self.answer(401, "sign in")
                    if shop.secure_orders and user != owner:
                        return self.answer(403, "not yours")
                    return self.answer(200, f"<html><h1>Order</h1><p>{html.escape(text)}</p></html>")
                if path == "/invoices/all":                      # open to anyone, signed in or not
                    return self.answer(200, "<html><h1>All invoices</h1><p>Panda Test private invoice list, made-up totals 123.45</p></html>")
                return self.answer(404, "no")

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
                shop.posts.append((self.path, body, self.headers.get("Content-Type")))
                if self.path == "/login":
                    f = {k: v[0] for k, v in parse_qs(body).items()}
                    if f.get("csrf") == "form-token-77" and USERS.get(f.get("user")) == f.get("pass") and "pre=visit-1" in self.headers.get("Cookie", ""):
                        return self.answer(302, "", location="/account", cookies=[f"shop_session={SESSIONS[f['user']]}; HttpOnly"])
                    return self.answer(200, "wrong")
                if self.path == "/api/login":
                    f = json.loads(body)
                    if USERS.get(f.get("email")) == f.get("password"):
                        return self.answer(200, json.dumps({"data": {"accessToken": TOKENS[f["email"]]}}), "application/json")
                    return self.answer(401, "no")
                return self.answer(404, "no")

            def answer(self, status, body, kind="text/html", location=None, cookies=()):
                self.send_response(status)
                self.send_header("Content-Type", kind)
                if location:
                    self.send_header("Location", location)
                for c in cookies:
                    self.send_header("Set-Cookie", c)
                self.end_headers()
                self.wfile.write(body.encode())

            def log_message(self, *a):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.host = f"127.0.0.1:{self.server.server_address[1]}"
        self.url = f"http://{self.host}"


@pytest.fixture
def make(monkeypatch):
    made = []
    monkeypatch.setattr(activetest, "_pause", lambda seconds: None)

    def build(**kw):
        shop = Shop(**kw)
        made.append(shop)
        monkeypatch.setenv("FALCON_WEB_PRIVATE_HOSTS", ",".join(s.host for s in made))
        monkeypatch.setenv("FALCON_PENTEST_TARGETS", ",".join(s.host for s in made))
        monkeypatch.setenv("FALCON_PENTEST_KEY", KEY)
        shop.proof = activetest.token_for(shop.url)
        return shop
    yield build
    for s in made:
        s.server.shutdown()


CHECK = {"checkPage": "/account", "checkText": "Signed in as"}


def way(kind, user="anna", **extra):
    base = {"cookie": {"type": "cookie", "value": f"shop_session={SESSIONS[user]}"},
            "bearer": {"type": "bearer", "value": f"Bearer {TOKENS[user]}"},
            "form": {"type": "form", "username": user, "password": USERS[user], "loginPage": "/login"},
            "json": {"type": "json", "username": user, "password": USERS[user], "loginPage": "/api/login", "userField": "email", "tokenField": "data.accessToken"}}[kind]
    return {**base, **CHECK, "checkText": f"Signed in as {user}", **extra}


def rules(result):
    return sorted((f["ruleId"], f["severity"]) for f in result["findings"])


@pytest.mark.parametrize("kind", ["cookie", "bearer", "form", "json"])
def test_each_way_of_signing_in_reaches_the_pages_behind_it(make, kind):
    shop = make()
    result = activetest.run(shop.url, ["/search?q=shoes"], "Test", True, way(kind))
    assert rules(result) == [("PT-XSS-001", "High")], result["findings"]
    assert result["metadata"]["Signed in"] == f"Yes ({kind})" and result["testedParameters"] == 1
    assert len(shop.posts) == (1 if kind in ("form", "json") else 0)               # one sign-in, and nothing else is posted
    shown = json.dumps(result)
    assert not [s for s in SECRETS if s in shown] and "form-token-77" not in shown


def test_without_signing_in_the_same_page_is_reported_as_not_tested(make):
    shop = make()
    assert rules(activetest.run(shop.url, ["/search?q=shoes"], "Test", True)) == [("PT-COV-001", "Medium")]


def test_the_verification_file_is_read_before_any_sign_in_detail_is_sent(make):
    shop = make()
    shop.proof = "nothing here"
    with pytest.raises(activetest.Refused, match="verification token"):
        activetest.run(shop.url, ["/search?q=1"], "Test", True, way("cookie"))
    assert [(p, c, a) for p, c, a in shop.seen] == [(activetest.PROOF_PATH, None, None)] and shop.posts == []


@pytest.mark.parametrize("spec,message", [
    (way("cookie", value="shop_session=stale-session-value-000"), "could not confirm"),
    (way("form", password="wrong-password-1"), "tried once"),
    (way("json", password="wrong-password-1"), "tried once"),
    ({**way("cookie"), "checkPage": "/shop", "checkText": ""}, "could not confirm"),
    ({**way("cookie"), "checkPage": "https://elsewhere.invalid/x"}, "belongs to the site"),
    (way("cookie", value="a=b\r\nX-Injected: 1"), "name=value"),
    (way("bearer", value="abc\ndef-injected-header"), "access token"),
    ({**way("form"), "password": ""}, "user name and password"),
    ({**way("form"), "loginPage": "/shop"}, "No sign-in form")])
def test_a_sign_in_that_cannot_be_confirmed_tests_nothing(make, spec, message):
    shop = make()
    with pytest.raises(activetest.Refused, match=message) as refused:
        activetest.run(shop.url, ["/search?q=shoes"], "Test", True, spec)
    assert not [p for p, _, _ in shop.seen if p.startswith("/search")] and len(shop.posts) <= 1
    assert not [s for s in [*SECRETS, "wrong-password-1", "stale-session-value-000", "X-Injected"] if s in str(refused.value)]


@pytest.mark.parametrize("options,message", [({"form_action": "https://login.elsewhere.invalid/sso"}, "different address"),
                                             ({"form_method": "get"}, "does not use POST")])
def test_a_password_is_not_sent_elsewhere_or_put_in_an_address(make, options, message):
    shop = make(**options)
    with pytest.raises(activetest.Refused, match=message):
        activetest.run(shop.url, ["/search?q=1"], "Test", True, way("form"))
    assert shop.posts == [] and not [p for p, _, _ in shop.seen if USERS["anna"] in p]


@pytest.mark.parametrize("url,ok", [("https://test.shop.invalid", True), ("http://127.0.0.1:3000", True), ("http://localhost", True),
                                    ("http://test.shop.invalid", False), ("http://10.0.0.5", False)])
def test_sign_in_details_need_https_except_on_this_computer(url, ok):
    if ok:
        signin.check_transport(url)
    else:
        with pytest.raises(signin.SignInError, match="https"):
            signin.check_transport(url)


def test_a_session_never_sends_its_sign_in_to_another_address():
    session = signin.Session("https://test.shop.invalid", activetest.origin, lambda u, h: pytest.fail("sent"), lambda u, h, b: pytest.fail("sent"))
    session.use_token("made-up-token-123456")
    for url in ("https://evil.invalid/", "http://test.shop.invalid/", "https://test.shop.invalid:8443/"):
        with pytest.raises(signin.SignInError, match="different address"):
            session.get(url)


def test_a_session_that_ends_during_the_run_is_not_reported_as_clean(make):
    shop = make(expire_after=2)
    result = activetest.run(shop.url, ["/search?q=a", "/search?q=b"], "Test", True, way("cookie"))
    note = next(f for f in result["findings"] if f["ruleId"] == "PT-COV-001")["detail"]
    assert "sign-in ended" in note or "sign-in had ended" in note


# ---- two accounts --------------------------------------------------------------------------------------------------------
PAGES = ["/orders/101 | made-up address of Anna", "/invoices/all | Panda Test private invoice list"]


def access_run(shop, pages=PAGES, first=None, second=None):
    return activetest.run_access(shop.url, pages, "Test", True, first or way("cookie"), second or way("bearer", "ben"))


def test_another_users_record_and_an_open_page_are_found(make):
    shop = make()
    result = access_run(shop)
    assert rules(result) == [("PT-AC-001", "High"), ("PT-AC-002", "High")], result["findings"]
    assert "/orders/101" in next(f for f in result["findings"] if f["ruleId"] == "PT-AC-002")["detail"]
    shown = json.dumps(result)
    assert not [s for s in [*SECRETS, "made-up address of Anna", "private invoice list"] if s in shown]
    assert shop.posts == []


def test_correct_permissions_give_no_findings(make):
    shop = make(secure_orders=True)
    assert rules(access_run(shop, ["/orders/101 | made-up address of Anna"])) == []


def test_without_owner_text_a_matching_page_is_only_medium_and_other_results_are_undecided(make):
    assert rules(access_run(make(), ["/orders/101"])) == [("PT-AC-002", "Medium")]
    assert rules(access_run(make(secure_orders=True), ["/orders/101"])) == []


def test_pages_the_owner_cannot_open_are_not_counted_as_safe(make):
    result = access_run(make(), ["/orders/999", "/orders/202 | made-up address of Anna", "/orders/101/delete"])
    assert rules(result) == [("PT-COV-001", "Medium")] and result["testedParameters"] == 0


@pytest.mark.parametrize("first,second,message", [
    (way("cookie"), way("cookie"), "same"), (way("cookie"), None, "two different"), (None, way("cookie"), "two different"),
    (way("form"), way("json"), "same")])
def test_the_permission_test_needs_two_different_accounts(make, first, second, message):
    shop = make()
    with pytest.raises(activetest.Refused, match=message):
        activetest.run_access(shop.url, PAGES, "Test", True, first or {}, second or {})
    assert shop.seen == [] and shop.posts == []


def test_the_permission_test_keeps_the_approval_rules(make, monkeypatch):
    shop = make()
    with pytest.raises(activetest.Refused, match="never Production"):
        activetest.run_access(shop.url, PAGES, "Production", True, way("cookie"), way("cookie", "ben"))
    monkeypatch.setenv("FALCON_PENTEST_TARGETS", "other.invalid")
    with pytest.raises(activetest.Refused, match="approved list"):
        access_run(shop)
    assert shop.seen == []


def test_the_api_runs_signed_in_tests_without_logging_or_saving_secrets(secure, make):  # noqa: F811
    shop = make()
    client = app_user("alan", "assessor")
    body = {"url": shop.url, "pages": PAGES, "environment": "Test", "confirmed": True, "kind": "access", "signIn": way("form"), "secondSignIn": way("json", "ben")}
    r = client.post("/pentest/run", json=body)
    assert r.status_code == 200, r.text
    assert {f["ruleId"] for f in r.json()["result"]["findings"]} == {"PT-AC-001", "PT-AC-002"}
    bad = client.post("/pentest/run", json={**body, "signIn": way("form", password="wrong-password-1")})
    assert bad.status_code == 400
    everything = r.text + bad.text + json.dumps(audit.entries(100)) + audit.to_csv() + client.get("/data/bootstrap").text
    assert not [s for s in [*SECRETS, "wrong-password-1"] if s in everything]
    assert {"form"} == {e["detail"]["signedInBy"] for e in audit.entries(20) if e["action"] == "pentest.start"}
    assert client.post("/pentest/run", json={**body, "kind": "something"}).status_code == 400
