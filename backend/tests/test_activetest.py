"""Safe penetration checks, run only against small practice sites started by the test on this computer."""
import html
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

import activetest
import audit
import webfetch
from test_enterprise import secure, signin  # noqa: F401  (secure is a fixture)

KEY = "panda-test-key-0123456789"


ALLOWED = "https://partner.example.invalid/shop"
CHECKS = {
    "/contains": lambda to: ALLOWED in to,
    "/starts": lambda to: to.startswith("https://partner.example.invalid"),
    "/slash": lambda to: to.startswith("/"),
    "/exact": lambda to: to == ALLOWED,
}


class Site:
    def __init__(self, safe=False, proof=True):
        self.safe, self.proof, self.seen = safe, proof, []
        site = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                parts = urlsplit(self.path)
                site.seen.append((self.command, self.path))
                query = {k: v[0] for k, v in parse_qs(parts.query, keep_blank_values=True).items()}
                if parts.path == activetest.PROOF_PATH:
                    return self.answer(200 if site.proof else 404, "# panda\n" + (site.token or "") + "\n", "text/plain")
                if parts.path == "/search":
                    q = query.get("q", "")
                    return self.answer(200, f"<html>You searched for {html.escape(q) if site.safe else q}</html>")
                if parts.path == "/item":
                    if "'" in query.get("id", "") and not site.safe:
                        return self.answer(500, "<html>You have an error in your SQL syntax; check the manual near '''</html>")
                    return self.answer(200, "<html>item</html>")
                if parts.path == "/go":
                    target = "/home" if site.safe else query.get("next", "/home")
                    self.send_response(302)
                    self.send_header("Location", target)
                    self.end_headers()
                    return None
                if parts.path in CHECKS:                          # a redirect with a check that can be fooled
                    to = query.get("to", "")
                    if not CHECKS[parts.path](to):
                        return self.answer(406, "<html>not allowed</html>")
                    self.send_response(302)
                    self.send_header("Location", to)
                    self.end_headers()
                    return None
                if parts.path == "/api":
                    return self.answer(200, json.dumps({"echo": query.get("q")}), "application/json")
                return self.answer(404, "<html>no</html>")

            def answer(self, status, body, kind="text/html"):
                self.send_response(status)
                self.send_header("Content-Type", kind)
                self.end_headers()
                self.wfile.write(body.encode())

            do_POST = do_PUT = do_DELETE = do_GET

            def log_message(self, *a):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.host = f"127.0.0.1:{self.server.server_address[1]}"
        self.url = f"http://{self.host}"
        self.token = ""


@pytest.fixture
def make(monkeypatch):
    made = []
    monkeypatch.setattr(activetest, "_pause", lambda seconds: None)

    def build(approve=True, **kw):
        s = Site(**kw)
        made.append(s)
        monkeypatch.setenv("FALCON_WEB_PRIVATE_HOSTS", ",".join(x.host for x in made))
        monkeypatch.setenv("FALCON_PENTEST_TARGETS", ",".join(x.host for x in made) if approve else "other.test")
        monkeypatch.setenv("FALCON_PENTEST_KEY", KEY)
        if approve:
            s.token = activetest.token_for(s.url)
        return s
    yield build
    for s in made:
        s.server.shutdown()


PAGES = ["/search?q=shoes", "/item?id=7", "/go?next=/home", "/api?q=x"]


def run(site, pages=PAGES, environment="Test", confirmed=True):
    return activetest.run(site.url, pages, environment, confirmed)


def found(result):
    return sorted((f["ruleId"], f["severity"]) for f in result["findings"])


def test_the_three_probes_find_the_weak_site_with_get_only(make):
    site = make()
    result = run(site)
    assert found(result) == [("PT-REDIR-001", "Medium"), ("PT-SQL-001", "High"), ("PT-XSS-001", "High")]
    assert {m for m, _ in site.seen} == {"GET"} and len(site.seen) <= activetest.MAX_REQUESTS
    assert result["testedParameters"] == 4 and "shoes" not in json.dumps(result["steps"])
    assert all(f["fix"] and f["alternative"] for f in result["findings"])


@pytest.mark.parametrize("page", [f"/contains?to={ALLOWED}", f"/starts?to={ALLOWED}", "/slash?to=/home"])
def test_a_redirect_check_that_can_be_fooled_is_found(make, page):
    site = make()
    result = run(site, [page])
    assert found(result) == [("PT-REDIR-001", "Medium")]
    assert "disguised" in result["findings"][0]["detail"] and {m for m, _ in site.seen} == {"GET"}


def test_a_redirect_to_a_fixed_list_is_not_reported(make):
    assert found(run(make(), [f"/exact?to={ALLOWED}"])) == []


def test_disguised_addresses_are_tried_only_where_a_redirect_is_likely(make):
    site = make(safe=True)
    run(site, ["/search?q=shoes"])
    assert len(site.seen) == 5          # proof, the page, and one request for each of the three probes


def test_a_safe_site_has_no_findings(make):
    assert found(run(make(safe=True))) == []


@pytest.mark.parametrize("environment,confirmed", [("Production", True), ("production", True), ("", True), ("Test", False), ("Test", "yes")])
def test_production_and_unconfirmed_runs_send_nothing(make, environment, confirmed):
    site = make()
    with pytest.raises(activetest.Refused):
        run(site, environment=environment, confirmed=confirmed)
    assert site.seen == []


def test_a_site_that_is_not_approved_is_never_contacted(make):
    site = make(approve=False)
    with pytest.raises(activetest.Refused, match="approved list"):
        run(site)
    assert site.seen == []


@pytest.mark.parametrize("setting", ["FALCON_PENTEST_TARGETS", "FALCON_PENTEST_KEY"])
def test_the_feature_is_off_unless_the_administrator_sets_both_values(make, monkeypatch, setting):
    site = make()
    monkeypatch.setenv(setting, "short" if setting.endswith("KEY") else "")
    assert not activetest.enabled()
    with pytest.raises(activetest.Refused, match="off"):
        run(site)
    assert site.seen == []


def test_a_bare_host_name_does_not_approve_other_ports(monkeypatch):
    monkeypatch.setenv("FALCON_PENTEST_TARGETS", "test.shop.invalid")
    monkeypatch.setenv("FALCON_PENTEST_KEY", KEY)
    assert activetest.token_for("https://test.shop.invalid") != activetest.token_for("http://test.shop.invalid")
    for url in ("https://test.shop.invalid:8443", "https://other.shop.invalid", "https://test.shop.invalid.evil.invalid"):
        with pytest.raises(activetest.Refused):
            activetest.token_for(url)


@pytest.mark.parametrize("proof,token", [(False, None), (True, "falconscan-pentest=wrong"), (True, "")])
def test_without_the_verification_file_only_that_file_is_read(make, proof, token):
    site = make(proof=proof)
    if token is not None:
        site.token = token
    with pytest.raises(activetest.Refused, match="verification token"):
        run(site)
    assert [p for _, p in site.seen] == [activetest.PROOF_PATH]


@pytest.mark.parametrize("page", ["http://elsewhere.invalid/x?a=1", "//elsewhere.invalid/x?a=1", "search?q=1", "/a b?q=1", "/\\elsewhere?q=1"])
def test_pages_outside_the_site_are_refused(make, page):
    site = make()
    with pytest.raises(activetest.Refused):
        run(site, [page])
    assert site.seen == []


def test_pages_that_may_change_something_are_not_visited(make):
    site = make()
    result = run(site, ["/account/delete?id=1", "/item?action=remove&id=2", "/logout?x=1", "/search", "/search?q=a"])
    visited = " ".join(p for _, p in site.seen)
    assert "delete" not in visited and "remove" not in visited and "logout" not in visited
    note = next(f for f in result["findings"] if f["ruleId"] == "PT-COV-001")["detail"]
    assert "/account/delete" in note and "no parameter" in note


def test_the_request_limit_stops_the_run_and_is_reported(make, monkeypatch):
    monkeypatch.setattr(activetest, "MAX_REQUESTS", 4)
    site = make()
    result = run(site)
    assert len(site.seen) <= 4 and "PT-COV-001" in {f["ruleId"] for f in result["findings"]}


def test_the_api_needs_the_assessor_role_and_logs_runs_and_refusals(secure, make):  # noqa: F811
    site = make()
    viewer, assessor = signin("vera", "viewer"), signin("alan", "assessor")
    body = {"url": site.url, "pages": ["/search?q=secret-value"], "environment": "Test", "confirmed": True}
    assert viewer.post("/pentest/run", json=body).status_code == 403 and site.seen == []
    assert assessor.get("/pentest/config").json() == {"enabled": True, "targets": [site.host], "proofPath": activetest.PROOF_PATH}
    assert assessor.get("/pentest/token", params={"url": site.url}).json()["token"] == site.token
    r = assessor.post("/pentest/run", json=body)
    assert r.status_code == 200 and r.json()["result"]["findings"]
    assert assessor.post("/pentest/run", json={**body, "environment": "Production"}).status_code == 400
    entries = [e for e in audit.entries(50) if e["action"].startswith("pentest.")]
    assert {e["action"] for e in entries} == {"pentest.start", "pentest.finish", "pentest.refused"}
    assert "secret-value" not in json.dumps(entries) and "alan" == entries[0]["actor"]


def test_an_untrusted_certificate_stops_a_penetration_run():
    session = webfetch.Session(require_certificate=True)
    assert session.require_certificate and webfetch.Session().require_certificate is False
