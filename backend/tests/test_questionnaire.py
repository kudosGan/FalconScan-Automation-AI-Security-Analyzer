"""The application questionnaire: templates, the client form, untrusted answers, the pre-scan gate, the planner and access."""
import copy
import json
import re

import pytest

import access
import audit
import questionnaire as Q
import scheduler
import store
from test_enterprise import RISKY, new_client, secure, signin  # noqa: F401  (secure is a fixture)


def answers_for(definition, **extra):
    a = {"app_name": "Panda Test Shop", "org": "Panda Test Client", "app_owner": "Pat Owner, product lead", "purpose": "A made-up online shop for practice.",
         "criticality": "High", "approver": "Alex Approver, head of security", "data_kinds": ["Personal information"], "data_class": "Confidential",
         "hosting_model": "Public cloud", "exposure": "The public internet", "provider_allows": "Yes, we checked the provider's policy",
         "test_envs": ["Test"], "scan_stage": "Before release", "signin_method": ["User name and password"], "permission_written": "Yes, in writing",
         "declared_by": "Pat Owner", "app_type": [Q.WEB]}
    a.update(extra)
    return {k: v for k, v in a.items() if k in {q["id"] for _, q in Q._walk(definition)}}


def file_for(definition, answers):
    return {"format": Q.ANSWERS_FORMAT, "version": 1, "questionnaire": {"id": definition["id"], "name": definition["name"], "digest": Q.digest(definition)}, "answers": answers}


@pytest.fixture
def web(secure):  # noqa: F811
    d = Q.template("web")
    store.save_application({"id": "shop", "name": "Panda Test Shop", "flows": [{"filename": "f.json", "content": RISKY}]}, "x")
    Q.attach("shop", d, "alan")
    return d


# ---- the questionnaires ----------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("name", list(Q.TEMPLATES))
def test_every_built_in_questionnaire_is_valid_and_has_the_cloud_section(name):
    d = Q.template(name)
    Q.validate_definition({**d, "builtin": False})
    titles = [s["title"] for s in d["sections"]]
    assert len(titles) == 9 and "4. Cloud hosting" in titles and titles[-1] == "9. Permission to test"
    assert all(q["id"] for _, q in Q._walk(d)) and len({q["id"] for _, q in Q._walk(d)}) == sum(len(s["questions"]) for s in d["sections"])


def test_a_template_for_one_kind_of_application_leaves_the_others_out_and_fixes_the_type():
    web, standard = Q.template("web"), Q.template("standard")
    ids = lambda d: {q["id"] for _, q in Q._walk(d)}
    assert {"pp_env", "agent_platform", "rpa_product"} & ids(web) == set() and {"pp_env", "agent_platform", "rpa_product"} <= ids(standard)
    assert web["fixed"] == {"app_type": [Q.WEB]} and {"web_stack", "source_available"} <= ids(web)
    assert Q.template("modeldriven")["fixed"]["app_type"] == [Q.MD]
    assert not [q for q in Q.visible(web, {}) if q["id"] == "agent_platform"]


def test_questions_appear_according_to_earlier_answers():
    d = Q.template("standard")
    shown = lambda a: {q["id"] for q in Q.visible(d, a)}
    assert "web_stack" not in shown({}) and "web_stack" in shown({"app_type": [Q.WEB]})
    assert "pp_env" in shown({"app_type": [Q.MD]}) and "cloud_provider" not in shown({}) and "cloud_provider" in shown({"hosting_model": "Public cloud"})
    assert "cloud_provider" not in shown({"hosting_model": "On-premises"})
    assert "test_accounts" not in shown({"signin_method": ["There is no sign-in"]}) and "test_accounts" in shown({"signin_method": ["User name and password"]})
    assert "test_account_names" not in shown({"signin_method": ["API key or token"]}) and "test_account_names" in shown({"signin_method": ["API key or token"], "test_accounts": "One"})
    assert "permission_by" not in shown({"permission_written": "No"}) and "permission_by" in shown({"permission_written": "Pending"})


def test_required_questions_are_counted_only_when_they_show(web):
    left = {q["id"] for q in Q.missing(web, {})}
    assert {"app_name", "permission_written", "declared_by", "provider_allows"} <= left and "pp_env" not in left
    assert Q.missing(web, answers_for(web)) == []
    assert [q["id"] for q in Q.missing(web, answers_for(web, org=""))] == ["org"]
    assert "org" in {q["id"] for q in Q.missing(web, {k: v for k, v in answers_for(web).items() if k != "org"})}


# ---- custom questionnaires ---------------------------------------------------------------------------------------------------
def test_a_custom_copy_can_change_and_add_questions_but_not_drop_the_core_ones(secure):  # noqa: F811
    d = Q.template("standard")
    d["name"] = "Our questionnaire"
    d["sections"][0]["questions"].append({"id": "cost_centre", "label": "Cost centre", "type": "text", "required": True})
    saved = Q.save_custom("custom-our-team", d, "alan")
    assert saved["id"] == "custom-our-team" and saved["builtin"] is False and "cost_centre" in {q["id"] for _, q in Q._walk(saved)}
    assert any(t["id"] == "custom-our-team" for t in Q.list_templates()) and Q.get_definition("custom-our-team")["revision"] == 1
    assert Q.save_custom("custom-our-team", d, "alan")["revision"] == 2
    for core in Q.REQUIRED_CORE:
        broken = copy.deepcopy(d)
        for s in broken["sections"]:
            s["questions"] = [q for q in s["questions"] if q["id"] != core]
        with pytest.raises(Q.Invalid, match="cannot be removed|earlier question"):
            Q.validate_definition(broken)
    optional = copy.deepcopy(d)
    next(q for _, q in Q._walk(optional) if q["id"] == "permission_written")["required"] = False
    with pytest.raises(Q.Invalid, match="stay required"):
        Q.validate_definition(optional)


@pytest.mark.parametrize("change,message", [
    (lambda d: d.update(format="other"), "not a Falcon Scan questionnaire"), (lambda d: d.update(name=""), "needs a name"),
    (lambda d: d["sections"].clear(), "from 1 to"), (lambda d: d["sections"][0]["questions"][0].update(type="script"), "type must be"),
    (lambda d: d["sections"][0]["questions"][1].update(id="app_name"), "its own short id"), (lambda d: d["sections"][0]["questions"][0].update(id="Bad Id!"), "short id"),
    (lambda d: d["sections"][0]["questions"][0].update(label=""), "needs wording"),
    (lambda d: d["sections"][1]["questions"][0].update(options=[]), "needs from 1"),
    (lambda d: d["sections"][0]["questions"][0].update(showIf={"q": "later_question", "has": ["x"]}), "earlier question"),
    (lambda d: d["sections"][0]["questions"][2].update(showIf={"q": "app_name"}), "condition is empty")])
def test_broken_questionnaire_files_are_refused(change, message):
    d = Q.template("standard")
    change(d)
    with pytest.raises(Q.Invalid, match=message):
        Q.validate_definition(d)


def test_a_questionnaire_file_cannot_carry_code_or_oversized_content():
    d = Q.template("standard")
    d["name"] = "<script>alert(1)</script>" + "x" * 500
    d["sections"][0]["questions"][0]["help"] = "y" * 5000
    d["sections"][0]["questions"][0]["onclick"] = "alert(1)"
    clean = Q.validate_definition(d)
    assert len(clean["name"]) <= 100 and len(clean["sections"][0]["questions"][0]["help"]) <= 300 and "onclick" not in clean["sections"][0]["questions"][0]


# ---- the form for the client -----------------------------------------------------------------------------------------------
def test_the_client_form_is_one_offline_file_that_cannot_reach_anything(web):
    hostile = copy.deepcopy(web)
    hostile["name"] = "</script><script>alert('x')</script>"
    hostile["sections"][0]["questions"][0]["label"] = '"><img src=x onerror=alert(1)>'
    html = Q.client_form(hostile, "<b>Shop</b>")
    assert "default-src 'none'" in html and "connect-src" not in html.split("Content-Security-Policy")[1][:300] and "form-action 'none'" in html
    assert not re.search(r"https?://", re.sub(r"<script type=\"application/json\".*?</script>", "", html, flags=re.S).replace("http://www.w3.org", ""))
    assert len(re.findall(r"<script", html)) == 2 and len(re.findall(r"</script", html)) == 2 and "<img" not in html and "&lt;b&gt;Shop&lt;/b&gt;" in html
    payload = re.search(r'<script type="application/json" id="q">(.*?)</script>', html, re.S).group(1)
    assert "<" not in payload and json.loads(payload)["digest"] == Q.digest(hostile)
    assert "innerHTML" not in html and "eval(" not in html and "fetch(" not in html and "XMLHttpRequest" not in html


# ---- answers from the client (untrusted) --------------------------------------------------------------------------------------
def test_answers_are_matched_to_the_questionnaire_that_was_sent(web):
    good = file_for(web, answers_for(web))
    answers, notes = Q.parse_answers_file(web, good)
    assert answers["app_name"] == "Panda Test Shop" and notes == []
    other = file_for(Q.template("agent"), {})
    for bad, message in ((other, "different questionnaire"), ({"format": "x"}, "not a Falcon Scan answers file"), ("text", "not a Falcon Scan answers file"),
                         ({**good, "questionnaire": {**good["questionnaire"], "digest": "0" * 16}}, "different questionnaire")):
        with pytest.raises(Q.Invalid, match=message):
            Q.parse_answers_file(web, bad)


def test_only_good_answers_to_known_questions_are_kept(web):
    raw = {"app_name": "Shop\x00" + "a" * 900, "unknown_question": "x", "criticality": "Extreme", "data_kinds": ["Personal information", "<script>", "Personal information"],
           "go_live": "2027-02-30", "purpose": ["not", "text"], "permission_written": "Yes, in writing", "scan_stage": {"a": 1}, "web_stack": ["Node.js"]}
    kept, notes = Q.clean_answers(web, raw)
    assert set(kept) == {"app_name", "data_kinds", "permission_written", "web_stack"} and len(kept["app_name"]) <= 300
    assert kept["data_kinds"] == ["Personal information"] and "unknown_question" not in kept
    assert any("not one of the choices" in n for n in notes) and any("date was not valid" in n for n in notes)
    with pytest.raises(Q.Invalid):
        Q.clean_answers(web, ["not", "a", "dict"])


def test_anything_that_looks_like_a_password_or_key_is_removed_and_reported(web):
    secret_key = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    kept, notes = Q.clean_answers(web, {"test_account_names": "anna (customer), password: Hunter2-made-up, ben (admin)", "known_issues": f"Token {secret_key} leaked once",
                                       "restrictions": "The api key = zx81-made-up-key must stay", "purpose": "Sells things."})
    shown = json.dumps(kept)
    assert "Hunter2-made-up" not in shown and secret_key not in shown and "zx81-made-up-key" not in shown
    assert kept["purpose"] == "Sells things." and len([n for n in notes if "looked like a password" in n]) == 3


def test_an_oversized_or_wrong_answers_file_is_refused_by_the_api(web):
    client = signin("alan2", "assessor")
    store.save_application({"id": "x", "name": "x", "flows": []}, "x")
    assert client.post("/questionnaire/app/shop/answers", json={"format": Q.ANSWERS_FORMAT, "answers": {"a": "x" * 300_000}}).status_code == 413
    assert client.post("/questionnaire/app/shop/answers", json={"nonsense": 1}).status_code == 400
    assert client.post("/questionnaire/app/x/answers", json={}).status_code == 404


# ---- the gate ---------------------------------------------------------------------------------------------------------------
def test_scanning_waits_for_the_required_answers_and_an_administrator_can_allow_it_with_a_reason(web):
    assert "not finished" in Q.blocked("shop") and Q.blocked("another-app") is None and Q.blocked(None) is None
    Q.set_answers("shop", answers_for(web, org=""), "alan", "received")
    assert Q.blocked("shop")
    for reason in ("", "ok", "   short  "):
        with pytest.raises(Q.Invalid, match="at least 10"):
            Q.set_override("shop", reason, "root")
    Q.set_override("shop", "Client approved scanning the code first, answers follow on Friday", "root")
    assert Q.blocked("shop") is None and Q.state("shop")["override"]["by"] == "root"
    Q.clear_override("shop")
    assert Q.blocked("shop")
    Q.set_answers("shop", answers_for(web), "alan", "received")
    assert Q.blocked("shop") is None and Q.state("shop")["complete"]


def test_the_administrator_setting_can_require_a_questionnaire_for_every_application(web):
    assert not Q.required_for_all() and Q.blocked("brand-new") is None
    Q.set_required_for_all(True)
    assert "needs a questionnaire" in Q.blocked("brand-new")


def test_scheduled_scans_do_not_run_while_blocked(web):
    made = scheduler.create("Shop check", "application", "shop", 60, "High", "alan")
    ran = scheduler.run(made["id"])
    assert ran["lastStatus"].startswith("Not run: The questionnaire is not finished") and ran["lastAssessmentId"] is None
    Q.set_answers("shop", answers_for(web), "alan", "received")
    assert not scheduler.run(made["id"])["lastStatus"].startswith("Not run")


# ---- the planner ------------------------------------------------------------------------------------------------------------
def planned(web, **extra):
    Q.set_answers("shop", answers_for(web, **extra), "alan", "received")
    return Q.plan("shop")


def test_the_planner_fills_in_the_scan_and_report_details_from_the_answers(web):
    p = planned(web, test_url="https://test.panda.invalid", dev_url="https://dev.panda.invalid", prod_url="https://www.panda.invalid", test_envs=["Test", "Production (read-only checks only)"],
                source_available="Yes", libraries_ok="Yes", frameworks=["NIST 800-53", "ISO 27001"], test_accounts="Two or more, with different roles")
    assert p["webScan"] == {"name": "Panda Test Shop", "urls": {"Test": "https://test.panda.invalid", "Production": "https://www.panda.invalid"}, "timing": "Before release", "librariesAllowed": True}
    assert any("Development address was given" in w for w in p["warnings"])               # not an approved environment, so it is left out
    assert p["saa"]["system"] == "Panda Test Shop" and p["saa"]["organization"] == "Panda Test Client" and p["saa"]["authorizingOfficial"].startswith("Alex Approver")
    assert p["frameworks"] == ["nist", "iso"] and p["complete"] is True
    assert {s["id"] for s in p["scans"]} >= {"web-code", "web-site", "signed-in", "saa"} and next(s for s in p["scans"] if s["id"] == "signed-in")["ready"] is True


def test_production_is_not_added_unless_the_client_allowed_it(web):
    p = planned(web, prod_url="https://www.panda.invalid", test_url="https://test.panda.invalid")
    assert "Production" not in p["webScan"]["urls"]


@pytest.mark.parametrize("extra,warning", [
    ({"permission_written": "Pending"}, "still pending"), ({"permission_written": "No"}, "refused"),
    ({"provider_allows": "Not checked yet"}, "provider's testing rules"), ({"data_in_test": "Real data"}, "real data"),
    ({"signin_method": ["Multi-factor sign-in"]}, "single sign-on or multi-factor"), ({"signin_method": ["User name and password"], "test_accounts": "No"}, "no test accounts"),
    ({"data_kinds": ["Health information"]}, "highly sensitive"), ({"agree_test_only": "No"}, "did not agree"), ({"web_stack": ["Python"]}, "language Falcon Scan does not read"),
    ({"libraries_ok": "No"}, "does not allow package names"), ({"go_live": "2020-01-01"}, "has passed"),
    ({"test_envs": ["Production (read-only checks only)"], "prod_url": "https://www.panda.invalid"}, "Only Production")])
def test_risky_choices_are_warned_about(web, extra, warning):
    assert any(warning in w for w in planned(web, **extra)["warnings"])


def test_a_power_platform_app_is_planned_around_its_export(secure):  # noqa: F811
    d = Q.template("modeldriven")
    Q.attach("crm", d, "alan")
    Q.set_answers("crm", answers_for(d, export_possible="Yes", app_type=[Q.MD]), "alan", "received")
    p = Q.plan("crm")
    assert p["webScan"] is None and [s["id"] for s in p["scans"]] == ["export", "saa"] and any("verification file" in w for w in p["warnings"])


def test_the_planner_never_calls_anything_outside(web, monkeypatch):
    import socket
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: pytest.fail("the planner opened a connection"))
    monkeypatch.setattr(socket.socket, "connect", lambda *a, **k: pytest.fail("the planner opened a connection"))
    planned(web, test_url="https://test.panda.invalid")


def test_a_bad_address_is_left_out_with_a_warning(web):
    p = planned(web, test_url="javascript:alert(1)", dev_url="https://user:pw@dev.example.com/x?token=1", test_envs=["Development", "Test"])
    assert p["webScan"]["urls"].get("Test") is None and any("not a valid web address" in w for w in p["warnings"])


def test_the_report_gets_questions_answers_and_assumptions(web):
    Q.set_answers("shop", answers_for(web, org="")  | {"purpose": "Sells things."}, "alan", "received")
    Q.set_override("shop", "Client approved scanning before the answers arrive", "root")
    r = Q.report_section("shop")
    flat = {i["q"]: i["a"] for s in r["sections"] for i in s["items"]}
    assert flat["Application name"] == "Panda Test Shop" and flat["Is permission to test given in writing?"] == "Yes, in writing"
    assert "What kind of application is it? Choose all that apply" not in flat                                        # fixed and hidden for a template
    assert any("went ahead" in a and "Client approved" in a for a in r["assumptions"]) and any("not been verified" in a for a in r["assumptions"])


# ---- the API ----------------------------------------------------------------------------------------------------------------
def test_the_whole_flow_through_the_api_with_roles_audit_and_access(secure):  # noqa: F811
    analyst, viewer, admin = signin("alan", "assessor"), signin("vera", "viewer"), signin("root1", "admin")
    templates = analyst.get("/questionnaire/templates").json()
    assert [t["id"] for t in templates][:2] == ["standard", "web"] and viewer.get("/questionnaire/templates").status_code == 200
    d = analyst.get("/questionnaire/templates/web").json()
    form = analyst.post("/questionnaire/client-form", json={"templateId": "web", "application": "Panda Test Shop"})
    assert form.status_code == 200 and form.headers["content-type"].startswith("text/html") and "Panda Test Shop" in form.text
    assert viewer.put("/questionnaire/app/shop", json={"templateId": "web"}).status_code == 403
    sent = analyst.put("/questionnaire/app/shop", json={"templateId": "web"}).json()
    assert sent["status"] == "sent" and sent["complete"] is False
    got = analyst.post("/questionnaire/app/shop/answers", json=file_for(d, answers_for(d)))
    assert got.status_code == 200 and got.json()["questionnaire"]["status"] == "received" and got.json()["questionnaire"]["complete"] is True
    assert analyst.post("/questionnaire/app/shop/answers", json=file_for(Q.template("agent"), {})).status_code == 400
    edited = analyst.patch("/questionnaire/app/shop/answers", json={"answers": {"org": "Panda Test Client 2", "known_issues": "None, password: abc12345"}}).json()
    assert edited["questionnaire"]["answers"]["org"] == "Panda Test Client 2" and "abc12345" not in json.dumps(edited) and edited["notes"]
    assert analyst.get("/questionnaire/app/shop/plan").json()["saa"]["system"] == "Panda Test Shop"
    assert analyst.get("/questionnaire/status").json()["apps"]["shop"]["complete"] is True
    assert analyst.put("/admin/questionnaire/override/shop", json={"reason": "a long enough reason here"}).status_code == 403
    assert admin.put("/admin/questionnaire/override/shop", json={"reason": "a long enough reason here"}).status_code == 200
    assert admin.put("/admin/questionnaire/policy", json={"requiredForAll": True}).json() == {"requiredForAll": True}
    log = json.dumps(audit.entries(100))
    assert {"questionnaire.send", "questionnaire.import", "questionnaire.edit", "questionnaire.override", "questionnaire.policy", "questionnaire.form_made"} <= {e["action"] for e in audit.entries(100)}
    assert "Panda Test Client" not in log and "Hunter" not in log and "abc12345" not in log           # answers never go in the audit log


def test_a_restricted_application_hides_its_questionnaire_from_others(web):
    access.set_list("shop", ["user:insider"])
    insider, outsider = signin("insider", "assessor"), signin("outsider", "assessor")
    Q.set_answers("shop", answers_for(web), "alan", "received")
    assert insider.get("/questionnaire/app/shop").json()["questionnaire"]["answers"]["app_name"] == "Panda Test Shop"
    for call in (lambda: outsider.get("/questionnaire/app/shop"), lambda: outsider.get("/questionnaire/app/shop/plan"), lambda: outsider.get("/questionnaire/app/shop/report"),
                 lambda: outsider.put("/questionnaire/app/shop", json={"templateId": "web"}), lambda: outsider.post("/questionnaire/app/shop/answers", json={}),
                 lambda: outsider.patch("/questionnaire/app/shop/answers", json={"answers": {}})):
        assert call().status_code == 404
    assert "shop" not in outsider.get("/questionnaire/status").json()["apps"] and "shop" in insider.get("/questionnaire/status").json()["apps"]
    assert "Panda Test Shop" not in outsider.get("/questionnaire/status").text


def test_custom_questionnaires_can_be_saved_shared_and_imported_through_the_api(secure):  # noqa: F811
    analyst, other = signin("alan", "assessor"), signin("ben", "assessor")
    d = analyst.get("/questionnaire/templates/standard").json()
    d["name"] = "Our team's questions"
    assert analyst.put("/questionnaire/custom/custom-our-team", json=d).status_code == 200
    assert analyst.put("/questionnaire/custom/not-allowed-name", json=d).status_code == 400
    shared = analyst.get("/questionnaire/templates/custom-our-team").json()
    imported = other.post("/questionnaire/custom-import", json={**shared, "answers": {"app_name": "must not be kept"}}).json()
    assert imported["id"].startswith("custom-") and "answers" not in imported and imported["name"] == "Our team's questions"
    assert other.post("/questionnaire/custom-import", json={"format": "x"}).status_code == 400
    assert analyst.delete("/questionnaire/custom/custom-our-team").status_code == 200 and analyst.get("/questionnaire/templates/custom-our-team").status_code == 404
