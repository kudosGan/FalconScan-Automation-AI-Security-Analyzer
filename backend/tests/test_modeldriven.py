"""Model-driven (Dataverse) solution parts. The sample solution is made up; every credential in it is fake."""
import io
import json
import pathlib
import zipfile

import pytest

import dispatch
import falconscan
import fixer
import modeldriven
import rules
from flowio import extract_solution
from sarif import to_sarif

SAMPLE = pathlib.Path(__file__).resolve().parents[2] / "samples" / "Panda Test Model-driven App - risky.zip"
FAKE_SECRETS = ("Zq8mK2vXp9Lr4TnB7wYc", "Hn5tR8qWm3Kd9VxLp2Ja", "Tg6yP1sNf4Bz8QcMe7Ru")


def sample() -> dict:
    return extract_solution(SAMPLE.read_bytes())


def document() -> dict:
    return next(f["content"] for f in sample()["flows"] if modeldriven.kind_of(f["content"]))


def result(doc=None, policy=None) -> dict:
    return dispatch.scan_any("RiskyApp - model-driven.json", doc or document(), policy)


def found(res, rule):
    return [f for f in res["findings"] if f["ruleId"] == rule]


def zip_of(files: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, text in files.items():
            z.writestr(name, text)
    return buf.getvalue()


def test_solution_zip_yields_one_model_driven_item_and_skips_classic_processes():
    got = sample()
    assert [f["filename"] for f in got["flows"]] == ["ClaimsDemo - model-driven.json"]     # the classic .xaml is not read as UiPath
    assert any("classic workflow" in s["reason"] for s in got["skipped"])
    doc = got["flows"][0]["content"]
    assert doc["solution"] == {"uniqueName": "ClaimsDemo", "version": "1.0.0.4", "managed": False, "publisher": ""}
    assert dispatch.kind_of(doc) == "dataverse-solution"
    json.dumps(doc)


def test_every_model_driven_rule_fires_on_the_sample():
    res = result()
    fired = {f["ruleId"] for f in res["findings"]}
    expected = {r["id"] for r in rules.RULES if r["id"].startswith("MD-")}
    assert expected - fired == set(), expected - fired
    assert res["risk"] == "High" and res["metadata"]["Platform"] == "Power Platform model-driven"
    assert res["metadata"]["Classic workflows and business rules (not analysed)"] == 1
    ids = {s["id"] for s in res["steps"]} | {"flow"}
    assert all(f["location"] in ids and f["lcnc"].startswith("LCNC-SEC-") and f["fix"] and f["alternative"] for f in res["findings"])


def test_secrets_never_reach_results_or_sarif():
    res = result()
    text = json.dumps(res) + json.dumps(to_sarif([res]))
    for secret in FAKE_SECRETS:
        assert secret not in text


def test_role_findings_name_the_right_roles():
    res = result()
    assert [f["location"].split(":", 2)[2] for f in found(res, "MD-ROLE-001")] == ["Integration Delegate"]
    assert [f["location"].split(":", 2)[2] for f in found(res, "MD-ROLE-003")] == ["Claims Clerk"]
    assert "new_claim (Delete, Write)" in found(res, "MD-ROLE-003")[0]["detail"]
    assert not any("Claims Reader" in f["location"] for f in res["findings"])      # organisation-wide Read is not a change right


def test_column_checks_ignore_secured_and_look_alike_names():
    res = result()
    details = " ".join(f["detail"] for f in found(res, "MD-DATA-001") + found(res, "MD-DATA-002"))
    assert "new_dateofbirth" in details and "new_portalpassword" in details
    for harmless in ("new_bankaccount_secured", "new_passwordexpirydate", "new_business", "new_description"):
        assert harmless not in details, harmless


def test_clean_script_and_commented_code_are_not_flagged():
    res = result()
    assert not any("new_/scripts/clean.js" in f["location"] for f in res["findings"])


def test_library_is_judged_by_version_only():
    res = result()
    assert {f["ruleId"] for f in res["findings"] if "jquery" in f["location"]} == {"MD-WEB-007"}


@pytest.mark.parametrize("name,is_library", [
    ("new_/lib/jquery.js", True), ("new_jquery-3.7.1.min.js", True), ("new_/lib/moment.min.js", True), ("new_/lib/lodash", True),
    ("new_/scripts/reactivateAccount.js", False), ("new_/scripts/jquery_claimform.js", False), ("new_/scripts/claim.min.js", False),
    ("new_/scripts/momentum.js", False), ("new_/scripts/bootstrapForm.js", False),
])
def test_only_real_library_files_skip_the_script_checks_and_none_skip_secrets(name, is_library):
    code = 'var apiKey = "Zq8mK2vXp9Lr4TnB7wYc"; eval(x);'
    ids = {f["ruleId"] for f in result({"format": "dataverse-solution", "webResources": [{"name": name, "type": "3", "text": code}]})["findings"]}
    assert ids == ({"MD-SEC-001"} if is_library else {"MD-SEC-001", "MD-WEB-001"})


@pytest.mark.parametrize("code,rule", [
    ('el.innerHTML = "";', None),
    ('el.innerHTML = "<b>Saved</b>";', None),
    ('el.innerHTML = record.name;', "MD-WEB-002"),
    ('el.innerHTML = "<b>" + record.name;', "MD-WEB-002"),
    ('var passwordField = "new_password";', None),
    ('var msg = { password: "Enter your password" };', None),
    ('// eval(userInput)\nvar ok = 1;', None),
    ('setTimeout(function () { go(); }, 10);', None),
    ('setTimeout("go()", 10);', "MD-WEB-001"),
    ('var u = "https://contoso.crm3.dynamics.com/api"; ', "MD-CFG-001"),
])
def test_script_checks(code, rule):
    doc = {"format": "dataverse-solution", "webResources": [{"name": "new_/x.js", "type": "3", "text": code}]}
    ids = {f["ruleId"] for f in result(doc)["findings"]}
    assert ids == ({rule} if rule else set())


def test_policy_gate_and_fix_work_on_the_model_driven_item():
    doc = document()
    assert "MD-ALM-001" not in {f["ruleId"] for f in result(doc, {"disabled": ["MD-ALM-001"]})["findings"]}
    fx = fixer.fix_flow("x.json", doc)
    assert fx["applied"] == [] and fx["skipped"] and fx["content"] == doc


def test_command_line_scans_the_solution_zip(tmp_path, capsys):
    assert falconscan.main([str(SAMPLE), "--fix-dir", str(tmp_path / "fixed")]) == 1
    assert "MD-ROLE-001" in capsys.readouterr().out


def test_command_line_fix_dir_does_not_fail_on_workflow_exports(tmp_path):
    assert falconscan.main([str(SAMPLE.parent / "Panda Test n8n - risky.json"), "--fix-dir", str(tmp_path / "fixed")]) == 1


def test_solution_without_model_driven_parts_adds_nothing():
    data = zip_of({"customizations.xml": "<ImportExportXml><Workflows/></ImportExportXml>"})
    assert extract_solution(data)["flows"] == []


def test_unsafe_xml_is_refused_and_reported():
    data = zip_of({"customizations.xml": '<!DOCTYPE x [<!ENTITY a "b">]><ImportExportXml/>'})
    got = extract_solution(data)
    assert got["flows"] == [] and "DTD" in got["skipped"][0]["reason"]
