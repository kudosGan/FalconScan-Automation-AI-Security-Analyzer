"""Vendor-aware checks of Automation Anywhere bots and Blue Prism processes (OWASP Low-Code/No-Code Top 10).
Made-up Panda Test files only: the layouts follow the vendors' documentation but have not been checked against real exports."""
import json
import pathlib

import pytest

import dispatch
import rules

SAMPLES = pathlib.Path(__file__).resolve().parents[2] / "samples" / "rpa"


def scan_text(name: str, text: str) -> set:
    return {f["ruleId"] for f in dispatch.scan_any(name, dispatch.wrap_text(name, text))["findings"]}


def sample(kind: str, name: str) -> str:
    return (SAMPLES / kind / name).read_text(encoding="utf-8")


def aa(*nodes, **top) -> set:
    return scan_text("x.bot", json.dumps({"name": "Panda Test", "description": "Owner: Panda Test team", **top, "nodes": list(nodes)}))


def node(command: str, package: str, **attributes) -> dict:
    out = []
    for k, v in attributes.items():
        kind = "BOOLEAN" if isinstance(v, bool) else "STRING"
        out.append({"name": k, "value": {"type": kind, "boolean" if kind == "BOOLEAN" else "string": v}})
    return {"uid": command, "commandName": command, "packageName": package, "attributes": out}


def test_every_low_code_category_is_shown_by_the_risky_samples():
    found = scan_text("a.bot", sample("risky", "panda-test-aa-vendor.bot")) | scan_text("b.bpprocess", sample("risky", "panda-test-bp-vendor.bpprocess"))
    assert len(rules.OWASP_LCNC_RPA) == 10 and all(r in rules.BY_ID for ids in rules.OWASP_LCNC_RPA.values() for r in ids)
    assert [c for c, ids in rules.OWASP_LCNC_RPA.items() if not found & set(ids)] == []


@pytest.mark.parametrize("name", ["panda-test-aa-vendor.bot", "panda-test-bp-vendor.bpprocess"])
def test_the_fixed_samples_are_clean(name):
    assert scan_text(name, sample("fixed", name)) == set()


@pytest.mark.parametrize("attribute,value,flagged", [("verifySsl", False, True), ("verifySsl", True, False), ("ignoreCertErrors", True, True),
                                                     ("ignoreCertErrors", False, False), ("useSsl", False, True), ("useSsl", True, False)])
def test_certificate_and_encryption_switches(attribute, value, flagged):
    assert ("RPA-NET-002" in aa(node("Send", "Email", **{attribute: value}))) == flagged


def test_a_try_block_that_handles_the_error_is_fine():
    handled = {"uid": "t", "commandName": "Try", "packageName": "ErrorHandler",
               "branches": [{"branchType": "catch", "children": [node("Log to file", "Logger", logText="failed")]}]}
    empty = {"uid": "t", "commandName": "Try", "packageName": "ErrorHandler", "branches": [{"branchType": "catch", "children": []}]}
    assert "RPA-CFG-001" not in aa(handled) and "RPA-CFG-001" in aa(empty)


def test_a_long_bot_with_no_error_handling_is_noted():
    many = [node(f"Step {i}", "Step", note="x") for i in range(9)]
    assert "RPA-LOG-001" in aa(*many) and "RPA-LOG-001" not in aa(*many, {"uid": "t", "commandName": "Try", "packageName": "ErrorHandler", "branches": []})


def test_company_addresses_and_secure_transfer_are_not_flagged():
    assert aa(node("Send email", "Email", to="reports@panda-test.example.invalid")) == set()
    assert aa(node("Upload", "FTP", server="sftp://files.panda-test.example.invalid/")) == set()
    assert "RPA-DATA-001" in aa(node("Send email", "Email", to="someone@hotmail.com"))


@pytest.mark.parametrize("url,flagged", [("https://staging.shop.example.invalid/x", True), ("https://uat-api.shop.example.invalid/x", True),
                                         ("https://contest.shop.example.invalid/x", False), ("https://api.panda-test.example.invalid/x", False)])
def test_test_systems_are_named_by_a_whole_part_of_the_host(url, flagged):
    assert ("RPA-GOV-002" in aa(node("Rest", "REST", uri=url))) == flagged


def test_variables_in_a_query_are_noted_but_stored_procedures_are_not():
    assert "RPA-INJ-001" in aa(node("Run query", "Database", sql="SELECT * FROM t WHERE c = '$customer$'"))
    assert "RPA-INJ-001" not in aa(node("Run procedure", "Database", procedure="usp_summary", customer="$customer$"))


def test_a_password_in_a_blue_prism_data_item_is_only_exposed_when_its_exposure_says_so():
    def process(exposure: str) -> str:
        return (f'<process name="P" narrative="Owner: x"><stage stageid="1" name="Pw" type="Data"><datatype>password</datatype>'
                f'<exposure>{exposure}</exposure></stage></process>')
    assert "RPA-SEC-002" in scan_text("p.bpprocess", process("Environment")) and "RPA-SEC-002" not in scan_text("p.bpprocess", process("None"))


def test_a_blue_prism_process_with_no_narrative_is_noted():
    assert "RPA-GOV-001" in scan_text("p.bpprocess", '<process name="P"><stage stageid="1" name="S" type="Start"/></process>')


def test_existing_checks_still_work_and_the_note_is_honest():
    result = dispatch.scan_any("a.bot", dispatch.wrap_text("a.bot", json.dumps({"description": "x", "uri": "http://billing.panda-test.invalid/a"})))
    assert "RPA-NET-001" in {f["ruleId"] for f in result["findings"]}
    assert "made-up files only" in result["steps"][0]["json"]["note"]
