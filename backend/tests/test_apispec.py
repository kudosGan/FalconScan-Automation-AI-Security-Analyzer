"""Checks of API description files. Made-up descriptions only."""
import io
import json
import zipfile

import pytest

import dispatch
import webscan

OPEN = """openapi: 3.0.3
info: {title: Panda Test API, version: '1'}
servers:
  - url: http://api.panda.example.invalid/v1
  - url: http://localhost:3000
security:
  - bearer: []
components:
  securitySchemes:
    bearer: {type: http, scheme: bearer}
    key: {type: apiKey, in: query, name: api_key}
paths:
  /orders:
    get: {responses: {}}
    post: {security: [], responses: {}}
  /products:
    get: {security: [{}], responses: {}}
  /login:
    post: {security: [], responses: {}}
"""


def scan(files: dict):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for path, text in files.items():
            z.writestr(path, text)
    got = webscan.read_project_zip("api.zip", buf.getvalue())
    if not got["flows"]:
        return [], None
    content = got["flows"][0]["content"]
    return dispatch.scan_any("api - web code.json", content)["findings"], content


def ids(findings):
    return sorted((f["ruleId"], f["severity"]) for f in findings)


def test_open_actions_plain_http_and_keys_in_the_address_are_found():
    findings, _ = scan({"docs/openapi.yaml": OPEN})
    assert ids(findings) == [("WEB-APIDOC-001", "Low"), ("WEB-APIDOC-001", "Medium"), ("WEB-APIDOC-003", "Medium"), ("WEB-APIDOC-004", "Medium"),
                             ("WEB-APIDOC-011", "Low"), ("WEB-APIDOC-014", "Low")]      # /login has no rate limit; localhost is listed
    text = " ".join(f["detail"] for f in findings)
    plain = next(f["detail"] for f in findings if f["ruleId"] == "WEB-APIDOC-004")
    opened = " ".join(f["detail"] for f in findings if f["ruleId"] == "WEB-APIDOC-001")
    assert "POST /orders" in opened and "GET /products" in opened and "/login" not in opened and "localhost" not in plain and "GET /orders" not in opened
    assert all(f["fix"] and f["alternative"] for f in findings)


@pytest.mark.parametrize("spec", [
    {"openapi": "3.1.0", "paths": {"/a": {"post": {}, "get": {}}}},
    {"swagger": "2.0", "paths": {"/a": {"delete": {}}}},
])
def test_a_description_with_no_sign_in_is_reported_once(spec):
    findings, _ = scan({"anything.json": json.dumps(spec)})
    assert ids(findings) == [("WEB-APIDOC-002", "Medium")]


def test_a_protected_description_has_no_findings():
    spec = {"swagger": "2.0", "schemes": ["https"], "securityDefinitions": {"k": {"type": "apiKey", "in": "header", "name": "X-Key"}},
            "security": [{"k": []}], "paths": {"/a": {"post": {}}}}
    findings, content = scan({"swagger.json": json.dumps(spec, indent=2)})
    assert findings == [] and content["files"][0]["path"] == "swagger.json"


@pytest.mark.parametrize("text", [
    "openapi: 3.0.0\npaths: [unclosed",
    "openapi: 3.0.0\nx: &a [1,2]\ny: *a\npaths: {}\n",
    "openapi: 3.0.0\ninfo: {}\n",
])
def test_a_description_that_cannot_be_read_is_never_a_pass(text):
    findings, _ = scan({"openapi.yml": text})
    assert ids(findings) == [("WEB-COV-001", "Medium")]


def test_a_large_description_is_still_read_and_a_huge_one_is_reported():
    line = "  made-up filler line\n"
    big = OPEN + "x-notes: |\n" + line * 40000                  # about 800 KB
    findings, _ = scan({"service.yaml": big})
    assert "WEB-APIDOC-001" in {f["ruleId"] for f in findings}
    findings, _ = scan({"index.html": "<p>x</p>", "openapi.yaml": big + line * 90000})
    assert ids(findings) == [("WEB-COV-001", "Medium")]


def test_other_json_and_yaml_files_are_still_left_out():
    findings, content = scan({"index.html": "<p>x</p>", "data.json": '{"password": "made-up-value-123"}', "config.yml": "name: x\n"})
    assert [f["path"] for f in content["files"]] == ["index.html"] and findings == []


def test_an_example_secret_in_a_description_is_hidden_and_the_file_still_read():
    spec = OPEN + "x-example:\n  password: \"made-up-secret-5521\"\n"
    findings, content = scan({"openapi.yaml": spec})
    assert "made-up-secret-5521" not in json.dumps(content)
    assert "WEB-APIDOC-001" in {f["ruleId"] for f in findings} and "WEB-COV-001" not in {f["ruleId"] for f in findings}


# ---- OWASP API Security Top 10 (2023) -----------------------------------------------------------------------------------
import pathlib

import rules

SAMPLES = pathlib.Path(__file__).resolve().parents[2] / "samples" / "api"


def test_every_owasp_api_risk_has_a_rule_and_the_risky_sample_shows_each_one():
    assert len(rules.OWASP_API) == 10 and all(r in rules.BY_ID for ids in rules.OWASP_API.values() for r in ids)
    findings, _ = scan({"openapi.yaml": (SAMPLES / "panda-test-api-risky.yaml").read_text()})
    found = {f["ruleId"] for f in findings}
    covered = [risk for risk, ids in rules.OWASP_API.items() if found & set(ids)]
    assert len(covered) == 10, set(rules.OWASP_API) - set(covered)
    assert all(f.get("owaspApi") for f in findings if f["ruleId"].startswith("WEB-APIDOC-"))


def test_the_fixed_sample_is_clean():
    findings, _ = scan({"openapi.yaml": (SAMPLES / "panda-test-api-fixed.yaml").read_text()})
    assert findings == []


def _one(spec: dict) -> set:
    findings, _ = scan({"openapi.json": json.dumps({"openapi": "3.0.3", "servers": [{"url": "https://api.example.invalid"}], **spec})})
    return {f["ruleId"] for f in findings}


BEARER = {"components": {"securitySchemes": {"b": {"type": "http", "scheme": "bearer"}}}, "security": [{"b": []}]}


def test_scopes_answer_the_object_and_admin_checks():
    paths = {"/admin/items/{id}": {"delete": {"responses": {}}}}
    assert {"WEB-APIDOC-005", "WEB-APIDOC-010"} <= _one({**BEARER, "paths": paths})
    oauth = {"components": {"securitySchemes": {"o": {"type": "oauth2", "flows": {"clientCredentials": {"tokenUrl": "https://x.invalid/t", "scopes": {"admin": "a"}}}}}},
             "security": [{"o": ["admin"]}]}
    assert not {"WEB-APIDOC-005", "WEB-APIDOC-010"} & _one({**oauth, "paths": paths})


def test_swagger2_body_parameters_and_definitions_are_read():
    spec = {"swagger": "2.0", "schemes": ["https"], "securityDefinitions": {"k": {"type": "apiKey", "in": "header", "name": "X-Key"}},
            "security": [{"k": []}], "definitions": {"U": {"properties": {"isAdmin": {"type": "boolean"}}}},
            "paths": {"/me": {"put": {"parameters": [{"in": "body", "name": "b", "schema": {"$ref": "#/definitions/U"}}], "responses": {}}}}}
    findings, _ = scan({"swagger.json": json.dumps(spec)})
    assert "WEB-APIDOC-007" in {f["ruleId"] for f in findings}


def test_a_ref_loop_does_not_hang():
    spec = {**BEARER, "components": {**BEARER["components"], "schemas": {"A": {"properties": {"next": {"$ref": "#/components/schemas/A"}}}}},
            "paths": {"/a": {"get": {"responses": {"200": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/A"}}}}}}}}}
    assert _one(spec) == set()


def test_a_documented_rate_limit_answers_the_business_flow_check():
    flow = {"post": {"security": [], "responses": {"202": {}}}}
    assert "WEB-APIDOC-011" in _one({**BEARER, "paths": {"/signup": flow}})
    assert "WEB-APIDOC-011" not in _one({**BEARER, "paths": {"/signup": {"post": {"security": [], "responses": {"202": {}, "429": {}}}}}})
    assert "WEB-APIDOC-011" not in _one({**BEARER, "x-rate-limit": {"perMinute": 10}, "paths": {"/signup": flow}})


@pytest.mark.parametrize("url,flagged", [("https://staging.shop.example.invalid", True), ("https://test-api.shop.example.invalid", True),
                                         ("https://api.panda-test.example.invalid", False), ("https://api.contest.example.invalid", False)])
def test_test_servers_are_named_by_a_whole_part_of_the_host(url, flagged):
    findings, _ = scan({"openapi.json": json.dumps({"openapi": "3.0.3", "servers": [{"url": url}], **BEARER, "paths": {"/a": {"get": {"responses": {}}}}})})
    assert ("WEB-APIDOC-014" in {f["ruleId"] for f in findings}) == flagged
