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
    assert ids(findings) == [("WEB-APIDOC-001", "Low"), ("WEB-APIDOC-001", "Medium"), ("WEB-APIDOC-003", "Medium"), ("WEB-APIDOC-004", "Medium")]
    text = " ".join(f["detail"] for f in findings)
    assert "POST /orders" in text and "GET /products" in text and "/login" not in text and "localhost" not in text and "GET /orders" not in text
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
