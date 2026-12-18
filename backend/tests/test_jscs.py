"""JavaScript/TypeScript and C# checks added in phase 3 (deserialization, paths, crypto, tokens, redirects, logs, XML, settings), and
data followed several steps. Made-up Panda Test code only."""
import io
import os
import pathlib
import zipfile

import pytest

import dispatch
import webscan

SAMPLES = pathlib.Path(__file__).resolve().parents[2] / "samples"
NEW = {"WEB-CODE-001", "WEB-CODE-003", "WEB-CODE-004", "WEB-CODE-005", "WEB-CODE-006", "WEB-CODE-007", "WEB-CODE-008", "WEB-CODE-009",
       "WEB-CODE-010", "WEB-CODE-011"}


def scan(files: dict):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for path, text in files.items():
            z.writestr(path, text)
    content = webscan.read_project_zip("j.zip", buf.getvalue())["flows"][0]["content"]
    return dispatch.scan_any("j - web code.json", content)["findings"]


def ids(findings) -> set:
    return {f["ruleId"] for f in findings}


def sample(lang: str, kind: str) -> dict:
    base = SAMPLES / lang / kind
    return {p.name: p.read_text() for p in base.iterdir() if p.is_file()}


@pytest.mark.parametrize("lang", ["javascript", "csharp"])
def test_the_risky_sample_shows_every_kind_and_the_fixed_one_is_clean(lang):
    assert NEW - ids(scan(sample(lang, "risky"))) == set()
    assert scan(sample(lang, "fixed")) == []


def js(code: str) -> set:
    return ids(scan({"server.js": 'const express = require("express");\nconst app = express();\n' + code + "\n"}))


def cs(code: str) -> set:
    return ids(scan({"C.cs": "[ApiController]\npublic class C : ControllerBase\n{\n" + code + "\n}\n"}))


def test_data_is_followed_through_several_copies():
    body = ('app.get("/a", (req, res) => {\n  const a = req.query.id;\n  const b = a.trim();\n  const c = b + "x";\n  let d = c;\n'
            '  db.query("SELECT * FROM t WHERE id = \'" + d + "\'");\n});')
    assert "WEB-SQL-001" in js(body)


def test_parsing_a_number_or_a_file_name_ends_the_trace():
    assert "WEB-SQL-001" not in js('app.get("/a", (req, res) => {\n  const n = parseInt(req.query.id);\n  db.query("SELECT * FROM t WHERE id = " + n);\n});')
    assert "WEB-CODE-003" not in js('app.get("/f", (req, res) => {\n  const name = path.basename(req.query.f);\n  fs.readFile("/srv/" + name, cb);\n});')


def test_csharp_plain_string_parameters_of_actions_are_request_data():
    assert "WEB-CODE-007" in cs('[HttpGet("/go")]\npublic IActionResult Go(string next) { return Redirect(next); }')
    assert "WEB-CODE-007" not in cs('[HttpGet("/go")]\npublic IActionResult Go(string next) { return Url.IsLocalUrl(next) ? LocalRedirect(next) : Redirect("/"); }')


def test_minimal_api_route_values_are_request_data():
    code = 'app.MapGet("/files/{name}", (string name) => Results.File(File.ReadAllBytes("/srv/" + name)));\n'
    assert "WEB-CODE-003" in ids(scan({"Program.cs": code}))


@pytest.mark.parametrize("line,flagged", [('crypto.createHash("md5").update(password)', True), ('crypto.createHash("sha256").update(file)', False),
                                          ('crypto.createHash("sha1").update(user.password)', True)])
def test_js_fast_hashes_only_matter_for_passwords(line, flagged):
    assert ("WEB-CODE-005" in js(f"function h(password, file, user) {{ return {line}; }}")) == flagged


def test_math_random_only_matters_for_secrets():
    assert "WEB-CODE-006" not in js("function pick(items) { const i = Math.floor(Math.random() * items.length); return items[i]; }")
    assert "WEB-CODE-006" in js("function newSessionToken() { return Math.random().toString(36); }")
    assert "WEB-CODE-006" in cs('public string Make() { var resetCode = new Random().Next(); return resetCode.ToString(); }')
    assert "WEB-CODE-006" not in cs('public int Roll() { var dice = new Random().Next(1, 7); return dice; }')


@pytest.mark.parametrize("args,flagged", [("password, salt", True), ("password, salt, 5000, HashAlgorithmName.SHA256", True),
                                          ("password, salt, 310000, HashAlgorithmName.SHA256", False)])
def test_key_derivation_iterations(args, flagged):
    assert ("WEB-CODE-005" in cs(f"public void K() {{ var k = new Rfc2898DeriveBytes({args}); }}")) == flagged


def test_logs_of_secret_names_but_not_names_that_only_look_like_them():
    assert "WEB-CODE-008" in js("function f(req) { console.log('login', req.body.password); }")
    assert "WEB-CODE-008" in js("function f(token) { logger.info(`user token ${token}`); }")
    assert "WEB-CODE-008" not in js("function f(req) { console.log('login', req.body.username, tokenCount); }")
    assert "WEB-CODE-008" in cs('public void L(string pw) { _logger.LogInformation("signup {Password}", pw); }')


def test_the_message_text_itself_is_not_judged():
    assert "WEB-CODE-008" not in js("function f() { console.log('the password reset email was sent'); }")


def test_commands_made_of_text_but_not_from_the_request():
    assert "WEB-CODE-011" in js('function f() { const host = "x"; exec(`ping ${host}`); }')
    assert "WEB-CODE-011" not in js('function f() { execFile("ping", ["x"]); }')


def test_aspnet_settings():
    found = scan({"web.config": '<configuration><system.web><compilation debug="true"/><customErrors mode="Off"/></system.web></configuration>',
                  "appsettings.json": '{"AllowedHosts": "*"}', "Program.cs": "var app = 1;"})
    assert [f["severity"] for f in found if f["ruleId"] == "WEB-CODE-004"].count("Medium") == 1
    assert [f["severity"] for f in found if f["ruleId"] == "WEB-CODE-004"].count("Low") == 1


def test_comments_are_not_judged():
    assert js('// res.redirect(req.query.next);\n/* serialize.unserialize(req.body.x); */') == set()
