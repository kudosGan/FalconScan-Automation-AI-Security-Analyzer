"""Java web code checks (Spring, servlets) and Spring settings. Made-up Panda Test code only; nothing is compiled or run."""
import io
import json
import os
import pathlib
import zipfile

import pytest

import dispatch
import webscan

SAMPLES = pathlib.Path(__file__).resolve().parents[2] / "samples" / "java"


def scan(files: dict):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for path, text in files.items():
            z.writestr(path, text)
    content = webscan.read_project_zip("j.zip", buf.getvalue())["flows"][0]["content"]
    return dispatch.scan_any("j - web code.json", content)["findings"], content


def ids(findings) -> set:
    return {f["ruleId"] for f in findings}


def sample(kind: str) -> dict:
    base = SAMPLES / kind
    return {str(p.relative_to(base)).replace(os.sep, "/"): p.read_text() for p in base.rglob("*") if p.is_file()}


def test_the_risky_sample_shows_every_kind_of_problem():
    found, content = scan(sample("risky"))
    assert {"WEB-SQL-001", "WEB-BD-002", "WEB-BD-001", "WEB-CODE-001", "WEB-API-004", "WEB-NET-002", "WEB-CODE-003", "WEB-CODE-007",
            "WEB-JS-002", "WEB-CODE-010", "WEB-API-002", "WEB-CODE-008", "WEB-CODE-005", "WEB-CODE-006", "WEB-CODE-004", "WEB-CORS-001",
            "WEB-API-003", "WEB-CODE-009", "WEB-SEC-001"} <= ids(found)
    assert "PandaTestFakeDbPass77" not in json.dumps(content) and "PandaTestMaster1" not in json.dumps(content)


def test_the_fixed_sample_is_clean():
    assert scan(sample("fixed"))[0] == []


CTRL = "@RestController\nclass C {\n  private Connection db;\n"


def java(body: str) -> set:
    return ids(scan({"src/main/java/C.java": CTRL + body + "\n}\n"})[0])


def test_request_data_is_followed_through_variables():
    body = ('  @GetMapping("/a")\n  public String a(@RequestParam String who) throws Exception {\n    String part = who.trim();\n'
            '    String q = "SELECT * FROM t WHERE w = \'" + part + "\'";\n    return db.createStatement().executeQuery(q).toString();\n  }')
    assert "WEB-SQL-001" in java(body)


def test_parsing_a_number_ends_the_trace():
    body = ('  @GetMapping("/a")\n  public String a(@RequestParam String n) throws Exception {\n    int limit = Integer.parseInt(n);\n'
            '    String q = "SELECT * FROM t LIMIT " + limit;\n    return db.createStatement().executeQuery(q).toString();\n  }')
    found = java(body)
    assert "WEB-SQL-001" not in found and "WEB-SQL-002" in found


def test_servlet_parameters_are_request_data():
    body = ('  public void doGet(HttpServletRequest req, HttpServletResponse res) throws Exception {\n'
            '    String host = req.getParameter("host");\n    Runtime.getRuntime().exec("nslookup " + host);\n  }')
    assert "WEB-BD-002" in java(body)


@pytest.mark.parametrize("call,flagged", [
    ('new ProcessBuilder("ping", "-c", "1", host)', False),
    ('new ProcessBuilder("sh", "-c", "ping " + host)', True),
    ('Runtime.getRuntime().exec("ping " + host)', True),
])
def test_process_builder_with_separate_arguments_is_not_a_shell(call, flagged):
    body = f'  @PostMapping("/p")\n  @PreAuthorize("hasRole(\'A\')")\n  public void p(@RequestParam String host) throws Exception {{\n    {call};\n  }}'
    assert ("WEB-BD-002" in java(body)) == flagged


def test_write_routes_with_a_role_check_are_fine():
    body = '  @PostMapping("/x")\n  @PreAuthorize("hasRole(\'ADMIN\')")\n  public String x() { return "ok"; }'
    assert "WEB-API-003" not in java(body)
    assert "WEB-API-003" in java('  @DeleteMapping("/x")\n  public String x() { return "ok"; }')


@pytest.mark.parametrize("line,flagged", [('Cipher.getInstance("AES")', True), ('Cipher.getInstance("AES/GCM/NoPadding")', False),
                                          ('Cipher.getInstance("DES/CBC/PKCS5Padding")', True)])
def test_weak_ciphers(line, flagged):
    assert ("WEB-CODE-005" in java(f"  void e() throws Exception {{ {line}; }}")) == flagged


def test_xml_parser_with_external_entities_off_is_fine():
    risky = '  void p() throws Exception { DocumentBuilderFactory f = DocumentBuilderFactory.newInstance(); }'
    safe = ('  void p() throws Exception { DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();\n'
            '    f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true); }')
    assert "WEB-CODE-010" in java(risky) and "WEB-CODE-010" not in java(safe)


def test_spring_yaml_settings_are_read():
    found, _ = scan({"src/main/resources/application-prod.yml": "management:\n  endpoints:\n    web:\n      exposure:\n        include: '*'\n"})
    assert ids(found) == {"WEB-CODE-004"}


def test_java_tests_are_checked_for_secrets_only():
    assert scan({"src/test/java/CTest.java": CTRL + '  void t() { Runtime.getRuntime().exec("rm " + x); }\n}'})[0] == []


def test_comments_are_not_judged():
    assert java('  // Runtime.getRuntime().exec("rm " + request.getParameter("x"));\n  /* new ObjectInputStream(in).readObject(); */') == set()
