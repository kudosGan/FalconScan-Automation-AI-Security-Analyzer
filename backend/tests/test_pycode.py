"""Python web code checks (Flask, Django, FastAPI). Made-up Panda Test code only; nothing is run."""
import io
import pathlib
import zipfile

import pytest

import dispatch
import webscan

SAMPLES = pathlib.Path(__file__).resolve().parents[2] / "samples" / "python"


def scan(files: dict):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for path, text in files.items():
            z.writestr(path, text)
    content = webscan.read_project_zip("p.zip", buf.getvalue())["flows"][0]["content"]
    return dispatch.scan_any("p - web code.json", content)["findings"]


def ids(findings) -> set:
    return {f["ruleId"] for f in findings}


def py(code: str) -> set:
    return ids(scan({"app.py": code}))


def test_the_risky_sample_shows_every_kind_of_problem():
    found = ids(scan({"app.py": (SAMPLES / "risky" / "app.py").read_text()}))
    assert {"WEB-SQL-001", "WEB-BD-002", "WEB-BD-001", "WEB-CODE-001", "WEB-API-004", "WEB-NET-002", "WEB-CODE-003", "WEB-CODE-007",
            "WEB-JS-002", "WEB-CODE-010", "WEB-API-002", "WEB-CODE-008", "WEB-CODE-005", "WEB-CODE-006", "WEB-CODE-004", "WEB-CORS-001",
            "WEB-API-003", "WEB-SEC-001"} <= found


def test_the_fixed_sample_is_clean():
    assert scan({"app.py": (SAMPLES / "fixed" / "app.py").read_text()}) == []


FLASK = "from flask import Flask, request\nimport sqlite3\napp = Flask(__name__)\n"


def test_request_data_is_followed_through_variables():
    code = FLASK + ("@app.get('/a')\ndef a():\n    who = request.args['w']\n    part = who.strip()\n    q = 'SELECT * FROM t WHERE w = ' + part\n"
                    "    return sqlite3.connect('x').execute(q)\n")
    assert "WEB-SQL-001" in py(code)


def test_int_ends_the_trace_and_parameters_are_safe():
    code = FLASK + ("@app.get('/a')\ndef a():\n    n = int(request.args['n'])\n    q = f'SELECT * FROM t LIMIT {n}'\n"
                    "    return sqlite3.connect('x').execute(q)\n")
    assert py(code) & {"WEB-SQL-001"} == set() and "WEB-SQL-002" in py(code)
    safe = FLASK + "@app.get('/b')\ndef b():\n    return sqlite3.connect('x').execute('SELECT * FROM t WHERE w = ?', (request.args['w'],))\n"
    assert py(safe) == set()


def test_fastapi_route_parameters_come_from_the_caller_but_dependencies_do_not():
    code = ("from fastapi import FastAPI, Depends\nimport os\napp = FastAPI()\n"
            "@app.get('/run/{name}')\ndef run(name: str, user=Depends(get_user)):\n    os.system('echo ' + name)\n    os.system('echo ' + str(user))\n")
    findings = scan({"main.py": code})
    bd = [f for f in findings if f["ruleId"] == "WEB-BD-002"]
    assert len(bd) == 1 and "line 6" in bd[0]["detail"] and "WEB-CODE-011" in ids(findings)


def test_django_settings():
    code = "DEBUG = True\nALLOWED_HOSTS = ['*']\nCORS_ALLOW_ALL_ORIGINS = True\nSESSION_COOKIE_SECURE = False\n"
    assert {"WEB-CODE-004", "WEB-CORS-001"} <= ids(scan({"shop/settings.py": code}))
    assert "WEB-CODE-004" not in ids(scan({"shop/models.py": "DEBUG = True\n"}))      # a constant in other code is not the setting


@pytest.mark.parametrize("code,flagged", [
    ("import yaml\nyaml.load(open('a').read(), Loader=yaml.SafeLoader)\n", False),
    ("import yaml\nyaml.load(open('a').read())\n", True),
    ("import yaml\nyaml.safe_load(open('a').read())\n", False),
])
def test_yaml_loading(code, flagged):
    assert ("WEB-CODE-001" in py(code)) == flagged


def test_logging_ignores_names_that_are_not_secrets():
    assert "WEB-CODE-008" not in py("import logging\nlog = logging.getLogger()\ntoken_count = 3\nlog.info('n %s', token_count)\n")
    assert "WEB-CODE-008" in py("import logging\nlog = logging.getLogger()\napi_key = get()\nlog.debug('key %s', api_key)\n")


def test_code_that_cannot_be_read_is_never_a_pass():
    assert ids(scan({"old.py": "print 'python 2'\n"})) == {"WEB-COV-001"}


def test_python_tests_are_checked_for_secrets_only():
    assert scan({"tests/test_api.py": "import os\nos.system('rm ' + input())\n"}) == []


def test_python_files_are_no_longer_skipped():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("app.py", "x = 1\n")
    content = webscan.read_project_zip("p.zip", buf.getvalue())["flows"][0]["content"]
    assert [f["path"] for f in content["files"]] == ["app.py"] and content["unread"] == []
