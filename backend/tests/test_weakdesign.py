"""Design and authentication weaknesses in every language (cookies, token expiry, errors, mass assignment, uploads, sign-in limits).
Made-up Panda Test code only."""
import io
import pathlib
import zipfile

import pytest

import dispatch
import rules
import webscan

SAMPLES = pathlib.Path(__file__).resolve().parents[2] / "samples" / "design"
NEW = {f"WEB-CODE-0{n}" for n in range(12, 19)}


def scan(files: dict) -> set:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for path, text in files.items():
            z.writestr(path, text)
    content = webscan.read_project_zip("d.zip", buf.getvalue())["flows"][0]["content"]
    return {f["ruleId"] for f in dispatch.scan_any("d - web code.json", content)["findings"]}


@pytest.mark.parametrize("name", sorted(p.name for p in (SAMPLES / "risky").iterdir()))
def test_each_language_shows_all_seven(name):
    assert NEW - scan({name: (SAMPLES / "risky" / name).read_text()}) == set()


@pytest.mark.parametrize("name", sorted(p.name for p in (SAMPLES / "fixed").iterdir()))
def test_each_fixed_file_is_clean(name):
    assert scan({name: (SAMPLES / "fixed" / name).read_text()}) == set()


def test_a_rate_limiter_anywhere_in_the_project_counts():
    login = {"auth.js": 'app.post("/login", (req, res) => res.send("ok"));\n'}
    assert "WEB-CODE-013" in scan(login)
    assert "WEB-CODE-013" not in scan({**login, "limits.js": 'const rateLimit = require("express-rate-limit");\n'})


def test_developer_error_page_only_in_development_is_fine():
    risky = "var app = builder.Build();\napp.UseDeveloperExceptionPage();\n"
    safe = "var app = builder.Build();\nif (app.Environment.IsDevelopment()) { app.UseDeveloperExceptionPage(); }\n"
    assert "WEB-CODE-015" in scan({"Program.cs": risky}) and "WEB-CODE-015" not in scan({"Program.cs": safe})


@pytest.mark.parametrize("code,flagged", [("try:\n    x()\nexcept Exception:\n    pass\n", True),
                                          ("try:\n    x()\nexcept Exception:\n    log.exception('x')\n", False)])
def test_ignored_errors_in_python(code, flagged):
    assert ("WEB-CODE-016" in scan({"a.py": code})) == flagged


def test_laravel_mass_assignment():
    assert "WEB-CODE-017" in scan({"c.php": "<?php\nUser::create($request->all());\n"})
    assert "WEB-CODE-017" not in scan({"c.php": "<?php\nUser::create($request->only(['name']));\n"})


def test_every_owasp_web_category_is_mapped():
    assert len(rules.OWASP_WEB) == 10 and all(r in rules.BY_ID for ids in rules.OWASP_WEB.values() for r in ids)
    assert all(ids for ids in rules.OWASP_WEB.values())
