"""The pipeline templates in deploy/pipelines: their check scripts are really run with bash on the Panda Test projects, and
their settings are checked. This does not run them inside GitHub, Azure DevOps or GitLab."""
import io
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import zipfile

import pytest
import yaml

import dispatch
import webscan

ROOT = pathlib.Path(__file__).resolve().parents[2]
FOLDER = ROOT / "deploy" / "pipelines"
RISKY, SAFE = ROOT / "samples" / "Panda Test .NET.zip", ROOT / "samples" / "Panda Test Safe Web.zip"


def load(name):
    return yaml.safe_load((FOLDER / name).read_text(encoding="utf-8"))


def scripts() -> dict:
    """{template: {"code": script, "site": script}}: the shell text each service would run."""
    gh, az, gl = load("github-falcon-scan.yml"), load("azure-falcon-scan.yml"), load("gitlab-falcon-scan.yml")
    pick = lambda items, key, marker: next(s[key] for s in items if marker in str(s.get(key, "")))
    az_stages = az["stages"]
    az_site = next(v for s in az_stages if "stage" not in s for v in s.values())[0]
    return {
        "github": {"code": pick(gh["jobs"]["code-check"]["steps"], "run", "falcon:code-check"),
                   "site": pick(gh["jobs"]["live-site-check"]["steps"], "run", "falcon:site-check")},
        "azure": {"code": pick(az_stages[0]["jobs"][0]["steps"], "bash", "falcon:code-check"),
                  "site": pick(az_site["jobs"][0]["steps"], "bash", "falcon:site-check")},
        "gitlab": {"code": gl["falcon-code-check"]["script"][0], "site": gl["falcon-live-site-check"]["script"][0]},
    }


TEMPLATES = ("github", "azure", "gitlab")


def bash() -> str | None:
    if os.name == "nt":                      # the "bash" found first on Windows may be the Linux subsystem; use Git's
        path = pathlib.Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Git" / "bin" / "bash.exe"
        return str(path) if path.is_file() else None
    return shutil.which("bash")


def run_script(template, which, tmp_path, **settings):
    if not bash():
        pytest.skip("bash is not available")
    script = scripts()[template][which]
    # In the pipeline the earlier step downloads Falcon Scan; here the copy in this repository is used instead.
    script = re.sub(r"(?m)^export FALCON_HOME=.*$", "", script)
    env = {**os.environ, "FALCON_HOME": ROOT.as_posix(), "FALCON_FAIL_ON": "High", "FALCON_CHECK_LIBRARIES": "no", "FALCON_PRINT_FINDINGS": "no",
           "PYTHONUTF8": "1", **settings, "PATH": str(pathlib.Path(sys.executable).parent) + os.pathsep + os.environ["PATH"]}
    return subprocess.run([bash(), "-e", "-c", script], cwd=tmp_path, env=env, capture_output=True, text=True, encoding="utf-8", timeout=120)


@pytest.mark.parametrize("template", TEMPLATES)
def test_the_risky_project_is_stopped_and_the_report_is_still_saved(template, tmp_path):
    shutil.copy(RISKY, tmp_path / "project.zip")
    done = run_script(template, "code", tmp_path, FALCON_CODE_PATH="project.zip")
    assert done.returncode == 1, done.stdout + done.stderr
    report = json.loads((tmp_path / "falcon-reports" / "falcon-code.sarif").read_text(encoding="utf-8"))
    assert any(r["level"] == "error" for r in report["runs"][0]["results"])
    assert re.search(r"Falcon Scan findings: [1-9]\d* High", done.stdout) and "GATE FAILED" in done.stderr
    everything = done.stdout + done.stderr + json.dumps(report)
    assert not [s for s in ("PandaTest-not-a-real-password", "PandaTest-not-a-real-key", "PandaTest-hidden-login") if s in everything]
    assert "WEB-SQL-001" not in done.stdout                       # findings stay out of the log unless asked for


@pytest.mark.parametrize("template", TEMPLATES)
def test_the_safe_project_passes(template, tmp_path):
    shutil.copy(SAFE, tmp_path / "project.zip")
    done = run_script(template, "code", tmp_path, FALCON_CODE_PATH="project.zip")
    assert done.returncode == 0, done.stdout + done.stderr
    assert "0 High, 0 Medium, 0 Low" in done.stdout and (tmp_path / "falcon-reports" / "falcon-code.sarif").is_file()


def test_a_project_folder_works_like_a_zip_and_findings_can_be_printed(tmp_path):
    with zipfile.ZipFile(RISKY) as z:
        z.extractall(tmp_path / "my app with spaces")
    done = run_script("github", "code", tmp_path, FALCON_CODE_PATH="my app with spaces", FALCON_PRINT_FINDINGS="yes")
    assert done.returncode == 1 and "WEB-SQL-001" in done.stdout


@pytest.mark.parametrize("template", TEMPLATES)
def test_nothing_to_scan_is_never_a_pass(template, tmp_path):
    (tmp_path / "empty").mkdir()
    done = run_script(template, "code", tmp_path, FALCON_CODE_PATH="empty")
    assert done.returncode == 2 and "not a pass" in done.stdout


@pytest.mark.parametrize("template", TEMPLATES)
def test_a_setting_cannot_run_a_command(template, tmp_path):
    done = run_script(template, "code", tmp_path, FALCON_CODE_PATH='x"; touch injected; echo "', FALCON_FAIL_ON="High; touch injected2")
    assert done.returncode == 2 and not list(tmp_path.glob("injected*"))


@pytest.mark.parametrize("template", TEMPLATES)
def test_the_site_check_refuses_without_permission(template, tmp_path):
    done = run_script(template, "site", tmp_path, FALCON_SITE_URL="https://site.invalid", FALCON_SITE_ENVIRONMENT="Production", FALCON_SITE_AUTHORIZED="no")
    assert done.returncode == 2 and "may test this site" in done.stdout


def test_all_three_run_the_same_commands():
    tidy = lambda s: [line.strip() for line in s.split("\n") if line.strip() and not line.strip().startswith("export FALCON_HOME")]
    all_of = scripts()
    for which in ("code", "site"):
        assert tidy(all_of["azure"][which]) == tidy(all_of["github"][which]) == tidy(all_of["gitlab"][which])
    selftest = yaml.safe_load((ROOT / ".github" / "workflows" / "pipeline-template-test.yml").read_text(encoding="utf-8"))
    copy = next(s["run"] for s in selftest["jobs"]["template"]["steps"] if s.get("id") == "gate")
    assert tidy(copy) == tidy(all_of["github"]["code"])


def test_safe_defaults_in_every_template():
    gh, az, gl = load("github-falcon-scan.yml"), load("azure-falcon-scan.yml"), load("gitlab-falcon-scan.yml")
    defaults = {p["name"]: p["default"] for p in az["parameters"]}
    refs = {gh["env"]["FALCON_REF"], az["variables"]["FALCON_REF"], gl["variables"]["FALCON_REF"]}
    assert len(refs) == 1 and re.fullmatch(r"[0-9a-f]{40}", refs.pop())            # one exact version, not a branch
    assert (gh["env"]["FALCON_CHECK_LIBRARIES"], defaults["checkLibraries"], gl["variables"]["FALCON_CHECK_LIBRARIES"]) == ("no",) * 3
    assert (gh["env"]["FALCON_PRINT_FINDINGS"], defaults["printFindings"], gl["variables"]["FALCON_PRINT_FINDINGS"]) == ("no",) * 3
    assert (gh["env"]["FALCON_FAIL_ON"], defaults["failOn"], gl["variables"]["FALCON_FAIL_ON"]) == ("High",) * 3
    assert defaults["siteUrl"] == "" and defaults["siteAuthorized"] == "no" and gl["variables"]["FALCON_SITE_URL"] == ""
    assert gh["permissions"] == {"contents": "read"}
    for name in TEMPLATES:
        text = (FOLDER / f"{name}-falcon-scan.yml").read_text(encoding="utf-8")
        assert "pentest" not in text.lower() and "penetration" not in text.lower()       # those stay manual
        for script in scripts()[name].values():
            assert "${{" not in script and "$(" not in script                          # settings arrive as variables, never pasted into commands
    # a report must be saved even when the check fails
    assert any(s.get("if") == "always()" for s in gh["jobs"]["code-check"]["steps"])
    assert any(s.get("condition") == "always()" for s in az["stages"][0]["jobs"][0]["steps"])
    assert gl["falcon-code-check"]["artifacts"]["when"] == "always"


@pytest.mark.parametrize("path", [".github/workflows/falcon-scan.yml", "azure-pipelines.yml", ".gitlab-ci.yml"])
def test_falcon_scans_own_pipeline_rules_find_nothing_in_the_templates(path):
    name = "github" if "github" in path else "azure" if "azure" in path else "gitlab"
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as z:
        z.writestr(path, (FOLDER / f"{name}-falcon-scan.yml").read_text(encoding="utf-8"))
        z.writestr("index.html", "<p>x</p>")
    doc = webscan.read_project_zip("p.zip", buffer.getvalue())["flows"][0]
    found = [f for f in dispatch.scan_any(doc["filename"], doc["content"])["findings"] if f["ruleId"].startswith(("WEB-CI-", "WEB-SEC-"))]
    assert found == []
