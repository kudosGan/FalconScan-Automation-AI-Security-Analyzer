"""The library vulnerability check. OSV.dev is replaced by a stand-in here, so no test sends anything outside."""
import io
import json
import zipfile

import pytest

import dispatch
import falconscan
import vulnlib
import webscan

LOCK_V3 = json.dumps({"lockfileVersion": 3, "packages": {
    "": {"name": "shop"},
    "node_modules/left-lib": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/left-lib/-/left-lib-1.0.0.tgz"},
    "node_modules/a/node_modules/@scope/deep": {"version": "2.1.0", "resolved": "https://registry.npmjs.org/@scope/deep/-/deep-2.1.0.tgz"},
    "node_modules/inside-only": {"version": "9.9.9", "resolved": "https://packages.mycompany.test/inside-only-9.9.9.tgz"},
    "node_modules/linked": {"resolved": "packages/linked", "link": True}}})


def project(files: dict, **extra) -> dict:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for path, text in {"index.html": "<p>x</p>", **files}.items():
            z.writestr(path, text)
    return {**webscan.read_project_zip("shop.zip", buf.getvalue())["flows"][0]["content"], **extra}


def names(content) -> set:
    return {tuple(p) for p in content["packages"]}


@pytest.mark.parametrize("files,expected", [
    ({"package-lock.json": LOCK_V3}, {("npm", "left-lib", "1.0.0"), ("npm", "@scope/deep", "2.1.0")}),
    ({"package-lock.json": json.dumps({"dependencies": {"old": {"version": "3.0.0", "dependencies": {"inner": {"version": "4.0.0"}}}}})},
     {("npm", "old", "3.0.0"), ("npm", "inner", "4.0.0")}),
    ({"yarn.lock": '# yarn\n\n"left-lib@^1.0.0", left-lib@~1.0.0:\n  version "1.0.0"\n  resolved "https://registry.yarnpkg.com/left-lib/-/left-lib-1.0.0.tgz"\n\n'
                   '"@s/b@npm:^2.0.0":\n  version: 2.0.1\n\n"app@workspace:.":\n  version: 0.0.0\n'}, {("npm", "left-lib", "1.0.0"), ("npm", "@s/b", "2.0.1")}),
    ({"pnpm-lock.yaml": "lockfileVersion: '9.0'\n\npackages:\n\n  left-lib@1.0.0:\n    resolution: {integrity: x}\n\n  '@s/b@2.0.1':\n    engines: {}\n\nsnapshots:\n\n  other@5.0.0: {}\n"},
     {("npm", "left-lib", "1.0.0"), ("npm", "@s/b", "2.0.1")}),
    ({"Shop.csproj": '<Project><PackageReference Include="Pay.Lib" Version="2.3.4" /><PackageReference Include="Loose" Version="2.*" />'
                     '<!-- <PackageReference Include="Old" Version="1.0.0" /> --></Project>', "a.cs": "var a = 1;"}, {("NuGet", "Pay.Lib", "2.3.4")}),
    ({"packages.lock.json": json.dumps({"dependencies": {"net8.0": {"Pay.Lib": {"type": "Direct", "resolved": "2.3.4"}, "Mine": {"type": "Project"}}}}), "a.cs": "x"},
     {("NuGet", "Pay.Lib", "2.3.4")}),
])
def test_exact_versions_are_read_from_lock_and_project_files(files, expected):
    assert names(project(files)) == expected


def test_private_packages_are_left_out():
    content = project({"package-lock.json": LOCK_V3, ".npmrc": "@scope:registry=https://packages.mycompany.test/\n"})
    assert names(content) == {("npm", "left-lib", "1.0.0")} and content["privatePackages"] == 2


class FakeOsv:
    def __init__(self, vulnerable: dict, records: dict):
        self.vulnerable, self.records, self.calls = vulnerable, records, []

    def __call__(self, url, payload=None):
        self.calls.append((url, payload))
        if url.endswith("/querybatch"):
            return {"results": [{"vulns": [{"id": i} for i in self.vulnerable.get(q["package"]["name"], [])]} for q in payload["queries"]]}
        return self.records[url.rsplit("/", 1)[1]]


@pytest.fixture
def osv(monkeypatch):
    monkeypatch.delenv("FALCON_LIBRARY_LOOKUP", raising=False)
    monkeypatch.delenv("FALCON_LIBRARY_PRIVATE_PREFIXES", raising=False)
    fake = FakeOsv({"left-lib": ["GHSA-aaaa-bbbb-cccc"]}, {"GHSA-aaaa-bbbb-cccc": {
        "summary": "Made-up flaw\nsecond line", "database_specific": {"severity": "CRITICAL"},
        "affected": [{"package": {"ecosystem": "npm", "name": "left-lib"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.1"}]}]}]}})
    monkeypatch.setattr(vulnlib, "_call", fake)
    monkeypatch.delenv("FALCON_KEV_LOOKUP", raising=False)
    monkeypatch.setattr(vulnlib, "_exploited", None)
    fake.exploited, fake.downloads = ["CVE-2020-0001"], 0

    def cisa():
        fake.downloads += 1
        return {"vulnerabilities": [{"cveID": c} for c in fake.exploited]}
    monkeypatch.setattr(vulnlib, "_download_exploited", cisa)
    return fake


def lib_findings(content):
    result = dispatch.scan_any("shop - web code.json", content)
    return [f for f in result["findings"] if f["ruleId"].startswith("WEB-LIB-")], result


def test_nothing_is_sent_unless_the_person_chose_it(osv):
    found, result = lib_findings(project({"package-lock.json": LOCK_V3}))
    assert osv.calls == [] and found == [] and result["metadata"]["Library vulnerabilities"].startswith("Not checked")


@pytest.mark.parametrize("value", ["true", 1, "yes"])
def test_only_a_true_choice_counts(osv, value):
    lib_findings(project({"package-lock.json": LOCK_V3}, libraryLookup=value))
    assert osv.calls == []


def test_a_known_vulnerability_is_reported_and_only_names_and_versions_are_sent(osv):
    content = project({"package-lock.json": LOCK_V3, "src/secretproject.js": "export const x = 1;"}, libraryLookup=True)
    found, result = lib_findings(content)
    assert [(f["ruleId"], f["severity"]) for f in found] == [("WEB-LIB-001", "High")]
    assert "left-lib 1.0.0" in found[0]["detail"] and "fixed in 1.0.1" in found[0]["detail"] and "\n" not in found[0]["detail"]
    batch = next(p for u, p in osv.calls if u.endswith("/querybatch"))
    assert all(set(q) == {"package", "version"} and set(q["package"]) == {"ecosystem", "name"} for q in batch["queries"])
    sent = json.dumps(batch)
    assert "inside-only" not in sent and "secretproject" not in sent and "shop" not in sent
    assert "looked up in OSV.dev" in result["metadata"]["Library vulnerabilities"] and "not sent" in result["metadata"]["Library vulnerabilities"]
    assert found[0]["fix"] and found[0]["alternative"]


def test_company_prefixes_are_never_sent(osv, monkeypatch):
    monkeypatch.setenv("FALCON_LIBRARY_PRIVATE_PREFIXES", "@scope/, left-")
    found, _ = lib_findings(project({"package-lock.json": LOCK_V3}, libraryLookup=True))
    assert osv.calls == [] and [(f["ruleId"], f["severity"]) for f in found] == [("WEB-LIB-002", "High")]


@pytest.mark.parametrize("severity,expected", [("HIGH", "High"), ("MODERATE", "Medium"), ("LOW", "Low"), (None, "Medium")])
def test_severity_follows_the_database(osv, severity, expected):
    osv.records["GHSA-aaaa-bbbb-cccc"]["database_specific"] = {"severity": severity} if severity else {}
    found, _ = lib_findings(project({"package-lock.json": LOCK_V3}, libraryLookup=True))
    assert found[0]["severity"] == expected


def test_a_malicious_package_is_high(osv):
    osv.vulnerable["left-lib"] = ["MAL-2026-1"]
    osv.records["MAL-2026-1"] = {}
    found, _ = lib_findings(project({"package-lock.json": LOCK_V3}, libraryLookup=True))
    assert found[0]["severity"] == "High" and "malicious" in found[0]["detail"]


@pytest.mark.parametrize("case", ["unreachable", "short answer", "turned off", "no versions"])
def test_a_check_that_cannot_finish_is_never_a_pass(osv, monkeypatch, case):
    files = {"package-lock.json": LOCK_V3}
    if case == "unreachable":
        def fail(url, payload=None):
            raise vulnlib.LookupError_("OSV.dev could not be reached")
        monkeypatch.setattr(vulnlib, "_call", fail)
    if case == "short answer":
        monkeypatch.setattr(vulnlib, "_call", lambda url, payload=None: {"results": []})
    if case == "turned off":
        monkeypatch.setenv("FALCON_LIBRARY_LOOKUP", "off")
    if case == "no versions":
        files = {"package.json": '{"dependencies": {"left-lib": "^1.0.0"}}'}
    found, result = lib_findings(project(files, libraryLookup=True))
    assert [(f["ruleId"], f["severity"]) for f in found] == [("WEB-LIB-002", "High")]
    assert result["metadata"]["Library vulnerabilities"].startswith("Not checked")


def test_missing_details_still_report_the_problem(osv, monkeypatch):
    def partly(url, payload=None):
        if "/vulns/" in url:
            raise vulnlib.LookupError_("no details")
        return osv(url, payload)
    monkeypatch.setattr(vulnlib, "_call", partly)
    found, _ = lib_findings(project({"package-lock.json": LOCK_V3}, libraryLookup=True))
    assert found[0]["ruleId"] == "WEB-LIB-001" and "no severity rating" in found[0]["detail"]


def test_a_flaw_attackers_are_using_is_marked_and_made_high(osv):
    osv.records["GHSA-aaaa-bbbb-cccc"].update(aliases=["CVE-2026-12345"], database_specific={"severity": "LOW"})
    osv.exploited = ["CVE-2026-12345"]
    found, result = lib_findings(project({"package-lock.json": LOCK_V3}, libraryLookup=True))
    assert [(f["severity"], f["title"]) for f in found] == [("High", "Library flaw that attackers are already using")]
    assert found[0]["detail"].startswith("FIX FIRST") and "CVE-2026-12345" in found[0]["detail"]
    assert "1 with a flaw on CISA" in result["metadata"]["Library vulnerabilities"]


def test_the_marked_finding_keeps_its_identity_for_triage(osv):
    before, _ = lib_findings(project({"package-lock.json": LOCK_V3}, libraryLookup=True))
    osv.records["GHSA-aaaa-bbbb-cccc"]["aliases"] = ["CVE-2020-0001"]
    after, _ = lib_findings(project({"package-lock.json": LOCK_V3}, libraryLookup=True))
    assert (before[0]["ruleId"], before[0]["jsonPath"]) == (after[0]["ruleId"], after[0]["jsonPath"])


def test_a_list_that_cannot_be_read_is_said_so(osv, monkeypatch):
    def fail():
        raise vulnlib.LookupError_("www.cisa.gov could not be reached")
    monkeypatch.setattr(vulnlib, "_download_exploited", fail)
    found, result = lib_findings(project({"package-lock.json": LOCK_V3}, libraryLookup=True))
    assert sorted((f["ruleId"], f["severity"]) for f in found) == [("WEB-LIB-001", "High"), ("WEB-LIB-002", "Medium")]
    assert "NOT checked" in result["metadata"]["Library vulnerabilities"]


def test_the_list_is_fetched_only_when_needed_and_can_be_turned_off(osv, monkeypatch):
    content = project({"package-lock.json": LOCK_V3}, libraryLookup=True)
    lib_findings(content)
    lib_findings(content)
    assert osv.downloads == 1                                    # kept for later scans
    monkeypatch.setattr(vulnlib, "_exploited", None)
    monkeypatch.setenv("FALCON_KEV_LOOKUP", "off")
    _, result = lib_findings(content)
    assert osv.downloads == 1 and "turned off" in result["metadata"]["Library vulnerabilities"]
    monkeypatch.delenv("FALCON_KEV_LOOKUP")
    osv.vulnerable.clear()
    lib_findings(content)
    assert osv.downloads == 1                                    # nothing found, nothing to compare


def test_command_line_option(osv, tmp_path, capsys):
    (tmp_path / "index.html").write_text("<p>x</p>", encoding="utf-8")
    (tmp_path / "package-lock.json").write_text(LOCK_V3, encoding="utf-8")
    assert falconscan.main(["--web-code", str(tmp_path)]) == 0 and osv.calls == []
    assert falconscan.main(["--web-code", str(tmp_path), "--check-libraries"]) == 1
    assert "WEB-LIB-001" in capsys.readouterr().out
    assert falconscan.main(["--check-libraries", str(tmp_path)]) == 2


# ---- Patch-available advice: the one version that fixes every listed flaw -----------------------------------------------
def _issue(i, *fixed):
    return {"id": i, "fixed": list(fixed)}


@pytest.mark.parametrize("version,issues,expected", [
    ("1.0.0", [_issue("A", "1.0.1"), _issue("B", "1.2.0")], ("available", "1.2.0", "update")),             # highest of the fixes
    ("1.8.0", [_issue("A", "1.9.5", "2.3.1")], ("available", "1.9.5", "update")),                          # nearest fix on its own branch
    ("2.1.0", [_issue("A", "1.9.5", "2.3.1")], ("available", "2.3.1", "update")),
    ("1.4.2", [_issue("A", "2.0.0")], ("available", "2.0.0", "major")),                                    # major upgrade flagged
    ("0.3.1", [_issue("A", "0.4.0")], ("available", "0.4.0", "major")),                                    # 0.x: minor is breaking
    ("1.2.9", [_issue("A", "1.2.10")], ("available", "1.2.10", "update")),                                 # 10 > 9, not text order
    ("v1.4.0", [_issue("A", "v1.4.1")], ("available", "v1.4.1", "update")),                                # Go style
    ("2.0.0-rc1", [_issue("A", "2.0.0")], ("available", "2.0.0", "update")),                               # release after its rc
    ("0.0.0-20200622213623-75b288015ac9", [_issue("A", "0.58.1-0.20261009181718-2f1f834330b2")],
     ("available", "0.58.1", "major")),                                                                    # Go development build
    ("1.0.0", [_issue("A", "1.1.0"), _issue("B")], ("partial", "1.1.0", "update")),
    ("1.0.0", [_issue("A"), _issue("B")], ("none", None, None)),
    ("3.0.0", [_issue("A", "2.5.0")], ("none", None, None)),                                               # only older fixes
])
def test_patch_advice(version, issues, expected):
    p = vulnlib.patch_advice(version, issues, False)
    assert (p["status"], p["upgradeTo"], p["kind"]) == expected


def test_a_malicious_package_gets_no_patch_advice():
    assert vulnlib.patch_advice("1.0.0", [_issue("MAL-1", "1.0.1")], True)["status"] == "remove"


def test_patch_advice_in_the_finding_and_summary(osv):
    found, result = lib_findings(project({"package-lock.json": LOCK_V3}, libraryLookup=True))
    assert "PATCH AVAILABLE: update to 1.0.1 or later (a small update within the same major version" in found[0]["detail"]
    summary = result["metadata"]["Library vulnerabilities"]
    assert "patch available for 1, no full patch yet for 0" in summary
    osv.records["GHSA-aaaa-bbbb-cccc"]["affected"][0]["ranges"][0]["events"] = [{"introduced": "0"}]
    found, result = lib_findings(project({"package-lock.json": LOCK_V3}, libraryLookup=True))
    assert "NO PATCH YET" in found[0]["detail"] and "no full patch yet for 1" in result["metadata"]["Library vulnerabilities"]
