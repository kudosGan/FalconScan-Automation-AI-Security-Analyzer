"""Library health (OWASP Top 10 Open Source Software Risks): deps.dev facts and EPSS, with made-up answers. Nothing is sent."""
import io
import json
import zipfile

import pytest

import dispatch
import rules
import vulnlib
import webscan

LOCK = json.dumps({"lockfileVersion": 3, "packages": {
    "": {"name": "panda-test-shop", "version": "1.0.0"},
    "node_modules/left-lib": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/left-lib/-/left-lib-1.0.0.tgz"},
    "node_modules/old-lib": {"version": "2.0.0", "resolved": "https://registry.npmjs.org/old-lib/-/old-lib-2.0.0.tgz"},
    "node_modules/gpl-lib": {"version": "3.1.0", "resolved": "https://registry.npmjs.org/gpl-lib/-/gpl-lib-3.1.0.tgz", "hasInstallScript": True},
    "node_modules/young-lib": {"version": "0.0.3", "resolved": "https://registry.npmjs.org/young-lib/-/young-lib-0.0.3.tgz"},
    "node_modules/lodahs": {"version": "4.17.21", "resolved": "https://registry.npmjs.org/lodahs/-/lodahs-4.17.21.tgz"},
    "node_modules/panda-internal-tools": {"version": "1.2.0", "resolved": "https://registry.npmjs.org/panda-internal-tools/-/x.tgz"},
}})


def version(name, v, **extra):
    return {"version": {"versionKey": {"system": "NPM", "name": name, "version": v}, "publishedAt": extra.pop("published", "2026-01-01T00:00:00Z"),
                        "isDefault": extra.pop("latest", True), "licenses": extra.pop("licences", ["MIT"]),
                        "relatedProjects": [{"projectKey": {"id": f"github.com/panda/{name}"}, "relationType": "SOURCE_REPO"}], **extra}}


ANSWERS = {
    "left-lib": version("left-lib", "1.0.0", isDeprecated=True, deprecatedReason="use right-lib"),
    "old-lib": version("old-lib", "2.0.0", latest=False, published="2019-03-01T00:00:00Z"),
    "gpl-lib": version("gpl-lib", "3.1.0", licences=["AGPL-3.0-only"]),
    "young-lib": version("young-lib", "0.0.3"),
    "lodahs": version("lodahs", "4.17.21"),
    "panda-internal-tools": {},                                          # not in the public registry
}


@pytest.fixture
def online(monkeypatch):
    monkeypatch.setenv("FALCON_HEALTH_LOOKUP", "on")
    monkeypatch.setenv("FALCON_EPSS_LOOKUP", "on")
    monkeypatch.setenv("FALCON_KEV_LOOKUP", "off")
    calls = []

    def fake(url, payload=None, limit=None):
        calls.append((url, payload))
        if url.endswith("/querybatch"):
            return {"results": [{"vulns": [{"id": "GHSA-left-1111-2222"}]} if q["package"]["name"] == "left-lib" else {} for q in payload["queries"]]}
        if "/vulns/" in url:
            return {"aliases": ["CVE-2026-0001"], "summary": "made-up flaw", "database_specific": {"severity": "MODERATE"},
                    "affected": [{"package": {"ecosystem": "npm", "name": "left-lib"}, "ranges": [{"type": "SEMVER", "events": [{"fixed": "1.0.1"}]}]}]}
        if url.endswith("/versionbatch"):
            return {"responses": [ANSWERS[r["versionKey"]["name"]] for r in payload["requests"]]}
        if url.endswith("/projectbatch"):
            return {"responses": [{"project": {"projectKey": r["projectKey"], "scorecard": {"overallScore": 7.0, "checks": [{"name": "Maintained", "score": 10}]}}}
                                  for r in payload["requests"]]}
        if "api.first.org" in url:
            return {"data": [{"cve": "CVE-2026-0001", "epss": "0.73"}]}
        raise AssertionError(url)
    monkeypatch.setattr(vulnlib, "_call", fake)
    return calls


def scan(lookup=True):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("index.html", "<p>x</p>")
        z.writestr("package-lock.json", LOCK)
    content = {**webscan.read_project_zip("shop.zip", buf.getvalue())["flows"][0]["content"], "libraryLookup": lookup}
    return dispatch.scan_any("shop - web code.json", content)["findings"]


def by_rule(findings) -> dict:
    out = {}
    for f in findings:
        out.setdefault(f["ruleId"], []).append(f)
    return out


def test_each_open_source_risk_is_reported(online):
    found = by_rule(scan())
    assert "left-lib 1.0.0 (deprecated: use right-lib)" in found["WEB-LIB-003"][0]["detail"]
    assert "old-lib 2.0.0" in found["WEB-LIB-004"][0]["detail"]
    assert ("Medium", "AGPL-3.0-only") == (found["WEB-LIB-005"][0]["severity"], "AGPL-3.0-only") and "gpl-lib" in found["WEB-LIB-005"][0]["detail"]
    assert "young-lib 0.0.3 (pre-release version)" in found["WEB-LIB-006"][0]["detail"]
    confusion = found["WEB-LIB-007"][0]["detail"]
    assert "lodahs 4.17.21 (looks like lodash)" in confusion and "panda-internal-tools 1.2.0 (not in the public registry)" in confusion
    assert "gpl-lib 3.1.0" in found["WEB-DEP-005"][0]["detail"]


def test_epss_is_shown_and_a_likely_exploit_is_high(online):
    lib = by_rule(scan())["WEB-LIB-001"][0]
    assert "EPSS: 73% chance of exploitation in the next 30 days" in lib["detail"] and lib["severity"] == "High"


def test_only_names_versions_and_cve_numbers_are_sent(online):
    scan()
    sent = json.dumps([p for _, p in online]) + " ".join(u for u, _ in online)
    assert "panda-test-shop" not in sent and "index.html" not in sent and "CVE-2026-0001" in sent


def test_nothing_online_without_the_choice_but_install_scripts_still_show(online):
    found = by_rule(scan(lookup=False))
    assert online == [] and set(found) == {"WEB-DEP-005"}


def test_a_health_service_that_fails_still_reports_the_vulnerabilities(online, monkeypatch):
    real = vulnlib._call

    def broken(url, payload=None, limit=None):
        if "deps.dev" in url:
            raise vulnlib.LookupError_("api.deps.dev could not be reached")
        return real(url, payload, limit)
    monkeypatch.setattr(vulnlib, "_call", broken)
    found = by_rule(scan())
    assert "WEB-LIB-001" in found and any("deps.dev" in f["detail"] for f in found["WEB-LIB-002"])


def test_every_open_source_risk_is_mapped():
    assert len(rules.OWASP_OSS) == 10 and all(r in rules.BY_ID for v in rules.OWASP_OSS.values() for r in v)
    assert [k for k, v in rules.OWASP_OSS.items() if not v] == ["OSS-RISK-10 Under/over-sized Dependency"]


@pytest.mark.parametrize("a,b,close", [("reqeusts", "requests", True), ("expres", "express", True), ("react", "react", False),
                                       ("vue", "vite", False), ("lodash-es", "lodash", False)])
def test_look_alike_names(a, b, close):
    assert vulnlib._close(a, b) == close
