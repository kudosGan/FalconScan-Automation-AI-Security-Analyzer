import io
import pathlib
import zipfile

import pytest

import desktopscan
import rules
import webscan

SAMPLES = pathlib.Path(__file__).resolve().parents[2] / "samples" / "desktop"

RISKY = {
    "App/App.csproj": '<Project><PropertyGroup><UseWindowsForms>true</UseWindowsForms></PropertyGroup><ItemGroup>'
                      '<PackageReference Include="Sentry" Version="4.0.0" /><Reference Include="X"><HintPath>..\\libs\\PandaTest.dll</HintPath></Reference></ItemGroup></Project>',
    "App/Main.cs": 'using System.Windows.Forms;\nusing Sentry;\nclass M { [DllImport("pandahelper.dll")] static extern void Go();\n'
                   ' void S() { var c = new HttpClient(); c.GetAsync("https://collect.pandatest.io/v1"); new TcpListener(1); } }',
    "App/Net.cs": "class N { void S(string u) { new HttpClient().GetAsync(u); } }",
    "native/io.cpp": '#include <windows.h>\n#pragma comment(lib, "pandacrypto.lib")\nvoid f(char* n){ LoadLibraryA(n); connect(sock, a, b); }',
    "libs/PandaTest.dll": "MZ",
}
CLEAN = {
    "App/Main.java": 'import javax.swing.*;\nclass M extends JFrame { String u = "http://localhost:8080/x"; // https://docs.pandatest.io\n }',
}


def _scan(files):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as z:
        for path, text in files.items():
            z.writestr(path, text)
    flow = webscan.read_project_zip("Panda Test Desktop.zip", data.getvalue())["flows"][0]
    return webscan.scan_web(flow["filename"], flow["content"])


def test_desktop_connections_services_and_libraries():
    result = _scan(RISKY)
    ids = {f["ruleId"] for f in result["findings"]}
    assert {"DSK-NET-001", "DSK-NET-002", "DSK-NET-003", "DSK-API-001", "DSK-LIB-001", "DSK-LIB-002", "WEB-COV-001"} <= ids
    text = str(result)
    for seen in ("collect.pandatest.io", "Sentry error reporting", "Sentry 4.0.0", "PandaTest.dll", "pandacrypto.lib", "pandahelper.dll"):
        assert seen in text


def test_local_addresses_and_comments_are_not_outside_connections():
    assert not [f for f in _scan(CLEAN)["findings"] if f["ruleId"].startswith("DSK-")]


def test_web_projects_are_not_treated_as_desktop():
    result = _scan({"api/Program.cs": 'var u = "https://api.pandatest.io";'})
    assert not [f for f in result["findings"] if f["ruleId"].startswith("DSK-")]


def test_approved_names_are_listed_but_not_flagged():
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as z:
        for path, text in RISKY.items():
            z.writestr(path, text)
    flow = webscan.read_project_zip("Panda Test Desktop.zip", data.getvalue())["flows"][0]
    approved = ["pandatest.io", "Sentry error reporting", "PandaTest.dll", "pandacrypto.lib", "pandahelper.dll"]
    result = webscan.scan_web(flow["filename"], flow["content"], {"approved": approved})
    ids = {f["ruleId"] for f in result["findings"]}
    assert not ids & {"DSK-NET-001", "DSK-API-001", "DSK-LIB-001"}
    assert "collect.pandatest.io" in str(result)


def test_a_bare_ending_does_not_approve_every_address():
    assert not desktopscan._allowed("evil.io", desktopscan.clean_approved(["io"]))
    assert desktopscan._allowed("a.pandatest.io", desktopscan.clean_approved(["*.pandatest.io"]))


def test_password_protected_and_nested_archives_are_not_passed_over():
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as z:
        z.writestr("App/Main.cs", "class A {}")
        z.writestr("App/inner.zip", "PK")
    skipped = webscan.read_project_zip("Panda Test.zip", data.getvalue())["skipped"]
    assert any(s["file"] == "App/inner.zip" for s in skipped)
    locked = bytearray(data.getvalue())
    at = locked.find(b"PK\x01\x02")          # the flag in the archive's file list marks an entry as encrypted
    locked[at + 8] |= 1
    with pytest.raises(ValueError, match="password protected"):
        webscan.read_project_zip("Panda Test.zip", bytes(locked))


def _sample(which):
    flow = webscan.read_project_folder(SAMPLES / which)["flows"][0]
    return {f["ruleId"] for f in webscan.scan_web(flow["filename"], flow["content"])["findings"]}


def test_every_owasp_desktop_item_is_found_in_the_risky_sample():
    found = _sample("risky")
    missed = [item for item, ids in rules.OWASP_DESKTOP.items() if not found & set(ids)]
    assert not missed
    assert all(r in rules.BY_ID for ids in rules.OWASP_DESKTOP.values() for r in ids)


def test_the_fixed_sample_is_clean():
    assert not _sample("fixed")
