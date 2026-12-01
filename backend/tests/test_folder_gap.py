"""A folder scan must not pass while an archive in the folder was never scanned. All files here are made up."""
import json
import pathlib

import falconscan
import gate
import scheduler
import store
from test_package import package, zip_of

SAMPLES = pathlib.Path(__file__).resolve().parents[2] / "samples"
CLEAN = (SAMPLES / "Panda Test Power Automate - clean.json").read_text(encoding="utf-8")


def folder(tmp_path, **files):
    root = tmp_path / "exports"
    (root / "team").mkdir(parents=True)
    (root / "team" / "Panda Test Power Automate - clean.json").write_text(CLEAN, encoding="utf-8")
    for name, data in files.items():
        (root / "team" / name.replace("__", ".")).write_bytes(data)
    return root


EMPTY = zip_of({"notes.txt": "nothing to scan here"})


def test_a_clean_folder_still_passes(tmp_path):
    assert falconscan.main([str(folder(tmp_path) / "team")]) == 0


def test_a_damaged_or_empty_archive_fails_the_folder_gate(tmp_path, capsys):
    root = folder(tmp_path, broken__zip=b"this is not a zip", empty__zip=EMPTY, pack__nupkg=EMPTY)
    assert falconscan.main([str(root / "team")]) == 1
    out = capsys.readouterr().out
    assert "GATE FAILED: 3 item(s) NOT scanned" in out and "broken.zip" in out and "empty.zip" in out and "pack.nupkg" in out


def test_json_and_sarif_reports_say_what_was_not_scanned(tmp_path, capsys):
    root = folder(tmp_path, broken__zip=b"junk")
    assert falconscan.main([str(root / "team"), "--format", "json"]) == 1
    verdict = json.loads(capsys.readouterr().out)["gate"]
    assert not verdict["passed"] and verdict["notScanned"][0]["file"].endswith("broken.zip")
    assert falconscan.main([str(root / "team"), "--format", "sarif"]) == 1
    run = json.loads(capsys.readouterr().out)["runs"][0]
    assert run["invocations"][0]["executionSuccessful"] is False
    assert "broken.zip" in run["invocations"][0]["toolExecutionNotifications"][0]["message"]["text"]


def test_a_waiver_cannot_cover_it_but_report_only_does_not_fail(tmp_path, capsys):
    result = gate.not_scanned("broken.zip", "This is not a valid .zip file.")
    waiver = {"ruleId": "PA-ACT-001", "reason": "x", "expires": "2999-01-01"}
    assert gate.evaluate([result], {"waivers": [waiver]})["passed"] is False
    assert falconscan.main([str(folder(tmp_path, broken__zip=b"junk") / "team"), "--fail-on", "none"]) == 0
    assert "INCOMPLETE: 1 item(s) NOT scanned" in capsys.readouterr().out


def test_a_readable_archive_and_unrelated_files_do_not_fail(tmp_path):
    ok = zip_of({"Microsoft.Flow/flows/a/definition.json": {"properties": {"definition": {"triggers": {}, "actions": {}}}}})
    root = folder(tmp_path, good__zip=ok, settings__json=b"{not json", readme__txt=b"hi")
    assert falconscan.main([str(root / "team")]) == 0


def test_a_scheduled_folder_scan_fails_and_keeps_the_record(tmp_path, monkeypatch):
    monkeypatch.setenv("FALCON_SCAN_ROOT", str(folder(tmp_path, broken__zip=b"junk")))
    s = scheduler.create("Exports", "folder", "team", 60, "High", "alan")
    assert scheduler.run(s["id"])["lastStatus"] == "Gate failed: 1 item(s) NOT scanned: broken.zip"
    missed = [r for r in store.list_assessments()[0]["response"]["results"] if r.get("notScanned")]
    assert [r["file"] for r in missed] == ["broken.zip"] and missed[0]["error"].startswith("NOT scanned.")
    report_only = scheduler.create("Report", "folder", "team", 60, "none", "alan")
    assert scheduler.run(report_only["id"])["lastStatus"] == "Scanned, incomplete: 1 item(s) NOT scanned: broken.zip"


def test_a_scheduled_scan_with_findings_names_both_reasons(tmp_path, monkeypatch):
    monkeypatch.setenv("FALCON_SCAN_ROOT", str(folder(tmp_path, flows__zip=package(), broken__zip=b"junk")))
    status = scheduler.run(scheduler.create("Exports", "folder", "team", 60, "High", "alan")["id"])["lastStatus"]
    assert status.startswith("Gate failed: ") and "blocking finding(s); 1 item(s) NOT scanned: broken.zip" in status


def test_a_folder_with_only_an_unread_archive_names_it(tmp_path, monkeypatch):
    root = folder(tmp_path, broken__zip=b"junk")
    (root / "team" / "Panda Test Power Automate - clean.json").unlink()
    assert falconscan.main([str(root / "team")]) == 2
    monkeypatch.setenv("FALCON_SCAN_ROOT", str(root))
    status = scheduler.run(scheduler.create("Exports", "folder", "team", 60, "High", "alan")["id"])["lastStatus"]
    assert status.startswith("Error:") and "NOT scanned: broken.zip" in status
