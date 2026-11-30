"""A flow's "Export > Package (.zip)" download, and zips from which nothing can be read. The package here is made up."""
import io
import json
import zipfile

import falconscan
from flowio import NOTHING_READ, extract_solution

FLOW = {"name": "0f8e7d6c-1111-2222-3333-444455556666",
        "properties": {"displayName": "Send orders",
                       "definition": {"triggers": {"manual": {"type": "Request", "kind": "Http", "inputs": {}}},
                                      "actions": {"Call": {"type": "Http", "inputs": {"method": "POST", "uri": "http://partner.example.com/x"}}}},
                       "connectionReferences": {"shared_dropbox": {"id": "/providers/Microsoft.PowerApps/apis/shared_dropbox"}}}}
FOLDER = "Microsoft.Flow/flows/" + FLOW["name"] + "/"


def zip_of(files: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, content in files.items():
            z.writestr(name, content if isinstance(content, str) else json.dumps(content))
    return buf.getvalue()


def package(prefix: str = "") -> bytes:
    return zip_of({prefix + "manifest.json": {"schema": "1.0"}, prefix + "Microsoft.Flow/flows/manifest.json": {"packageSchemaVersion": "1.0"},
                   prefix + FOLDER + "definition.json": FLOW, prefix + FOLDER + "apisMap.json": {}, prefix + FOLDER + "connectionsMap.json": {}})


def test_a_flow_package_is_read_and_scanned(tmp_path, capsys):
    got = extract_solution(package())
    assert [f["filename"] for f in got["flows"]] == ["Send orders.json"] and "warning" not in got and got["skipped"] == []
    path = tmp_path / "package.zip"
    path.write_bytes(package())
    assert falconscan.main([str(path)]) == 1
    assert "PA-ACT-001" in capsys.readouterr().out


def test_a_package_zipped_again_inside_a_folder_is_read():
    assert len(extract_solution(package("SendOrders_20261130/"))["flows"]) == 1


def test_flows_without_a_name_use_their_folder_and_stay_separate():
    flow = {"properties": {"definition": {"triggers": {}, "actions": {}}}}
    got = extract_solution(zip_of({"Microsoft.Flow/flows/aaa/definition.json": flow, "Microsoft.Flow/flows/bbb/definition.json": flow}))
    assert sorted(f["filename"] for f in got["flows"]) == ["aaa.json", "bbb.json"]
    assert sorted(f["content"]["name"] for f in got["flows"]) == ["aaa", "bbb"]


def test_a_zip_with_nothing_readable_says_so():
    got = extract_solution(zip_of({"notes.txt": "hello", "manifest.json": {}}))
    assert got["flows"] == [] and got["warning"] == NOTHING_READ


def test_a_damaged_package_flow_is_listed_and_warned_about():
    got = extract_solution(zip_of({FOLDER + "definition.json": "{not json"}))
    assert got["flows"] == [] and got["warning"] == NOTHING_READ and got["skipped"][0]["reason"] == "not valid JSON"


def test_a_definition_file_elsewhere_is_not_taken_for_a_flow():
    assert extract_solution(zip_of({"somewhere/definition.json": FLOW}))["flows"] == []


def test_command_line_refuses_a_named_zip_with_nothing_readable(tmp_path, capsys):
    path = tmp_path / "empty.zip"
    path.write_bytes(zip_of({"notes.txt": "hello"}))
    assert falconscan.main([str(path)]) == 2
    assert "nothing in it was scanned" in capsys.readouterr().err
