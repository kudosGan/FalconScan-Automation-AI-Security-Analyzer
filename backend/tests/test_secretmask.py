"""Typed-in secrets are masked before files and results are saved, and later scans still report them."""
import json
import pathlib

from fastapi.testclient import TestClient

import db
import dispatch
import main
import secretmask
import store
import webscan

SAMPLES = pathlib.Path(__file__).resolve().parents[2] / "samples"
H = {"X-Falcon-CSRF": "1"}

MCP = {"mcpServers": {"github": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github@2025.4.8"],
                                 "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_PANDATESTPANDATESTPANDATESTPANDA12"}}}}
FLOW = {"properties": {"definition": {"triggers": {"manual": {"type": "Request", "kind": "Http"}}, "actions": {
    "Send": {"type": "Http", "inputs": {"method": "POST", "uri": "https://partner.panda-test.invalid/orders",
                                        "headers": {"Authorization": "Bearer PandaTest-fake-token-7781"}}}}}}}
BOT = json.dumps({"commands": [{"command": "Variable", "name": "partner_password", "value": "PandaTest-fake-pw-5531"}]})
BP = """<process name="Panda Test">
  <stage name="Partner password" type="Data"><datatype>password</datatype><initialvalue>PandaTest-fake-pw-9912</initialvalue></stage>
</process>"""
SECRETS = ("PANDATESTPANDATEST", "PandaTest-fake-token-7781", "PandaTest-fake-pw-5531", "PandaTest-fake-pw-9912")


def findings(name, content):
    return sorted((f["ruleId"], f["severity"], f.get("location"), ".".join(map(str, f.get("jsonPath") or [])))
                  for f in dispatch.scan_any(name, content)["findings"])


def test_stand_in_keeps_shape_and_prefix():
    assert secretmask.stand_in("ghp_Ab3") == "ghp_Qq7"
    assert secretmask.stand_in("AKIAABCDEFGH12345678") == "AKIAQQQQQQQQ77777777"
    assert secretmask.stand_in("pw-Ab1!") == "qq-Qq7!"
    once = secretmask.stand_in("PandaTest-fake-pw-5531")
    assert secretmask.stand_in(once) == once                      # masking again changes nothing


def test_masked_files_give_the_same_findings_and_hold_no_secret():
    cases = [("mcp.json", MCP), ("flow.json", FLOW), ("bot.bot", dispatch.wrap_text("bot.bot", BOT)),
             ("p.bpprocess", dispatch.wrap_text("p.bpprocess", BP))]
    for name, content in cases:
        masked = secretmask.mask_content(content)
        assert findings(name, masked) == findings(name, content), name
        assert not any(s in json.dumps(masked) for s in SECRETS), name


def test_samples_give_the_same_findings_after_masking():
    checked = 0
    for path in sorted(SAMPLES.glob("*.json")):
        content = json.loads(path.read_text(encoding="utf-8-sig"))
        try:
            before = findings(path.name, content)
        except ValueError:
            continue
        assert findings(path.name, secretmask.mask_content(content)) == before, path.name
        checked += 1
    assert checked >= 10


def test_scan_results_hold_no_secret():
    for name, content in (("mcp.json", MCP), ("flow.json", FLOW)):
        assert not any(s in json.dumps(dispatch.scan_any(name, content)) for s in SECRETS), name


def test_key_in_an_api_address_is_masked_in_code_and_results():
    import io
    import zipfile
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("api/openapi.yaml", "openapi: 3.0.3\ninfo: {title: t, version: '1'}\nservers:\n"
                   "  - url: http://orders.panda-test.invalid/v1?api_key=PandaTest-fake-key-4471\npaths: {}\n")
    flow = webscan.read_project_zip("p.zip", b.getvalue())["flows"][0]
    assert "PandaTest-fake-key-4471" not in json.dumps(flow)
    assert "PandaTest-fake-key-4471" not in json.dumps(dispatch.scan_any(flow["filename"], flow["content"]))


def test_saved_application_and_assessment_hold_no_secret():
    c = TestClient(main.app)
    r = c.post("/data/applications", headers=H, json={"id": "a1", "name": "Panda Test", "flows": [
        {"filename": "mcp.json", "content": MCP}, {"filename": "bot.bot", "content": dispatch.wrap_text("bot.bot", BOT)}]})
    assert r.status_code == 200
    raw = dispatch.scan_any("flow.json", FLOW)
    raw["steps"] = [{"json": {"inputs": {"headers": {"Authorization": "Bearer PandaTest-fake-token-7781"}}}}]   # an older result
    assert c.post("/data/assessments", headers=H, json={"id": "s1", "response": {"results": [raw]}}).status_code == 200
    with open(db.path(), "rb") as f:
        assert not any(s.encode() in f.read() for s in SECRETS)
    saved = store.list_applications()[0]["flows"][0]["content"]
    assert findings("mcp.json", saved) == findings("mcp.json", MCP)      # a rescan of the saved file still reports the token


def test_data_saved_before_masking_is_masked_once_at_start_up():
    db.conn()
    with db.tx() as c:
        c.execute("INSERT INTO applications(id, name, description, working_dir, created_at, updated_at, updated_by, flows_json) "
                  "VALUES ('old','Old','','','2026-01-01','2026-01-01','x',?)", (json.dumps([{"filename": "mcp.json", "content": MCP}]),))
    assert store.mask_saved_secrets() == 1
    assert store.mask_saved_secrets() == 0                           # recorded: not repeated at the next start
    db.close_all()
    with open(db.path(), "rb") as f:
        assert b"PANDATESTPANDATEST" not in f.read()
