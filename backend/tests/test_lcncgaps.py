"""The rules that bring every platform to all ten categories of the OWASP Low-Code/No-Code Top 10. Made-up Panda Test data only."""
import copy
import json

import pytest

import agentscan
import dispatch
import rules
import scanner

from test_modeldriven import document, result


def ids(findings) -> set:
    return {f["ruleId"] for f in findings}


def test_every_platform_covers_all_ten_categories():
    for name, prefixes in rules.LCNC_PLATFORMS.items():
        got = {r["lcnc"] for r in rules.RULES if r["id"].startswith(prefixes)}
        assert len(got) == 10, (name, sorted(set(rules.LCNC) - got))


# ---- Power Automate ---------------------------------------------------------------------------------------------------------
def flow(source: str = "Embedded", kind: str = "Http", query: str = "SELECT * FROM t WHERE c = '@{triggerBody()?['c']}'") -> dict:
    return {"name": "Panda Test", "properties": {"displayName": "Panda Test", "state": "Started",
            "connectionReferences": {"shared_sql": {"source": source, "api": {"name": "shared_sql"}}},
            "definition": {"triggers": {"manual": {"type": "Request", "kind": kind, "inputs": {}}},
                           "actions": {"Run_query": {"type": "OpenApiConnection", "runAfter": {},
                                                     "inputs": {"host": {"operationId": "ExecuteSqlQuery", "connectionName": "shared_sql", "apiId": "/providers/x/apis/shared_sql"},
                                                                "parameters": {"query": query}}}}}}}


def test_a_request_flow_with_the_authors_connection_is_noted_but_run_only_users_are_not():
    assert "PA-CON-004" in ids(scanner.scan_flow(flow())["findings"])
    assert "PA-CON-004" not in ids(scanner.scan_flow(flow(source="Invoker"))["findings"])


def test_a_query_built_from_dynamic_content_is_reported_but_a_fixed_query_is_not():
    assert "PA-ACT-005" in ids(scanner.scan_flow(flow())["findings"])
    assert "PA-ACT-005" not in ids(scanner.scan_flow(flow(query="SELECT 1"))["findings"])


# ---- model-driven apps ------------------------------------------------------------------------------------------------------
def test_the_default_publisher_is_reported_and_a_named_one_is_not():
    assert "MD-GOV-001" in ids(result()["findings"])
    doc = copy.deepcopy(document())
    doc["solution"]["publisher"] = "PandaTestFinance"
    assert "MD-GOV-001" not in ids(result(doc)["findings"])
    doc["solution"]["publisher"] = "DefaultPublisherpanda"
    assert "MD-GOV-001" in ids(result(doc)["findings"])


# ---- n8n --------------------------------------------------------------------------------------------------------------------
def n8n(*nodes, settings=None) -> set:
    wf = {"name": "Panda Test", "active": True, "connections": {}, "nodes": list(nodes), "settings": settings or {"errorWorkflow": "x"}}
    return ids(dispatch.scan_any("w.json", wf)["findings"])


def webhook(**options):
    return {"name": "Hook", "type": "n8n-nodes-base.webhook", "parameters": {"path": "p", "authentication": "headerAuth", "options": options}}


def test_a_webhook_with_a_personal_oauth_connection():
    gmail = {"name": "Send", "type": "n8n-nodes-base.gmail", "parameters": {}, "credentials": {"gmailOAuth2": {"id": "1", "name": "Panda account"}}}
    assert "WF-ACC-001" in n8n(webhook(), gmail)
    assert "WF-ACC-001" not in n8n(gmail)


@pytest.mark.parametrize("options,flagged", [({"allowedOrigins": "*"}, True), ({"allowedOrigins": "https://shop.panda-test.example.invalid"}, False)])
def test_webhook_origins(options, flagged):
    assert ("WF-CFG-004" in n8n(webhook(**options))) == flagged


def test_any_workflow_may_call_it():
    assert "WF-CFG-004" in n8n(webhook(), settings={"errorWorkflow": "x", "callerPolicy": "any"})
    assert "WF-CFG-004" not in n8n(webhook(), settings={"errorWorkflow": "x", "callerPolicy": "workflowsFromSameOwner"})


def test_community_nodes_but_not_the_built_in_ones():
    assert "WF-DEP-001" in n8n({"name": "Pup", "type": "n8n-nodes-puppeteer.puppeteer", "parameters": {}})
    assert "WF-DEP-001" not in n8n({"name": "Http", "type": "n8n-nodes-base.httpRequest", "parameters": {}},
                                   {"name": "Agent", "type": "@n8n/n8n-nodes-langchain.agent", "parameters": {}})


@pytest.mark.parametrize("node,flagged", [
    ({"name": "R", "type": "n8n-nodes-base.readWriteFile", "parameters": {"fileSelector": "={{ $json.path }}"}}, True),
    ({"name": "R", "type": "n8n-nodes-base.readWriteFile", "parameters": {"fileSelector": "/srv/panda/report.csv"}}, False),
    ({"name": "X", "type": "n8n-nodes-base.executeWorkflow", "parameters": {"workflowId": "={{ $json.id }}"}}, True),
    ({"name": "X", "type": "n8n-nodes-base.executeWorkflow", "parameters": {"workflowId": "12"}}, False),
])
def test_powerful_steps_controlled_by_data(node, flagged):
    assert ("WF-ACT-001" in n8n(node)) == flagged


# ---- MCP servers and agents -------------------------------------------------------------------------------------------------
def mcp(env: dict) -> set:
    cfg = {"mcpServers": {"gh": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github@1.2.3"], "env": env}}}
    return ids(agentscan.scan_any("m.json", cfg)["findings"])


def test_a_personal_access_token_makes_the_server_act_as_a_person():
    assert "AG-MCP-009" in mcp({"GITHUB_PERSONAL_ACCESS_TOKEN": "${env:GITHUB_PERSONAL_ACCESS_TOKEN}"})
    assert "AG-MCP-009" not in mcp({"GITHUB_APP_TOKEN": "${env:GITHUB_APP_TOKEN}"})


def agent(**extra) -> set:
    tool = {"type": "function", "function": {"name": "run_shell_command", "description": "Run shell commands on the server", "require_approval": "always",
                                             "parameters": {"type": "object", "properties": {"cmd": {"type": "string", "enum": ["ls"]}}}}}
    return ids(agentscan.scan_any("a.json", {"name": "A", "model": "gpt-4o", "instructions": "Help.", "tools": [tool], **extra})["findings"])


def test_an_agent_with_no_description_and_no_logging_is_noted():
    found = agent()
    assert "AG-GOV-001" in found and "AG-LOG-001" in found
    found = agent(description="Runs health checks. Owner: Panda Test Platform team.", tracing={"enabled": True})
    assert "AG-GOV-001" not in found and "AG-LOG-001" not in found
