"""Registry of automation platforms Falcon Scan can assess.

Power Automate (scanner.scan_flow) and AI agent / MCP configuration files (agentscan.scan_agent) are implemented. Planned platforms are listed
so the UI and API can describe the roadmap; they have no adapter and no scanning.

A future adapter converts platform-specific input into the common model the
analysis engine consumes, then returns the standard findings shape that
`scanner.scan_flow` already produces.
"""

PLATFORMS = [
    {"id": "power-platform", "name": "Microsoft Power Platform", "phase": 1, "status": "active",
     "adapter": "scanner.scan_flow",
     "scope": "Cloud flows, and model-driven solution components (modeldriven.scan_dataverse): security roles, apps, tables and columns, web resources, plug-in registration, environment variables. Canvas apps, compiled plug-in code and classic workflows are not analysed."},
    {"id": "uipath", "name": "UiPath", "phase": 2, "status": "active", "adapter": "rpascan.scan_rpa",
     "scope": "project.json and .xaml workflows (credentials, HTTP, code, SQL, logging, dependencies). Orchestrator and robot settings are planned."},
    {"id": "other-rpa", "name": "Other RPA platforms", "phase": 3, "status": "limited", "adapter": "rpascan.scan_rpa",
     "scope": "Automation Anywhere (.bot, .atmx) and Blue Prism (.bprelease, .bpobject, .bpprocess): basic schema-free checks only, not verified against real exports."},
    {"id": "workflow-automation", "name": "n8n and Make", "phase": 5, "status": "active", "adapter": "workflowscan.scan_workflow",
     "scope": "n8n workflow JSON and Make scenario blueprints: open webhooks, hard-coded secrets, plain HTTP, disabled TLS checks, shell and code steps, SQL built from data, AI services, ignored errors, pinned test data."},
    {"id": "web-apps", "name": "Web applications", "phase": 6, "status": "limited", "adapter": "webscan.scan_web",
     "scope": "Source code (HTML, CSS, JavaScript, TypeScript, React, Next.js) plus API description files (OpenAPI, Swagger) and cloud setup files (Terraform, Bicep, Kubernetes) with pattern and settings checks, and read-only checks of a running site (encryption, headers, cookies, cross-origin access, exposed files, secrets and source maps). No data-flow tracing, library vulnerability checks, signed-in testing or attack testing."},
    {"id": "ai-agents", "name": "AI and agentic automation", "phase": 4, "status": "active", "adapter": "agentscan.scan_agent",
     "scope": "MCP server configurations and agent definition JSON (heuristic static checks). Copilot Studio exports and runtime testing are planned."},
]
