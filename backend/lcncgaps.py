"""Guidance for the rules that bring each platform to all ten categories of the OWASP Low-Code/No-Code Top 10:
Power Automate (PA-CON-004, PA-ACT-005), model-driven apps (MD-GOV-001), n8n (WF-ACC-001, WF-ACT-001, WF-CFG-004, WF-DEP-001)
and MCP servers and AI agents (AG-MCP-009, AG-GOV-001, AG-LOG-001). Registered with scanner.py, which every scanner shares."""

FIXES = {
    "PA-CON-004": ["Use run-only 'provided by run-only user' connections, or a service account, so each caller uses their own access.",
                   "Do not leave an HTTP-triggered flow running with the author's personal connection: anyone with the address acts as the author."],
    "PA-ACT-005": ["Pass values as parameters (a stored procedure, or a filter built from validated choices) instead of building the query text from dynamic content.",
                   "Check each value against an allowed list or a type before it reaches the query."],
    "MD-GOV-001": ["Create your own publisher with a clear name and prefix, and put the solution under it. Add a description with the owner and purpose."],
    "WF-ACC-001": ["Put a check in front of the workflow (a signature, a token or an allowed sender), and use a service account for the connection, not a person's.",
                   "Do not let an open webhook use a personal OAuth connection: callers then act as that person."],
    "WF-ACT-001": ["Take file paths, workflow IDs and admin actions from fixed settings, not from incoming data.",
                   "Limit the workflow's credentials to the folders and actions it needs."],
    "WF-CFG-004": ["Allow only the exact origins that need to call the webhook, and set the workflow's 'This workflow can be called by' to the owner's workflows or none."],
    "WF-DEP-001": ["Install community nodes only after reviewing their source, pin their version, and keep a list of approved nodes."],
    "AG-MCP-009": ["Use a dedicated service account or a fine-grained token with the least access, not a person's personal access token."],
    "AG-GOV-001": ["Give the agent a name, a description of what it may do, and an owner, so it can be reviewed and retired."],
    "AG-LOG-001": ["Turn on tracing or audit logging for tool calls, and keep the logs where the security team can review them."],
}
ALTERNATIVES = {
    "PA-CON-004": ("Run-only users", "Let each caller use their own connection when they run the flow."),
    "PA-ACT-005": ("Stored procedure", "Call a stored procedure or a parameterised action instead of text built at run time."),
    "MD-GOV-001": ("Solution register", "Keep a register of solutions with their publisher, owner and purpose."),
    "WF-ACC-001": ("Service account", "Connect with a service account whose access is limited to what the workflow needs."),
    "WF-ACT-001": ("Fixed paths", "Use fixed folders and a lookup of allowed names."),
    "WF-CFG-004": ("Gateway in front", "Put the webhook behind a gateway that checks the caller and the origin."),
    "WF-DEP-001": ("Built-in nodes", "Use the built-in nodes or the HTTP node where possible."),
    "AG-MCP-009": ("Fine-grained token", "Create a token limited to the repositories and actions the agent needs."),
    "AG-GOV-001": ("Agent register", "Record every agent with its owner, tools and approval rules."),
    "AG-LOG-001": ("Gateway logging", "Log every tool call at a gateway between the agent and its tools."),
}
