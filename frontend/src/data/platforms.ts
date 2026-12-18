export type PlatformStatus = "active" | "limited" | "planned";

export type Platform = {
  id: string;
  name: string;
  phase: number;
  status: PlatformStatus;
  covers: string[];
};

// Power Automate cloud flows and AI agent / MCP configuration files are working. Everything marked planned is a roadmap entry.
export const PLATFORMS: Platform[] = [
  { id: "power-platform", name: "Microsoft Power Platform", phase: 1, status: "active",
    covers: ["Power Automate cloud flows (active)", "Model-driven apps in solutions: security roles, tables and columns, web resources, plug-in registration, environment variables (active)", "Power Automate desktop flows", "Canvas apps", "Connectors", "Environment configurations"] },
  { id: "uipath", name: "UiPath", phase: 2, status: "active",
    covers: ["Studio workflows, .xaml (active)", "project.json: dependencies, logging, framework (active)", "Credential-handling patterns (active)",
      "Activities: HTTP, code, SQL, logging (active)", "Packages, .nupkg (active)", "Orchestrator assets and robot configuration (planned)"] },
  { id: "other-rpa", name: "Other RPA platforms", phase: 3, status: "active",
    covers: ["Automation Anywhere .bot (JSON) and Blue Prism .bpprocess / .bprelease (XML): OWASP Low-Code/No-Code Top 10, all 10 categories (active)",
      "Named accounts, powerful actions, risky destinations, certificate checks off, ignored errors, variables in queries, code downloaded at run time (active)",
      "Tried on made-up files only; checking real export samples is still to do (planned)"] },
  { id: "workflow-automation", name: "n8n and Make", phase: 5, status: "active",
    covers: ["n8n workflow JSON (active)", "Make scenario blueprints (active)", "Open webhooks, hard-coded secrets, plain HTTP, disabled TLS checks (active)",
      "Shell and code steps, SQL built from data, AI services, ignored errors, pinned test data (active)", "Zapier, Workato and ServiceNow Flow Designer (planned)"] },
  { id: "web-apps", name: "Web applications", phase: 6, status: "limited",
    covers: ["HTML, CSS, JavaScript, TypeScript, React and Next.js source: pattern and settings checks (limited)", "API, SQL injection and possible backdoor patterns in JavaScript, TypeScript and C#/.NET (limited)", "Supply chain: package settings and build pipeline files (limited)", "Known vulnerable libraries (npm, NuGet, Python, Java, Go, Ruby, PHP and Rust) through OSV.dev, only when chosen, with flaws on CISA's known-exploited list marked (limited)", "Software parts list (SBOM) of the libraries found, as a CycloneDX file (limited)", "API description files, OpenAPI and Swagger: sign-in, keys in addresses and plain HTTP (limited)", "Cloud setup files, Terraform, Bicep and Kubernetes: public access, encryption, permissions and container settings (limited)", "Running sites in development, test and production: read-only checks (limited)",
      "Before release, after release and repeat scans (active)", "Three safe penetration probes on approved Development and Test sites, run by hand (limited)", "Signed-in runs with test accounts and a two-account permission test (limited)", "Full data-flow tracing, other server languages, other package systems, single sign-on and multi-factor automation, and deeper attack testing (planned)"] },
  { id: "ai-agents", name: "AI and agentic automation", phase: 4, status: "active",
    covers: ["MCP server configurations (active)", "Agent definition files: tools, permissions, tool calling (active)",
      "Prompt-injection and data-exposure paths, heuristic (active)", "Sensitive data in prompts and config (active)",
      "Agent-to-agent delegation (active)", "Copilot Studio exports (planned)", "Runtime and live testing (planned)"] },
];
