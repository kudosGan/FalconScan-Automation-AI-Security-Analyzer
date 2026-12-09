/** Falcon Scan Academy, the tutorial website (its own repository: github.com/kudosGan/falcon-scan-academy). */
export const TUTORIAL_URL = "https://kudosgan.github.io/falcon-scan-academy/";

export const BRAND = {
  name: "Falcon Scan",
  tagline: "Automation & AI Security Analyzer",
  statement: "Scan before you release. Understand the risk. Fix what matters.",
  /** What it checks, for the Welcome tab and the About box. Keep in step with the feature list in data/platforms.ts. */
  scope: "Static security analysis of Power Automate flows and model-driven solutions, UiPath and other RPA files, n8n and Make workflows, MCP server configurations "
    + "and AI agent definitions, and of web application code, API description files (OpenAPI and Swagger), cloud setup files (Terraform, Bicep and Kubernetes) "
    + "and the libraries a project uses. Uploaded files are never executed and no run data is read. Running websites can also be checked with read-only requests. "
    + "Libraries are looked up in an outside database only if you tick the box.",
};
