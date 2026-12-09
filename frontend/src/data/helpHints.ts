/** "Help Hint": what to give Falcon Scan for each kind of application, and how to get it.
 *  Menu names in other products change between versions. What Falcon Scan reads must match the backend scanners (docs/guide.md). */

export type HelpHint = {
  id: string;
  name: string;
  /** The file or files to give Falcon Scan. */
  need: string;
  /** The project type to choose in the New Application wizard. */
  wizardType: string;
  steps: string[];
  /** What must be in the file, or it will not be checked. */
  include?: { what: string; where: string }[];
  checks: string[];
  notChecked: string[];
  tips?: string[];
  /** The chapter of the tutorial website that teaches this, once it is written. */
  lesson?: string;
};

export const HELP_HINTS: HelpHint[] = [
  {
    id: "model-driven", name: "Model-driven app", wizardType: "Model-driven app (solution .zip)", lesson: "model-driven-apps",
    need: "The Power Platform solution that holds the app, exported as a .zip file. Keep it zipped. You do not need the source code separately.",
    steps: [
      "Go to make.powerapps.com and select the development environment where the app was built.",
      "Open Solutions. Open the solution that holds the app, or choose New solution and give it a name and publisher.",
      "Use Add existing to add anything in the table below that is missing.",
      "Choose Publish all customizations, if shown.",
      "Choose Export solution. Select Unmanaged for a development review, or Managed to check the package you will deploy.",
      "When it is ready, choose Download.",
    ],
    include: [
      { what: "The app", where: "Add existing ▸ App ▸ Model-driven app" },
      { what: "Its tables, with their columns", where: "Add existing ▸ Table (include the columns or all table objects)" },
      { what: "Security roles", where: "Add existing ▸ Security ▸ Security role" },
      { what: "JavaScript and HTML files", where: "Add existing ▸ More ▸ Web resource" },
      { what: "Cloud flows", where: "Add existing ▸ Automation ▸ Cloud flow" },
      { what: "Environment variables", where: "Add existing ▸ More ▸ Environment variable" },
      { what: "Plug-ins, if used: the assembly and its steps", where: "Add existing ▸ More" },
    ],
    checks: [
      "Security roles: acting as another user, administration privileges, organisation-wide changes, bulk delete",
      "Apps and tables: no security role for an app, sensitive-looking columns without column security, columns that seem to hold passwords, auditing off",
      "JavaScript and HTML web resources: typed secrets, plain HTTP, eval, unsafe HTML, browser storage of secrets, deprecated code, outside services, old jQuery",
      "Plug-in registration and environment variables: no sandbox, running as a chosen user, typed secrets, saved current values",
      "Cloud flows in the solution, each scanned separately",
    ],
    notChecked: [
      "Canvas apps, PCF custom components, compiled plug-in code, classic workflows, business rules and business process flows",
      "Who is assigned to a role, environment settings, and data loss prevention policies set in the admin center",
      "Anything that was not added to the solution",
    ],
    tips: [
      "Adding only the app does not bring everything with it. Check security roles and web resources in particular.",
      "A single .js file cannot be uploaded by itself. It has to be inside the solution .zip.",
      "If you cannot export, ask your Power Platform administrator or the developer. A managed copy installed in test or production generally cannot be exported again; get it from development.",
      "An unmanaged export gets a Low \"Solution is unmanaged\" finding. That is normal in development.",
    ],
  },
  {
    id: "flows", name: "Power Automate cloud flows", wizardType: "Power Automate cloud flows", lesson: "power-automate",
    need: "A solution .zip or a flow package .zip, or the flow definition as a .json file.",
    steps: [
      "Best: in make.powerapps.com open Solutions, put the flows in a solution (Add existing ▸ Automation ▸ Cloud flow), then export the solution and download the .zip.",
      "A flow's Export ▸ Package (.zip) download also works: upload the .zip as it is. If Falcon Scan says nothing could be read, nothing was scanned.",
    ],
    checks: ["Triggers and actions, hard-coded secrets, HTTP use, connectors, data sent to outside and AI services, and connector (DLP) policy when you supply one on the command line or API"],
    notChecked: ["Run history, who owns or shares the flow, what each connection is allowed to do, and desktop flows"],
  },
  {
    id: "uipath", name: "UiPath", wizardType: "UiPath", lesson: "rpa",
    need: "The project folder (project.json and the .xaml workflows), or a published .nupkg package.",
    steps: [
      "Get the project folder from the developer or from source control. In the wizard, use the folder button next to Working Directory and choose that folder.",
      "Or, in UiPath Studio, publish the project to a local folder and upload the .nupkg file it creates.",
    ],
    checks: ["Typed credentials, plain HTTP, shell commands and code steps, SQL built from text, secrets in log messages, unpinned dependencies and legacy projects"],
    notChecked: ["Orchestrator assets and queues, robot settings and Config.xlsx"],
  },
  {
    id: "other-rpa", name: "Automation Anywhere and Blue Prism", wizardType: "Automation Anywhere, or Blue Prism", lesson: "rpa",
    need: "Automation Anywhere: .bot or .atmx files. Blue Prism: .bprelease, .bpobject or .bpprocess files.",
    steps: [
      "Ask the developer for the exported bot files, or the Blue Prism release, object or process export.",
      "If you receive a .zip that holds these files, you can upload it as it is.",
    ],
    checks: ["Basic checks only: credential-looking values, connection-string passwords, plain HTTP and shell commands (plus Blue Prism code stages)"],
    notChecked: ["Product-specific rules. These checks have not been verified on real exports, so treat results as a first pass."],
  },
  {
    id: "n8n", name: "n8n", wizardType: "n8n workflow", lesson: "n8n-and-make",
    need: "The workflow exported as a .json file.",
    steps: ["Open the workflow in n8n.", "Open the workflow menu (⋯) and choose Download.", "Upload the .json file."],
    checks: ["Open webhooks, typed secrets, plain HTTP, disabled TLS checks, shell and code steps, SQL built from data, AI services, ignored errors and pinned test data"],
    notChecked: ["Saved credentials, server settings and execution history"],
    tips: ["Pinned test data is saved inside the export and may hold real records. Check this before you share the file."],
  },
  {
    id: "make", name: "Make", wizardType: "Make scenario blueprint", lesson: "n8n-and-make",
    need: "The scenario blueprint as a .json file.",
    steps: ["Open the scenario in Make.", "Open the scenario menu (⋯) and choose Export blueprint.", "Upload the .json file."],
    checks: ["Webhooks, typed secrets, plain HTTP, disabled TLS checks, shell and code modules, SQL built from data, AI services and ignored errors, including router branches"],
    notChecked: ["Saved connections, team permissions and run history"],
  },
  {
    id: "mcp", name: "MCP server configuration", wizardType: "MCP server configuration", lesson: "mcp-and-ai-agents",
    need: "The MCP configuration .json file of your AI client or editor.",
    steps: [
      "Find the file that lists the MCP servers, such as mcp.json, claude_desktop_config.json or .vscode/mcp.json.",
      "Upload that file. If your computer hides it, copy it to another folder first.",
    ],
    checks: ["Typed secrets, remote servers without HTTPS or a credential, unpinned packages, shell launchers, broad file access, privileged containers and auto-approved tools"],
    notChecked: ["What the servers actually do when they run. Nothing is started or contacted."],
  },
  {
    id: "agent", name: "AI agent definition", wizardType: "AI agent definition", lesson: "mcp-and-ai-agents",
    need: "A .json file with the agent's instructions, plus its tools and/or model (OpenAI or Azure style).",
    steps: ["Ask the developer for the agent definition, or save it from the code or the platform as .json.", "Upload the .json file. YAML and Markdown files are not read."],
    checks: ["Typed secrets, code-execution tools, tools without approval, open-ended tool input, prompt-injection and data-leak paths, wide permissions and model endpoints"],
    notChecked: ["Copilot Studio exports, other agent formats and live prompt testing. The path checks are judgements based on tool names and descriptions."],
  },
  {
    id: "web-app", name: "Web application", wizardType: "Web, Node or C#/.NET application (code and site address)", lesson: "web-applications",
    need: "The project's source code as a .zip, the address of the running site, or both.",
    steps: [
      "Zip the project folder. Include package.json or the .csproj, the lock file and the .github folder if you have them. You do not need node_modules or build output; they are skipped.",
      "Choose Scan ▸ Web application scan…",
      "Add the .zip, and the Development, Test and Production addresses you want checked.",
      "Confirm that you own the sites or have permission to test them.",
      "Choose Before release, After release or Routine check, and whether to repeat the scan.",
      "To check newer code, run the dialog again, choose the same application under Add to, and add the new .zip.",
    ],
    checks: [
      "Code: typed secrets, secret-looking public variables, unsafe HTML and code from text, tokens in browser storage, risky messages between windows.",
      "React and Next.js: raw HTML rendering, script links, routes that change data with no visible permission check, weak settings.",
      "API use (JavaScript, TypeScript, C#): keys in web addresses, weak sign-in token checks, actions with no visible sign-in check, server calls to addresses the caller chooses.",
      "SQL injection patterns: queries built from request input or by joining text, and dynamic SQL in .sql files.",
      "Possible backdoors for a person to review: fixed passwords and bypass switches, request input run as commands, disguised code, suspicious outside connections and install steps.",
      "Supply chain: packages from outside the registry, versions that are not fixed, unencrypted package sources, missing lock files.",
      "Known vulnerable libraries, only if you tick the box: package names and versions (npm, NuGet, Python, Java, Go, Ruby, PHP and Rust) are looked up in OSV.dev, an outside service. Code is not sent.",
      "Build pipelines (GitHub Actions, Azure Pipelines, GitLab CI, Dockerfile): outside actions that can change, untrusted text or code run with secrets, downloaded scripts, write-everything permission. Some of these apply to GitHub Actions only.",
      "Running site: HTTPS and certificate, security headers, cookie settings, cross-origin access, secrets and source maps sent to the browser, public .env and Git files.",
    ],
    notChecked: [
      "Following user input through functions or other files. Known vulnerabilities in libraries, unless you tick the library check.",
      "Server code in other languages such as Python, PHP or Java; those files are listed as not scanned.",
      "Pages behind sign-in, other pages of the site, and attack testing such as injection.",
      "Server settings that cannot be seen from outside.",
    ],
    tips: [
      "These are pattern and settings checks. No findings does not mean the application is secure or has no backdoor.",
      "For a client assessment, start with Questionnaire ▸ Send to client, and upload the answers before scanning.",
      "To send safe test input to an approved Development or Test site, use Scan ▸ Safe penetration check. It can sign in with test accounts and compare what two users can open. An administrator has to switch it on.",
      "A site on your own computer or a private network needs FALCON_WEB_PRIVATE_HOSTS set on the server, for example localhost:3000.",
      "Repeat scans visit the sites again but reuse the code you uploaded.",
    ],
  },
];

export const BEFORE_YOU_UPLOAD = [
  "Scan only applications you are allowed to review.",
  "Exports can hold internal addresses, saved settings and secrets typed into scripts. Keep them private. Falcon Scan hides the secrets it detects in results and reports, but it keeps the uploaded file, and it cannot detect every secret.",
  "If a real secret is found, change it. Removing it from the file does not make the old value safe.",
  "Falcon Scan reads files only; it does not run the application. A clean result does not prove that it is safe.",
];
