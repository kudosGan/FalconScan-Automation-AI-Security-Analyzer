# Falcon Scan guide

How to run, use and deploy Falcon Scan, and what each scanner does and does not check. For an overview, see the [README](../README.md).

Adapters for new platforms should convert their input into the findings shape produced by `scanner.scan_flow`, so analysis, risk scoring and
reporting stay shared. The platform list is in `backend/platforms.py` (`GET /platforms`) and in the Platforms tab of the workbench.

## Power Automate (live connection)

Connect → Authenticate → Select Environment → List Flows → Retrieve Definition → Display JSON

## One-time Entra setup
1. Entra admin center → App registrations → New (single tenant). Authentication → enable **Allow public client flows**.
2. API permissions (delegated): "PowerApps Service" (User) and "Flow Service" (User); grant consent.
   Names vary by tenant; search for those two APIs.
3. Copy `backend/.env.example` to `backend/.env` and fill in TENANT_ID / CLIENT_ID.

## Run
    cd backend && python -m venv .venv && .venv\Scripts\activate
    pip install -r requirements.txt && uvicorn main:app --reload
    cd frontend && npm install && npm run dev      # http://localhost:5173

"Admin scope" lists every flow in the environment and needs Power Platform admin rights.
Only definitions/metadata are read — never run history or payloads.

## Release gate, fixes and solution import

Scan before an automation goes to production. From `backend/`:

    python falconscan.py flows/ MySolution.zip --policy gate.json --format sarif --output falcon.sarif
    python falconscan.py flows/ --fail-on Medium --fix-dir fixed/

Exit code `0` = gate passed, `1` = gate failed (blocking findings), `2` = bad input. Formats: `text`, `json`, `sarif` (SARIF 2.1.0).
`--fix-dir` writes corrected copies of flows that have a safe automatic fix.

`gate.json` (every key is optional):

    {"failOn": "High",
     "disabled": ["PA-TRG-002"],
     "severity": {"PA-GOV-003": "Medium"},
     "dlp": {"business": ["office365"], "nonBusiness": ["twitter"], "blocked": ["dropbox"], "defaultGroup": "nonBusiness"},
     "waivers": [{"ruleId": "PA-ACT-002", "flow": "Nightly export", "location": "action:Call_partner",
                  "reason": "Approved partner API", "owner": "j.doe", "expires": "2027-03-31"}]}

A waiver needs a `ruleId`, a `reason` and an `expires` date; expired or incomplete waivers do not apply.
The `dlp` block turns on two extra rules (PA-DLP-001 blocked connector, PA-DLP-002 business and non-business connectors mixed).

Automatic fixes are limited to changes that are safe and mechanical: `http://` to `https://`, secure inputs/outputs on HTTP actions,
and a Terminate that reports Succeeded on an error path. Secrets, authentication, trigger access and recipients need a human decision,
so they are listed as "not changed" with the reason. A fixed copy is a file for review; nothing is changed in any environment.

A single flow's **Export > Package (.zip)** download works the same way: the flows under `Microsoft.Flow/flows/` are read. This follows the
usual package layout and is tested on made-up packages, **not yet on a real export**.

If nothing in a `.zip` can be read, or a file type is not supported, Falcon Scan shows a warning that it was **not scanned**. On the command
line, a named `.zip` with nothing readable ends with exit code 2.

When you scan a **folder** (command line or scheduled folder scan), a `.zip` or `.nupkg` that is damaged or has nothing readable **fails the
gate** (exit code 1), even if the other files are clean. The report and the saved assessment list it as **NOT scanned**. A waiver cannot
cover it: fix or remove the file, then scan again. With `--fail-on none` (report only) it is listed but does not fail the run. This applies to
every archive in the folder, including one that was never meant to be scanned. It does not cover a `.zip` that was only partly read, or an
unreadable single file such as a damaged `.json`.

API: `POST /solution/extract` (solution or flow package .zip as base64), `POST /fix`, `POST /gate`. In the workbench, drop a solution `.zip` into any file
dropzone, right-click a flow for **Generate fixed copy**, and use **Scan > Release gate check**.

## New scan, SA&A report and POA&M

In the workbench: **New scan** (toolbar, or Edit > New scan) clears the current results, findings and console so you can scan again; saved
assessments stay under My Assessments. Edit > Delete this assessment / Delete all assessments remove saved ones (with a confirmation).
**SA&A report** (toolbar, or File > SA&A Assessment Report) builds a Security Assessment Report from the selected assessment and your triage
statuses and comments: executive summary, scope and limits, flow inventory, results by severity/status and category, data exposure, detailed
findings with remediation, accepted-risk register, POA&M and sign-off block. Open it and use Print > Save as PDF, or download the .html.
**File > Export POA&M (CSV)** lists the open findings with blank owner, resources, milestones and completion-date columns.
The report can show related controls for each finding; see [Control mapping](#control-mapping).

### Saving the SA&A report as a PDF (to email)

**SA&A report > Download PDF** saves a real `.pdf` you can attach to an email. The backend makes it with the Microsoft Edge or
Google Chrome already installed on the machine that runs it (Edge ships with Windows), so no extra Python package is needed.
Set `FALCON_BROWSER` to a browser's full path to choose one. If none is found, the app opens the report instead and you use
Print > Save as PDF. The `.html` download is also self-contained (the logo is embedded), so it can be emailed as a file too.

## Model-driven apps (Power Platform solutions)

Export the solution from Power Apps (**Solutions > Export**, managed or unmanaged) and drop the `.zip` into any file dropzone, or run
`python falconscan.py MySolution.zip`. In the New Application Wizard choose **Model-driven app (solution .zip)**. The cloud flows in the solution
are scanned one by one as before, and everything else appears as one more item, **<solution name> - model-driven**.

Include in the solution what you want checked: the app, its tables with their columns, the security roles, web resources, plug-in assemblies and
steps, and environment variables. **A role, table or column that was not added to the solution is not in the export and is not checked.**

| Area | What is checked | Rules |
|---|---|---|
| Security roles | Acting as another user; administration privileges (roles, plug-ins, web resources, organisation settings); organisation-wide Delete, Write, Assign or Share; bulk delete and audit-history deletion | `MD-ROLE-001` to `004` |
| Apps | No security role named for the app | `MD-APP-001` |
| Tables and columns | Sensitive-looking columns without column security; columns that appear to store passwords or keys; auditing off on custom tables | `MD-DATA-001`, `002`, `MD-AUD-001` |
| Scripts and pages (web resources) | Hard-coded secrets, plain HTTP, `eval`, unescaped HTML, secrets in browser storage, unsupported or deprecated client code, `postMessage` to `*`, calls to outside services, jQuery older than 3.5.0 | `MD-SEC-001`, `MD-NET-001`, `MD-WEB-001` to `007` |
| Plug-ins | Not sandboxed; steps running as a chosen user; secrets in step configuration; a reminder to review custom assemblies | `MD-PLG-001` to `003` |
| Environment variables and packaging | Typed secrets, current values shipped in the solution, hard-coded environment addresses, unmanaged package | `MD-SEC-001`, `MD-CFG-001`, `MD-ALM-001` |

Limits:

- **Not yet tested on a real export.** The file layout follows the documented solution format and is tested on a made-up solution
  (`samples/Panda Test Model-driven App - risky.zip`; its credentials are fake). Compare the first results for your own solution with what you know is in it.
- Canvas apps (`.msapp`), compiled plug-in code (`.dll`), classic workflows, business rules and business process flows are listed but not analysed.
- Column and role checks read names and privileges. They cannot tell what a column really holds, or who is assigned to a role.
- Environment settings are not in a solution: auditing for the environment, data loss prevention policy, sharing, teams and business units.
- Script checks are text patterns, not a full JavaScript analysis. Files named as a common third-party library (such as `jquery.js` or `moment.min.js`) are checked only for secrets, addresses and an old jQuery version.
  This does not replace Microsoft's Solution Checker.
- Web resources over 2 MB each, or past 5 MB in total, are skipped and listed.
- There are no automatic fixes for model-driven findings.

## Control mapping

Every built-in rule lists related controls in **NIST SP 800-53 Rev. 5**, **ISO/IEC 27001:2022 Annex A**, the **SOC 2 Trust Services Criteria**,
**CIS Controls v8**, **PCI DSS v4.0.1**, the **HIPAA Security Rule** and **ITSG-33 Annex 3A** (the Canadian Centre for Cyber
Security's control catalogue). These are indicative: they are not a PCI DSS, HIPAA or ITSG-33 assessment, and your assessor must confirm them.
ITSG-33 numbers its controls like NIST 800-53, so the ITSG-33 list follows the NIST one, except that NIST's supply chain control SR-3 appears
as SA-12 and AU-3(3), which ITSG-33 does not have, is left out. ITSG-33 is a risk management process: these numbers are evidence for some
technical controls of a profile such as PBMM, not an authorization.

Typed-in passwords, keys and tokens in uploaded files are replaced by a stand-in of the same shape (for example
`ghp_QQQQ…7777`) before the file or the scan result is saved, so Falcon Scan never stores the real value and later scans still
report it. Downloading an application's files gives the masked copy. Data saved by an older version is masked once when the server
starts, and the audit log records how many rows changed.

**The database file is encrypted** (SQLCipher, AES-256). The key is taken from `FALCON_DB_KEY` (64 hexadecimal characters) if set,
otherwise from a key file next to the database (`falconscan.db.key`, or `FALCON_DB_KEY_FILE`), made on the first start. On Windows the
key file opens only for the Windows account that made it, so copying the database and key to another account or computer does not
open it. A database from an older version is encrypted once at start-up (audit entry `data.encrypted`) and the plain file is
overwritten and deleted. With a missing or wrong key the program stops with a message; it never starts a new, empty database in its
place. **Keep a copy of the key apart from the backups**: `python dbcrypt.py show-key` (in `backend`) prints it. Without it a backup
cannot be read. `FALCON_DB_ENCRYPTION=off` keeps a plain file. BitLocker on the PC is still advised: it also covers the operating
system's temporary files and old disk blocks.

When ITSG-33 is ticked in the SA&A report, the report adds an **ITSG-33 coverage** table. Paste the control list of the profile you
assess against (for example PBMM from ITSG-33 Annex 4A) into **Controls in the profile**, and give it a name. Numbers such as
`AC-02 (05)` are read as `AC-2(5)`. The report then lists every control of the profile as **Open findings**, **Checked: no open
findings** or **Needs other evidence**. Left empty, the table shows the 17 control families instead. The profile list is remembered
in your browser. "Checked: no open findings" only means the related checks found nothing in the files scanned. They appear in the finding's details, in the Rule Library (choose a framework next to the search box), in the POA&M CSV, in
SARIF tags, and in the SA&A report, where you choose which frameworks to include (NIST is selected by default).

The mappings are **indicative**. Rules are grouped by the kind of weakness and each group is mapped once, in `backend/controls.py`. They have not
been reviewed by an assessor. A finding does not by itself mean a control has failed, and a control with no findings has not been shown to be met.
Many controls, such as policies, training and physical security, cannot be checked from an export at all. Confirm the mapping with your assessor,
and edit `controls.py` to match your organisation. Custom rules have no control mapping.

## AI agents and MCP servers

Drop an MCP configuration (`mcp.json`, desktop AI client or editor `mcpServers`, VS Code `servers`) or an agent definition file (instructions plus a `tools`
list and/or a model, OpenAI / Azure style) into any file dropzone, the command line (`python falconscan.py mcp.json agent.json`) or `POST /scan/upload`.
The same gate, waivers, SARIF output, SA&A report and "Generate fixed copy" work for these files. Samples: `samples/Panda Test MCP Server - risky.json`,
`samples/Panda Test AI Agent - risky.json`, `samples/Panda Test AI Agent - clean.json` (all credentials in them are fake).

18 rules (`AG-*`), each with CWE and OWASP LLM Top 10 (2025) references: secrets in config, remote MCP servers over HTTP or without a credential,
unpinned packages/images, shell or inline-code launchers, broad file access, privileged containers, disabled TLS checks, auto-approved tools,
code-execution tools, tools without approval, unconstrained tool input, prompt-injection and data-exfiltration paths, wildcard permissions,
third-party or plain-HTTP model endpoints, and agent-to-agent delegation.

Limits: configuration only (nothing is run or contacted). The path checks (`AG-AGT-004`, `AG-AGT-005`) are heuristics based on tool names and
descriptions: they flag combinations worth a decision, not proven exploits. Not covered yet: Copilot Studio exports, other agent frameworks' formats,
and runtime or live prompt testing. Secret values are hidden in results, reports and SARIF; automatic fixes cover only https URLs, disabled TLS
settings, auto-approval and `require_approval: never`.

## n8n and Make

**Active.** Drop an exported n8n workflow (`.json`) or a Make scenario blueprint (`.json`) into any file dropzone, the command line or the API; Falcon Scan recognises them by their structure. Thirteen `WF-*` rules cover webhooks open to anyone, hard-coded secrets (in node settings, headers and code steps), plain-HTTP addresses, disabled TLS checks, shell and code steps, SQL built from workflow data, data sent to AI services, ignored errors, pinned test data, a missing error workflow and inactive workflows. Secret values are hidden in results and reports. Checks use the fields the products document; a field missing from an export means the check does not fire, so a clean result is not proof of safety. Samples are in `samples/` (`Panda Test n8n - risky.json`, `Panda Test n8n - clean.json`, `Panda Test Make - risky.json`). Zapier, Workato and ServiceNow Flow Designer are planned.

## UiPath and other RPA platforms

**UiPath (active).** Drop `project.json`, `.xaml` workflows, or a `.nupkg` / `.zip` package into any file dropzone, the command line
(`python falconscan.py MyProject/ Package.nupkg`) or `POST /scan/upload`. Rules: `RPA-SEC-001` hard-coded credentials (variables, assignments,
activity properties, connection strings, code), `RPA-NET-001` plain-HTTP addresses, `RPA-CODE-001` shell commands, `RPA-CODE-002` embedded
code or PowerShell, `UIP-DB-001` SQL built by concatenation, `UIP-LOG-001` secret-looking variables in log messages, and for `project.json`:
`UIP-PRJ-001` unpinned dependencies, `UIP-PRJ-002` sensitive values not excluded from logs, `UIP-PRJ-003` legacy framework.
Secret values are hidden in results, reports and SARIF. Automatic fixes: `http://` to `https://`, and dependency minimums to exact `[x.y.z]`.
Samples: `samples/Panda Test UiPath - project.json`, `Panda Test UiPath - Main.xaml`, `Panda Test UiPath - clean.xaml` (synthetic, fake credentials).

**Automation Anywhere (.bot, JSON) and Blue Prism (.bpprocess, .bprelease, XML), measured against the OWASP Low-Code/No-Code Top 10.**
Every file first gets the schema-free value checks: credential-looking names with literal values, token shapes, connection-string
passwords, plain-HTTP addresses and shell commands (plus Blue Prism Code stages). Then vendor-aware rules read the structure the vendors
document: Automation Anywhere nodes (`commandName`, `packageName` and a list of attributes) and Blue Prism stages (type, data type,
exposure, resource object and action, inputs). Names are matched loosely because exports differ between product versions.
**They have only been tried on made-up files, not on real exports**, so keep a person's review for anything that matters, and send a real
export (with the secrets removed) if you want the rules tested on it. `rules.OWASP_LCNC_RPA` lists the rules for each category:

| Category | Rule | What it reports |
|---|---|---|
| LCNC-01 Account impersonation | `RPA-ACC-001` | A hard-coded user name that looks like a named person or `DOMAIN\user` next to a login or run-as setting. Which accounts run each bot is also something to check in the control room |
| LCNC-02 Authorization misuse | `RPA-ACT-001` | Registry, account, service and Active Directory actions, recursive deletes, `net user`, `schtasks`, `Set-ExecutionPolicy` and similar commands |
| LCNC-03 Data leakage | `RPA-DATA-001` | Personal mailboxes, plain `ftp://`, and file-sharing, paste, chat or tunnel services as destinations |
| LCNC-04 Authentication and secure communication | `RPA-NET-001`, `RPA-NET-002` | `http://` addresses; certificate, SSL or TLS checks switched off (for example `verifySsl` false, `Use SSL` false, `ignoreCertErrors` true) |
| LCNC-05 Security misconfiguration | `RPA-CFG-001` | Errors ignored: `continueOnError`, a Try block with an empty Catch, Blue Prism Recover and Resume with no exception or alert |
| LCNC-06 Injection handling | `RPA-INJ-001`, `RPA-CODE-001` | `$variables$` inside an SQL statement or script (Automation Anywhere) and SQL joined with `&` and a data item (Blue Prism); shell commands |
| LCNC-07 Vulnerable and untrusted components | `RPA-DEP-001` | Code downloaded and run at once (High); `pip install`, `npm install`, `Invoke-WebRequest` and similar at run time (Medium) |
| LCNC-08 Data and secret handling | `RPA-SEC-001`, `RPA-SEC-002` | Hard-coded credentials; a Blue Prism password data item exposed as environment or session data |
| LCNC-09 Asset management | `RPA-GOV-001`, `RPA-GOV-002` | No description or owner note; addresses of test or development systems (`dev`, `test`, `uat`, `staging`, `sandbox`...) |
| LCNC-10 Logging and monitoring | `RPA-LOG-001` | Blue Prism stages with logging switched off; a password written to a log; a long bot or process with no error handling |

`samples/rpa/risky` holds one Automation Anywhere bot and one Blue Prism process that show every category, and `samples/rpa/fixed` the same
two fixed.

**Every low-code and AI platform covers all ten categories of the OWASP Low-Code/No-Code Top 10.** The catalogue maps each rule to one
category (`LCNC-SEC-01` to `10`), and `rules.LCNC_PLATFORMS` lets you list the categories each platform covers; a test fails if any platform
drops below 10 of 10. The rules that completed each platform:

| Platform | Rule | Category | What it reports |
|---|---|---|---|
| Power Automate | `PA-CON-004` | 01 Account impersonation | A flow that can be started by a request but uses the author's own connection, so every caller acts with the author's access |
| Power Automate | `PA-ACT-005` | 06 Injection | A `query`, `sql` or `$filter` parameter built from dynamic content such as `@{triggerBody()...}` |
| Model-driven apps | `MD-GOV-001` | 09 Asset management | A solution that belongs to the default publisher, or has none |
| n8n | `WF-ACC-001` | 01 Account impersonation | A webhook workflow with a personal OAuth connection (callers act as that person) |
| n8n | `WF-ACT-001` | 02 Authorization misuse | File paths, workflow IDs or n8n administration controlled by incoming data |
| n8n | `WF-CFG-004` | 05 Security misconfiguration | A webhook that allows every origin; a workflow that any other workflow may call |
| n8n | `WF-DEP-001` | 07 Untrusted components | Community nodes |
| MCP servers and AI agents | `AG-MCP-009` | 01 Account impersonation | A server that runs with a personal access token |
| MCP servers and AI agents | `AG-GOV-001` | 09 Asset management | An agent with no description or owner |
| MCP servers and AI agents | `AG-LOG-001` | 10 Logging and monitoring | An agent that can act but has no logging, auditing or tracing setting |

Make blueprints share the n8n categories that apply to them (open webhooks, ignored errors, code and shell steps, SQL built from data, AI
services); the four n8n rules above read n8n exports only. Coverage means each category has at least one rule: it does not mean every
way of breaking it is checked, and the rules for Automation Anywhere and Blue Prism have only been tried on made-up files.

Not covered yet: Orchestrator assets, queues and robot configuration, Config.xlsx, Power Apps, and live testing.

## Shared server: sign-in, roles, audit log, schedules, tickets, executive summary

Sign-in is **on by default**. Everything is stored in one SQLite file on the server (`backend/data/falconscan.db`, or `FALCON_DB`), so
every user sees the same applications, assessments and triage decisions. That file holds findings and password hashes: keep it private and
back it up. Set `FALCON_AUTH=off` to go back to single-user mode (no sign-in, data stays in the browser).

**First run.** Open the app: it asks you to create the first administrator. That is only allowed from the server itself, or from another computer if
`FALCON_SETUP_TOKEN` is set on the server and entered on the page. After sign-in, anything saved in this browser before can be imported once.

**Roles.** `viewer` reads everything and can make reports; `assessor` also scans, manages applications, triages, files tickets and manages schedules;
`admin` also manages users, sees the audit log and can delete all assessments. The server enforces roles; the screens only hide what you cannot do.

**Two-step sign-in.** A local account can turn on a second step with the **Two-step** button at the top: an authenticator app on a
phone (any app that takes a time-based setup key) then gives a 6-digit code needed at every sign-in. Ten one-time recovery codes are shown
once, for a lost phone, and an administrator can reset it under Administration ▸ Users (**Reset two-step**), which also signs the person out.
Wrong codes count towards the account lock like wrong passwords, and a code cannot be used twice. `FALCON_MFA_REQUIRED=admins` makes it
compulsory for administrators and `all` for every local account: until they set it up, they can do nothing else. Directory and GitHub
accounts use their own provider's sign-in, so set the second step up there. The app's setup key is stored in the database like the
password hashes, so the database still needs protecting.

**Passwords and sessions.** 12+ characters, hashed with scrypt. Five wrong passwords lock the account for 15 minutes (an admin can unlock it).
Sessions end after 2 idle hours or 12 hours in all; changing a role or password ends that user's sessions at once. The session cookie is HttpOnly and
SameSite=Strict, and every change request must carry the `X-Falcon-CSRF` header. If you serve this over a network, put it behind HTTPS and set
`FALCON_COOKIE_SECURE=1`. Not built yet: single sign-on with Microsoft Entra ID (needs an app registration), multi-factor sign-in, password
reset by email, and throttling by address (there is throttling per account).

**Audit log.** Administration > Audit log lists sign-ins (including failures and lock-outs), refused requests, user changes, scans, report exports,
assessment deletions, triage changes, schedules and tickets, never passwords or tokens. Each entry stores the fingerprint of the one before it, so an edit
or deletion in the middle shows as "Log altered". Removing the newest entries, or putting back an older copy of the database, cannot be detected from
inside the database. For that, set `FALCON_AUDIT_ANCHOR` to a file **outside** the database folder, ideally on another disk or a network share where
the Falcon Scan account may add but others cannot change. The newest entry number and its fingerprint are added to that file at start-up, at shut-down
and, when the log has changed, every `FALCON_AUDIT_ANCHOR_MINUTES` (default 60). Each line also holds the fingerprint of the line before it. The audit
screen then checks the database against the newest saved copy and shows "Outside copy: entry N, time". If entries were removed, the database was put
back from an older copy, or the file was edited, it shows the problem in red, and no new line is written until an administrator has looked into it
(each refused attempt is logged as `audit.anchor_failed`). After the investigation, keep the old file as evidence and start a new one. A person with
full control of the server can still change both, so a copy held by someone else (for example a log collector reading the file) is stronger. The CSV export
still ends with the head fingerprint.

**Scheduled scans.** Schedules tab: re-scan a saved application every hour, 6 hours, day or week, or a folder on the server (only under `FALCON_SCAN_ROOT`).
Each run is stored as an assessment, and the result says whether the release gate would pass, ignoring findings marked Fixed, Accepted risk or Noise.
Run the backend as a single process (`uvicorn main:app`, no extra workers) and leave it running. Not built: email or chat notifications.

**Tickets (Jira or Azure DevOps).** Set these on the server, never in the browser:
`FALCON_TICKETS=jira` with `FALCON_JIRA_URL`, `FALCON_JIRA_EMAIL`, `FALCON_JIRA_TOKEN`, `FALCON_JIRA_PROJECT` (and optional `FALCON_JIRA_ISSUETYPE`), or
`FALCON_TICKETS=azuredevops` with `FALCON_ADO_ORG_URL`, `FALCON_ADO_PROJECT`, `FALCON_ADO_PAT` (and optional `FALCON_ADO_TYPE`). Then a finding's detail pane shows
**Create ticket**; the title, rule, location, explanation and fix steps are sent after you confirm, never file contents or secret values, and one finding gets one ticket.
These two integrations follow the vendors' documented APIs and are tested against a local stand-in, not against a live Jira or Azure DevOps.

**Executive summary.** File > Executive Summary (PDF): a one-to-two page view across all applications: position, open High findings with how long they have been
open, where the risk concentrates, progress and recommended next steps.


## Workbench menus, folders and custom rules

- **File, Edit, Scan, View and Perspective** follow the layout of AppScan Source: Add Application (new, existing, solution .zip, Power Platform), Add Folder, Open and Close Assessment, Reports, Copy Finding, Duplicate and Rename Application, Find and Find Next, Scan All Applications, Scan Selection (F4), Scan Again and Cancel Scan.
- **Add Folder** reads every automation file in the chosen folder and its sub-folders into a new application. Other files are skipped and counted.
- **Cancel Scan** stops the browser waiting. The server finishes the scan it was already running, and nothing is saved.
- **Rule Library** (View menu) lists every built-in rule by bundle (category). **Custom rules** are words or phrases that must not appear in a file, matched as plain text and ignoring capitals (not patterns, so they cannot hang the server). Up to 50 rules, 200 characters each. A hit becomes a finding with your title, severity and fix text. The matched text is never repeated in findings or reports. Custom rules are part of the scan configuration, so they apply in the release gate, the CLI (`"custom": [...]` in the policy file) and SARIF output as well.

## Running the website and the API as one program (deployment)

```
cd frontend && npm install && npm run build
cd ../backend && pip install -r requirements.txt
set FALCON_SETUP_TOKEN=choose-a-long-random-value
set FALCON_COOKIE_SECURE=1
uvicorn server:app --host 0.0.0.0 --port 8000
```

`server.py` serves the built website from `frontend/dist` (override with `FALCON_STATIC`) and the API under `/api`, on one address, so no CORS settings or separate web host are needed. The landing page and login page are public. Everything else needs an account.

- Put it behind HTTPS (the host or a reverse proxy normally does this) and keep `FALCON_COOKIE_SECURE=1`, which also turns on the HSTS header.
- Set `FALCON_SETUP_TOKEN` before the first visit from another computer. The first administrator is created with it.
- Every response carries a strict Content-Security-Policy and the usual protection headers.
- Run a single process with a persistent disk for `FALCON_DB` (SQLite), and back that file up.
- Python packages are locked. `requirements.txt` holds the exact tested version of every package, with hashes, and pip refuses a download whose hash does not match. Do not edit it by hand: change the direct list in `requirements.in` (or `requirements-dev.in` for test tools), then rebuild both lock files with
  `uv pip compile requirements.in --universal --python-version 3.11 --generate-hashes -o requirements.txt` and the same command for `requirements-dev.in` → `requirements-dev.txt`, and run the tests.
- For development keep using `uvicorn main:app` with `npm run dev`.

## Public website (landing page only)

`npm run build:site` in `frontend/` builds a public website into `frontend/dist-site/` from `site.html`. It holds the landing page and a notice where login would be. None of the application (workbench, scanner screens, API code) is included. Set `VITE_BASE` to the path it is served from, for example `VITE_BASE=/my-repo/ npm run build:site`.

`.github/workflows/pages.yml` builds and publishes it to GitHub Pages on every push to `main` that touches `frontend/`. Turn it on once under Settings, then Pages, then Source: **GitHub Actions**. The repository itself can stay private: only the built site is published. GitHub Pages from a private repository needs a plan that supports it (for example Pro or Team), so check Settings, Pages before relying on it.

## Where Falcon Scan runs

GitHub Pages hosts only the public website. The application itself (sign-in, scanner, workbench) runs on your own computer, as in the README, and is not hosted online. Teams that want a shared server can follow `docs/deployment.md` (Linux or Docker) on a computer they control.

To check code on every change without a server, add the GitHub Actions pipeline template, which runs the command-line scanner and fails the build when blocking findings remain.

### Sign in with GitHub (optional, for a server you run)

Where the application runs on a server people can reach, they can sign in with their GitHub account instead of a password, but only the usernames you list.

1. On GitHub open Settings ▸ Developer settings ▸ OAuth Apps ▸ **New OAuth App**. Set the callback URL to `<server address>/api/account/github/callback` and create a client secret.
2. On the server set `FALCON_GITHUB_CLIENT_ID`, `FALCON_GITHUB_CLIENT_SECRET`, `FALCON_PUBLIC_URL` (the server address) and `FALCON_GITHUB_USERS`, for example `kudosGan:admin,friend:viewer`. The role defaults to `assessor`.
3. The login page then shows **Sign in with GitHub**, and the first-administrator form is hidden. Role changes in `FALCON_GITHUB_USERS` apply at the next sign-in.

## Questionnaire before a scan (client assessments)

Before scanning an application for a client, the analyst finds out about it with a **questionnaire**. Use the **Questionnaire** menu.

1. **Send to client** and choose the **Standard** questionnaire (all kinds of application) or a template for one kind: web application,
   model-driven app, Power Automate flows, AI agent or MCP server, RPA robot. Choose or name the application, then download the
   **client form**: one HTML file that works offline in the client's browser, sends nothing anywhere, and saves the answers as
   `questionnaire-answers.json`. Email it to the client.
2. The client answers and sends the file back. **Upload the client's answers** reads it. It is treated as untrusted: only answers to the
   questions that were sent are kept, they are size-limited, and anything that looks like a password, key or token is removed (the analyst is told).
   The analyst can also type or correct answers, for example during a call.
3. **Review answers and scan plan** shows the answers and a **scan planner**. The planner uses fixed rules, **not an AI model**, and
   nothing leaves the server. It lists what is missing, suggests scans, fills in the web scan window and the SA&A report details, and
   warns about risky choices (no written permission, only Production, real data in the test copy, no test accounts, single sign-on, provider
   testing rules, languages that are not read, and so on).

The standard questionnaire has nine sections: application and owner, data, technology, cloud hosting, environments and addresses, users
and sign-in, integrations and suppliers, compliance and approval, and permission to test. Questions appear or hide according to earlier answers.

- **Required before a scan.** An application with a questionnaire cannot be scanned in the workbench or by a schedule until its required
  questions are answered. An **administrator** can allow it with a written reason of at least 10 characters. The reason goes in the audit
  log and in the report as an assumption. In **Questionnaire**, an administrator can also **require a questionnaire for every application**.
  This is enforced in the workbench and for scheduled scans, **not** on the command line, in pipelines or through the API.
- **Custom questionnaires.** **Customize** copies a built-in questionnaire (or opens one of yours) so that you can change wording, add,
  remove or reorder questions and sections, and change choices. Six core questions (application name, organisation, approver, application
  kind, permission to test, who completed it) cannot be removed or made optional, because reports and checks use them. The built-in
  questionnaires never change. **Share** exports a custom questionnaire as a file and imports one from another analyst; the file holds questions only.
- **In the report.** The SA&A report includes the questions and answers as scope and assumptions, says they were given by the client and
  not verified, and states when a scan went ahead without complete answers. A summary attestation carries only the assumptions.
- **Passwords.** The questionnaire asks how the application signs in and which test accounts exist, and **never stores passwords**. Test
  logins are typed only when a signed-in test runs.
- **What it does not do.** Answers are not proof of permission. Penetration and signed-in tests still need the server's approved list, the
  verification file and the analyst's confirmation for each run. The client's answers are not checked against their systems. The planner's
  suggestions are not a substitute for the analyst's judgement. Applications can be restricted with **Directory & access**; the
  questionnaire follows the application's access list. Answers are the client's information: protect and delete them as agreed.

### Notes and the optional local assistant

- **Notes.** In the review window the analyst can add notes (also removed there). Notes appear in the SA&A report under "Analyst notes".
  The planner also warns about contradictions (for example "no test copy" with a Test address) and about answers that read like orders
  to an AI.
- **Local assistant (off by default).** An administrator can turn on a small model that runs on the same computer through Ollama:
  set `FALCON_ASSISTANT=ollama` and `FALCON_ASSISTANT_MODEL=<installed model>` on the server (optional `FALCON_ASSISTANT_URL`, loopback
  addresses only, and `FALCON_ASSISTANT_GPU_LAYERS=0` to use the processor when the graphics card is unsupported). It reads only the long
  written answers (never names, addresses, the contact list or test account names, though a client may write such things inside a long
  answer), sends nothing outside the computer, and can only **suggest**. Each suggestion must quote the client's exact words; suggestions
  that claim permission is granted are dropped. The analyst chooses "Add to notes"; the report then says the note was drafted by a model and
  accepted by the analyst. It is slow (about a minute on a processor) and can miss things or be wrong. It never changes an answer, a
  permission, a scan setting or the gate.
- **Before you rely on it.** Bind Ollama to `127.0.0.1` (`OLLAMA_HOST=127.0.0.1`); by default it can listen on every network address.
  Check the licence of the model you pick before commercial use.

## Web applications (HTML, CSS, JavaScript, TypeScript, React, Next.js, Node, C#/.NET)

**Scan ▸ Web application scan…** (or **File ▸ Add Application ▸ Web application**) takes the project's source `.zip`, the address of the
running site in Development, Test and Production, or both. Choose **Before release**, **After release** or **Routine check** (recorded in
the report), and scan once or repeat every hour, 6 hours, day or week. Repeating needs sign-in to be on.

**Code checks** are pattern and settings checks (`WEB-*` rules). `node_modules`, `.next` and build folders (`dist`, `build`, `out`,
`dist-*`, `build-*`) are skipped and listed. Tests and minified files are checked for secrets only. Typed secrets are removed when the
`.zip` is read, so they are not stored. A project over 1,500 files or 6 MB of source is refused; a single file over 600 KB is listed as not
scanned. Nothing is installed, built or run.

**API, SQL injection and backdoor checks** (`WEB-API-*`, `WEB-SQL-*`, `WEB-BD-*`) read JavaScript, TypeScript, C# (`.cs`, `.cshtml`),
`.sql` files, .NET settings files and `package.json` install steps. They look at one file at a time and follow a request value only one
step, into a variable in the same file. Input passed through functions or other files is not seen. Queries that use parameters, tagged
templates such as ``sql`...` `` and Entity Framework's interpolated methods are not reported. A `WEB-BD-*` finding means a person should
look: normal code can look like a backdoor, and a well hidden one will not be found. C# checks and these rules have only been tested
with made-up code.

**Python** (`.py`: Flask, Django, FastAPI and plain Python) is read with Python's own parser, so a request value is followed through
assignments, loops and `with` blocks to where it is used, inside each function. `int()`, `secure_filename()`, `basename()` and similar
calls end the trace. FastAPI and Flask route parameters count as caller input; `Depends(...)` parameters do not. It reports SQL built
from request data (`WEB-SQL-001`) or from text (`WEB-SQL-002`); commands, `eval`/`exec` and template injection with request data
(`WEB-BD-002`); shell commands built from text (`WEB-CODE-011`); `pickle`, `marshal` and `yaml.load` without SafeLoader
(`WEB-CODE-001`); file paths (`WEB-CODE-003`) and redirects (`WEB-CODE-007`) from the request; outside calls to a caller's address
(`WEB-API-004`); `verify=False` and unverified SSL (`WEB-NET-002`); `jwt.decode` without the signature (`WEB-API-002`); `Markup` or
`mark_safe` of request data and HTML answers built from it (`WEB-JS-002`); XML parsed without defusedxml (`WEB-CODE-010`); `debug=True`,
Django `DEBUG`, `ALLOWED_HOSTS = ['*']` and insecure cookie settings (`WEB-CODE-004`); open CORS (`WEB-CORS-001`); CSRF turned off
(`WEB-CODE-009`); MD5, SHA-1 or SHA-256 used for passwords and weak ciphers (`WEB-CODE-005`); tokens and codes from `random`
(`WEB-CODE-006`); passwords and tokens written to logs (`WEB-CODE-008`); passwords compared with fixed text (`WEB-BD-001`); and write
routes with no visible sign-in check (`WEB-API-003`). Python 2 files cannot be read and are reported as not scanned. Values passed
between files or stored in objects are not followed. `samples/python/risky/app.py` shows each problem and `samples/python/fixed/app.py`
the same app fixed.

**Java** (`.java`: Spring, Jakarta/Java EE servlets and plain Java) cannot be read with Python's parser, so each file (without
comments) is split into methods by matching braces. Parameters annotated `@RequestParam`, `@PathVariable`, `@RequestBody`,
`@RequestHeader` or `@CookieValue`, plain parameters of a route, and `request.getParameter()` and similar calls count as request
data, followed through assignments in the method. `Integer.parseInt`, `getFileName()` and similar calls end the trace, and a path
checked with `normalize()` and `startsWith()` is accepted. The same rules as for Python are reported, plus JDBC, JdbcTemplate and
JPA queries; `Runtime.exec` and shell `ProcessBuilder` calls (separate arguments without a shell are not reported); SpEL, OGNL and
script engines; `ObjectInputStream`, `XMLDecoder`, XStream, Jackson default typing and SnakeYAML; XML factories without
`disallow-doctype-decl`; trust-all certificate managers and host name verifiers; `JWT.decode` and unsigned JJWT parsing; MD5, SHA
and NoOp password encoders; DES, RC4 and `"AES"` (which means ECB); `new Random()` and `Math.random()` for tokens; `csrf().disable()`
and `anyRequest().permitAll()`; `@CrossOrigin` without origins; and write mappings with no `@PreAuthorize`, `@Secured` or
`@RolesAllowed`. **Spring settings** (`application*.properties` and `.yml`) are checked for stack traces in error answers, the H2
console, every Actuator endpoint exposed, debug mode, insecure session cookies and logged SQL, and their typed passwords are hidden.
Tests under `src/test/` are checked for secrets only. `samples/java/risky` shows each problem and `samples/java/fixed` the same
app fixed.

**PHP** (`.php`, `.phtml`: plain PHP, Laravel, Symfony and WordPress) is split into functions, and the code outside functions is one
more block, because much PHP runs from top to bottom. `$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`, `$_FILES`, `php://input`, Laravel's
`$request->input()` and `request()`, Symfony's `$request->query->get()`, and untyped or `string` parameters of controller methods count
as request data. It is followed through `=` and `.=`, including `"$variables"` inside double quotes. Casts and calls such as `(int)`,
`intval()`, `htmlspecialchars()`, `basename()` and `escapeshellarg()` make a value safe wherever they appear in a joined string, and a
request value used only as a key into a fixed array (an allow-list) is accepted. Besides the rules shared with Python and Java, it
reports `include`/`require` of a request-chosen file (`WEB-BD-002`), backtick commands, `unserialize()` without
`allowed_classes => false`, cURL and Guzzle with certificate checks off, `LIBXML_NOENT`, `display_errors` and `phpinfo()`, `md5()` or
`sha1()` of passwords, `rand()`/`mt_rand()`/`uniqid()` for tokens, CSRF `$except = ['*']`, `Access-Control-Allow-Origin: *`, Laravel
write routes in `routes/web.php` or `routes/api.php` outside an `auth` middleware group, and `{!! !!}` in Blade templates. A `.env`
file with `APP_DEBUG=true` (or `DEBUG`, `FLASK_DEBUG`) is reported, except `.env.example` and similar. `samples/php/risky` shows each
problem and `samples/php/fixed` the same app fixed.

**Go** (`.go`: net/http, Gin, Echo, Fiber, chi, gorilla/mux, GORM) is split into functions; closures such as Gin handlers stay with
the function that registers them. `r.URL.Query()`, `r.FormValue()`, headers and cookies, `mux.Vars(r)`, `chi.URLParam()`, `c.Query()`,
`c.Param()` and values decoded from `r.Body` or bound with `c.Bind`/`ShouldBindJSON` count as request data, followed through `:=`, `=`
and `+=`. `strconv.Atoi()`, `filepath.Base()` and `html.EscapeString()` end the trace, and a path checked with
`strings.HasPrefix(filepath.Clean(...))` or `filepath.Rel` is accepted. It reports SQL through `database/sql`, sqlx and GORM `Raw`,
`Where` and `Order`; `exec.Command` of a request-chosen program or through `sh -c`; `text/template` parsed from request data; outside
calls, file paths and redirects from the request; `fmt.Fprintf(w, ...)` HTML and `template.HTML()` of request data; `InsecureSkipVerify`
and TLS 1.0/1.1; `ParseUnverified`, unsigned tokens and `jwt.Parse` without a signing-method check; MD5 or SHA for passwords, DES and
RC4; `math/rand` for tokens; secrets in logs; `Access-Control-Allow-Origin: *` and allow-all CORS; `gin.DebugMode` and
`net/http/pprof`; and POST, PUT, PATCH or DELETE routes in a file with no authentication middleware. Go's standard library cannot run
code when loading data and does not fetch XML entities, so those checks do not apply. `_test.go` files are checked for secrets only.
`samples/go/risky/main.go` shows each problem and `samples/go/fixed/main.go` the same service fixed.

**Design and authentication checks in every language** (JavaScript/TypeScript, C#, Python, Java, PHP and Go), one pattern table per
language for the same checks: sign-in cookies without `Secure` or `HttpOnly` (`WEB-CODE-012`); a sign-in or token address with no rate
limiter or account lock-out anywhere in the project (`WEB-CODE-013`); tokens created without an expiry (`WEB-CODE-014`); stack traces,
database errors or the developer error page sent to users (`WEB-CODE-015`; the developer page inside an `IsDevelopment()` check is
accepted); empty `catch` blocks, `except: pass` and empty `if err != nil {}` (`WEB-CODE-016`, Low); the whole request saved into a record,
such as `Model.create(req.body)`, `Model(**request.json)`, `User::create($request->all())`, `$guarded = []` or `fields = '__all__'`
(`WEB-CODE-017`); and uploads with no visible check of type or size (`WEB-CODE-018`). These look for patterns, so they point at code to
review. `samples/design/risky` holds one file per language showing all seven, and `samples/design/fixed` the same files fixed.

**JavaScript/TypeScript and C#** get the same checks as the other four languages, and follow request data further. A value is followed
through up to six copies (`const a = req.query.id; const b = a.trim(); let c = b + 'x'`), including reassignments and `+=`. In C#,
parameters marked `[FromQuery]`, `[FromRoute]`, `[FromBody]`, `[FromForm]` or `[FromHeader]`, plain `string` parameters of an action
with `[HttpGet]`, `[HttpPost]` and so on, and the `{names}` of minimal API routes count as request data. `parseInt`, `Number`,
`path.basename`, `Path.GetFileName`, `encodeURIComponent`, `Uri.EscapeDataString` and HTML encoders end the trace. New findings:
`node-serialize`, `BinaryFormatter`, `NetDataContractSerializer`, `LosFormatter` and Json.NET `TypeNameHandling` other than None
(`WEB-CODE-001`); `fs.*`, `res.sendFile`, `File.*`, `PhysicalFile` and `FileStream` with a path from the request (`WEB-CODE-003`;
`res.sendFile` with a `root` option and paths checked with `startsWith` or `GetFullPath` are accepted); `errorhandler()`, serving
`__dirname` as static files, GraphiQL or introspection left on, and in `web.config` or `appsettings.json` `debug="true"`,
`customErrors Off`, page tracing, cookies without `Secure`/`HttpOnly` and `DetailedErrors` (`WEB-CODE-004`); MD5 or SHA-1 of
passwords, `createCipher`, DES, RC2, ECB mode, bcrypt cost under 10 and `Rfc2898DeriveBytes` with 1000 or fewer than 100,000
iterations (`WEB-CODE-005`); `Math.random()` and `new Random()` for tokens (`WEB-CODE-006`); `res.redirect` and `Redirect` of a request
value, unless `startsWith('/')` or `Url.IsLocalUrl` is checked (`WEB-CODE-007`); secrets in `console.log`, loggers and structured
log templates such as `{Password}` (`WEB-CODE-008`); `csrf: false`, `[IgnoreAntiforgeryToken]` and `DisableAntiforgery()`
(`WEB-CODE-009`); `noent: true`, `DtdProcessing.Parse`, `XmlUrlResolver` and `XmlTextReader` without DTD processing off
(`WEB-CODE-010`); and shell commands put together from text (`WEB-CODE-011`). `samples/javascript` and `samples/csharp` hold a risky
and a fixed version of each.

**Web applications are measured against the OWASP Top 10 (2021).** `rules.OWASP_WEB` lists the rules for each category, A01 to A10:
JavaScript/TypeScript, C#, Python, Java, PHP and Go code (A01, A02, A03, A04, A05, A07, A08, A09, A10), the optional library check
(A06) and the read-only check of a running site. Falcon Scan still cannot show whether an application's design is sound (A04 also
needs a design review or threat model), whether a flaw can really be reached, or anything that depends on running the code. Values
passed between files or stored in objects are not followed, and Ruby, Kotlin, Rust and other languages are listed as not scanned. Kotlin, Ruby, Rust and other
program files are still listed as **not scanned** (`WEB-COV-001`).
To try these checks, upload `samples/Panda Test .NET.zip` (made-up, deliberately unsafe code).

**Supply chain checks** (`WEB-DEP-*`, `WEB-CI-*`) read `package.json` (and whether a lock file is with it), NuGet project and settings
files, `.npmrc`, and GitHub Actions, Azure Pipelines, GitLab CI and Dockerfile files. The action, trigger, permission and untrusted-text
rules are written for GitHub Actions. These checks look nothing up online. Other package systems and pipeline services are not covered. The scan details also list outside addresses named in the files, as a starting list for a
supplier review; Falcon Scan cannot judge whether a supplier is secure, and cannot check hardware or operational technology.

**API description files** (`WEB-APIDOC-*`). An OpenAPI 3 or Swagger 2 file (`.json`, `.yaml` or `.yml`, up to 2 MB) anywhere in the
uploaded code is recognised by its content. Falcon Scan reports actions that need no sign-in, a description that names no sign-in at all,
keys or passwords taken in the address, and `http://` server addresses. Sign-in, sign-up, password reset and health addresses are not
reported as open.

The checks cover all ten risks of the **OWASP API Security Top 10 (2023)**, and each finding names its risk (API1 to API10):

| Risk | Rule | What the file shows |
|---|---|---|
| API1 Object level access | `WEB-APIDOC-005` | Actions that pick a record by an ID in the address, with no role or scope named |
| API2 Authentication | `001`, `002`, `003`, `006` | No sign-in, keys in the address, Basic sign-in, OAuth implicit or password flow |
| API3 Property level access | `007`, `008` | Callers can send fields such as role or price; answers include passwords, keys or personal numbers |
| API4 Resource use | `009` | Text with no maximum length, lists with no maximum items, page sizes with no maximum |
| API5 Function level access | `010` | Admin actions that ask only for sign-in |
| API6 Business flows | `011` | Sign-up, reset, codes and payments with no 429 answer or `x-rate-limit` note |
| API7 Server-side request forgery | `012` | Inputs that are addresses (url, callback, redirect) |
| API8 Misconfiguration | `004`, `013` | Plain HTTP; error answers with stack traces or queries |
| API9 Inventory | `014` | Test or development servers, two versions side by side, deprecated actions |
| API10 Unsafe consumption | `015` | Webhooks with no sign-in; callbacks over HTTP or to an address the caller chose |

API1, API5 and API6 can only be pointed at from a description: confirm them in the code or by testing with two accounts.
`samples/api/panda-test-api-risky.yaml` shows every risk and `panda-test-api-fixed.yaml` the same API with each one fixed. It reads only what the file says: a gateway may protect more, and the running API may not match the file. A file that
cannot be read (including one that uses YAML aliases) is reported as not scanned.

**Cloud setup files** (`WEB-CLOUD-*`). Terraform (`.tf`, `.tfvars`), Bicep and Kubernetes YAML in the uploaded code are checked for
networks open to the whole internet, public storage or databases, encryption that is off or outdated, permission to do everything,
powerful containers, images with no fixed version, and a Terraform state file (reported, and its contents are never read or saved).
This includes roles that allow every action, whole-service wildcards such as `s3:*` on every resource, policies whose principal is `*`, and
allow-lists (cluster management addresses, database allowed addresses) that include every internet address.
Typed passwords and every value in a Kubernetes `Secret` are hidden before saving. Only settings written plainly in a file are judged:
values from variables, modules or templates are not followed, and a setting that is left out is not reported. ARM JSON templates,
CloudFormation, JSON Kubernetes files and live cloud accounts are not checked. Helm templates cannot be judged until Helm fills them in,
so they are reported once as "not scanned" with the count; run `helm template` and scan the result. These checks have been tried on public
practice projects with deliberately weak settings, not on real company files.

**Terraform and Bicep** are also checked against the recommendations of the **CIS AWS Foundations Benchmark (v3.0)** and the
**CIS Microsoft Azure Foundations Benchmark (v2.1)** that a file can show (`rules.CIS_CLOUD` lists each one and its rules):

| Rule | What the file shows |
|---|---|
| `WEB-CLOUD-008` | Account password policy shorter than 14 or reuse prevention under 24; shared keys or built-in admin accounts allowed |
| `WEB-CLOUD-009` | Long-lived access keys created in code (`aws_iam_access_key`) |
| `WEB-CLOUD-010` | Deletion protection, backups, final snapshot, S3 versioning or Key Vault purge protection turned off or missing |
| `WEB-CLOUD-011` | Automatic minor version or security updates turned off |
| `WEB-CLOUD-012` | CloudTrail not in every region, not validated, not encrypted or turned off; VPCs or NSGs without flow logs; SQL without auditing; Defender left on Free |
| `WEB-CLOUD-013` | KMS keys without yearly rotation; Key Vault keys and secrets without expiry or rotation |
| `WEB-CLOUD-014` | EC2 instances and launch templates that allow metadata version 1 |
| `WEB-CLOUD-015` | Remote debugging on, or plain FTP allowed, on App Service |

These add to the network, public access, encryption (now also S3 without a plain-HTTP deny, storage default network Allow, TDE off) and
permission checks above. Some checks look for a companion resource in the same file (a flow log for a VPC, versioning and an
`aws:SecureTransport` policy for a bucket, auditing for a SQL server). Four recommendations are account settings or alerts that a file
cannot show (root MFA and keys, Entra ID MFA and guest settings, metric alarms, activity log alerts): show other evidence for them.
`samples/cloud/risky` shows every checkable recommendation and `samples/cloud/fixed` the same setup with each one fixed.

**Kubernetes files** are also checked against every risk of the **OWASP Kubernetes Top 10 (2022)**:

| Risk | Rule | What the files show |
|---|---|---|
| K01 Insecure workload configuration | `WEB-CLOUD-005`, `WEB-K8S-008` | Privileged, host namespaces, root; no limits, writable file system, capabilities kept, no seccomp profile |
| K02 Supply chain | `WEB-CLOUD-006` | Images with no fixed version (and the optional library check) |
| K03 Overly permissive RBAC | `WEB-CLOUD-004`, `WEB-K8S-001` | Wildcards, cluster-admin; reading secrets, exec into pods, escalate, bind, impersonate, minting tokens; rights for anonymous or every signed-in user |
| K04 Central policy enforcement | `WEB-K8S-002` | Namespaces with no `pod-security.kubernetes.io/enforce` label, or set to privileged |
| K05 Logging and monitoring | none | The cluster's audit policy is not in application files: needs other evidence |
| K06 Broken authentication | `WEB-K8S-003` | Pods on the default service account that still receive its token |
| K07 Network segmentation | `WEB-K8S-004`, `WEB-CLOUD-001` | Workloads with no NetworkPolicy in any file of the project; database ports on a LoadBalancer or NodePort with no allowed addresses |
| K08 Secrets management | `WEB-K8S-005`, `WEB-SEC-001` | Secret objects with their values in the file; typed passwords in `env` |
| K09 Misconfigured cluster components | `WEB-K8S-006` | Anonymous access, AlwaysAllow, insecure or read-only ports, etcd without client certificates |
| K10 Outdated components | `WEB-K8S-007` | API versions removed from current Kubernetes, and PodSecurityPolicy |

`samples/kubernetes/risky` shows every checkable risk and `samples/kubernetes/fixed` the same setup with each one fixed.

**Container files** (`WEB-CTR-*`, with `WEB-CLOUD-001`, `005`, `006` and `WEB-SEC-001`). A `Dockerfile` (also `Dockerfile.prod`,
`*.dockerfile` and `Containerfile`) is checked against every item of **CIS Docker Benchmark section 4, "Container Images and Build File"**:

| CIS item | Rule | What the file shows |
|---|---|---|
| 4.1 User for the container | `WEB-CTR-001` | No `USER` in the final stage, or `USER root` |
| 4.2 Trusted base images | `WEB-CLOUD-006` | `FROM` with no version or `:latest` (build stage names are not images) |
| 4.3 Unnecessary packages | `WEB-CTR-007` | SSH server, sudo, telnet or network tools installed; port 22 offered |
| 4.4 Scan and rebuild for patches | none | A process: needs other evidence (image scanning in the pipeline) |
| 4.5 Content Trust | none | A setting of the Docker host: needs other evidence |
| 4.6 HEALTHCHECK | `WEB-CTR-002` | No `HEALTHCHECK` |
| 4.7 Update not alone | `WEB-CTR-003` | `apt-get update` in a step of its own |
| 4.8 setuid and setgid | `WEB-CTR-007` | `chmod u+s` or similar |
| 4.9 COPY instead of ADD | `WEB-CTR-004` | `ADD` of an address (Medium) or of local files that are not archives (Low) |
| 4.10 No secrets in Dockerfiles | `WEB-SEC-001`, `WEB-CTR-005` | Typed secrets in `ENV`/`ARG`; `.env`, keys or credential files copied in |
| 4.11 Verified packages only | `WEB-CTR-006`, `WEB-CI-004` | Signature or certificate checks turned off; downloaded scripts run directly |

A **Docker Compose** file (`docker-compose.yml`, `compose.yaml`, or any YAML with `services:` holding `image:` or `build:`) is
checked for the runtime settings of section 5 that Compose sets: privileged, powerful capabilities, the host's network, process
list or shared memory, seccomp or AppArmor turned off, host devices (`WEB-CLOUD-005`); the Docker socket or system folders mounted
(`WEB-CTR-008`); database and remote-access ports published on every address of the host (`WEB-CLOUD-001`); `user: root`
(`WEB-CTR-001`); no memory or CPU limit, no read-only file system or no `no-new-privileges` (`WEB-CTR-009`); and images with no
version. Typed passwords in `environment:` are hidden before saving. Values from `.env` files and build arguments are not followed.
`samples/containers/risky` shows every checkable item and `samples/containers/fixed` the same setup with each one fixed.

**Known vulnerable libraries** (`WEB-LIB-*`) are checked **only when you choose it**: the tick box in the web scan window, or
`--check-libraries` with `--web-code`. Falcon Scan then sends **package names, versions and the package system (such as npm, PyPI or Maven)** to
[OSV.dev](https://osv.dev), an outside vulnerability database. Code, file names and the application's name are not sent. The choice is saved
with the code, so later and scheduled scans send the list again; each time is written to the audit log (in the app, not the command line).
Exact versions come from these files, found anywhere in the code:

| Language | Files read |
|---|---|
| JavaScript | `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml` (`bun` lock files are not read) |
| .NET | `packages.lock.json`, `.csproj`, `packages.config` |
| Python | `requirements*.txt` (lines pinned with `==` only), `Pipfile.lock`, `poetry.lock`, `uv.lock` |
| Java | `pom.xml` and `build.gradle(.kts)` (direct libraries with a written version), `gradle.lockfile` |
| Go | `go.mod` |
| Ruby | `Gemfile.lock` |
| PHP | `composer.lock` |
| Rust | `Cargo.lock` |

A project file such as `pom.xml`, `build.gradle`, `go.mod` or `requirements.txt` names direct libraries only, so a lock file gives a fuller
list. Ranges (`>=2.0`, `4.+`), variables and Git addresses are not exact versions and are left out. Folders such as `.venv`, `venv`,
`site-packages` and `.gradle` are skipped. Packages that a lock file or `.npmrc` shows coming from a private registry are held back, but that cannot
always be recognised, and a private package index named in a `requirements.txt` or `pom.xml` is not followed: list private name prefixes in
`FALCON_LIBRARY_PRIVATE_PREFIXES` (for example `@mycompany/,MyCompany.,com.mycompany.`; a Maven name is `group:artifact`).
`FALCON_LIBRARY_LOOKUP=off` turns the lookup off for the whole server. If a chosen check cannot finish, it is reported as a High finding,
so it does not pass quietly.
When problems are found, the server also downloads CISA's public
[Known Exploited Vulnerabilities list](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) and compares it locally. It is downloaded from CISA's own repository on GitHub
(`raw.githubusercontent.com`). A match is
shown as **High**, "Library flaw that attackers are already using": fix it first. No mark does not mean a flaw is safe to leave.
`FALCON_KEV_LOOKUP=off` turns only this comparison off.

**Library health.** In the same scan, the same package names and versions are sent to Google's **deps.dev** (`api.deps.dev`) for
licences, release dates, deprecation and the OpenSSF Scorecard of each project, and the CVE numbers found are sent to **FIRST's EPSS**
service (`api.first.org`). Together with the checks above, every risk of the **OWASP Top 10 Open Source Software Risks (2023)** is
covered except one:

| Risk | Rule | What is reported |
|---|---|---|
| OSS-1 Known vulnerabilities | `WEB-LIB-001` | OSV.dev advisories, CISA's known-exploited mark, and the EPSS chance of exploitation in 30 days (50% or more makes it High) |
| OSS-2 Compromised package | `WEB-LIB-001`, `WEB-DEP-005` | Malicious-package advisories; npm packages that run install scripts (from the lock file, without going online) |
| OSS-3 Name confusion | `WEB-LIB-007` | Names one letter away from a very popular package; names not in the public registry (a typo, or a private name someone could register) |
| OSS-4 Unmaintained | `WEB-LIB-003` | Deprecated or yanked versions (Medium); no project activity in 90 days and a release over 2 years old (Low) |
| OSS-5 Outdated | `WEB-LIB-004` | Not the latest version, and over 2 years old |
| OSS-6 Untracked | `WEB-DEP-004` | No lock file; the parts list (SBOM) records what is used |
| OSS-7 Licence | `WEB-LIB-005` | Strong copyleft such as GPL, AGPL or SSPL (Medium); no recognised licence (Low). Not legal advice |
| OSS-8 Immature | `WEB-LIB-006` | OpenSSF Scorecard below 3 of 10, or a pre-release version |
| OSS-9 Unapproved change | `WEB-DEP-001`, `002`, `003` | Packages from outside the registry, versions not fixed, downloads without encryption |
| OSS-10 Under/over-sized | none | Whether a package is worth its size is a judgement: needs other evidence |

`FALCON_HEALTH_LOOKUP=off` turns the deps.dev part off and `FALCON_EPSS_LOOKUP=off` the EPSS part; known vulnerabilities are still
checked. If either service cannot be reached, a Medium "not fully checked" note says so. PHP (Packagist) packages are not covered by
deps.dev. The look-alike check compares against a short built-in list of very popular npm and PyPI names.

**Patch advice.** Each library finding ends with one line that says what to do:

- **PATCH AVAILABLE: update to X or later** names the one version that fixes every flaw listed for that library.
- It also says how big the step is. A small update within the same major version is usually safe. A major upgrade, or a 0.x version moving to the next 0.y, may change how the library behaves, so test before release.
- **PARTIAL PATCH** means updating fixes some flaws but names the ones with no fix yet.
- **NO PATCH YET** means the database lists no fixed version: limit or replace the package, and check again later.
- A malicious package is never "patched": remove it.

The scan summary counts the libraries with a patch available and those without a full patch. The versions come from OSV.dev and
are compared best-effort across version styles, so confirm the version in your package manager before updating.

No finding means OSV.dev listed nothing for the versions sent. It does not show whether your code uses the
affected part, and does not cover container images or operating system packages.

**Safe penetration checks** (`PT-*` rules) are separate: **Scan ▸ Safe penetration check…**. Unlike everything else, they send test
input to a running site. All of these must be true: an administrator listed the site and set a key on the server; the site publishes the
matching verification line; the environment is **Development or Test**; and you confirm that run. Only the pages you list (up to 10, with a
query parameter) are requested, with GET and a pause between requests, at most 80 requests. Pages whose names suggest a change are
skipped. The three probes look for input put into a page unescaped, a database error after one quote, and redirects to another site.
Where a parameter looks like it holds an address, the redirect probe also tries up to three disguised outside addresses.
Nothing is crawled, extracted or changed on purpose, but **a GET can still change data on a badly built site**, so use a test
copy with made-up data. Saved scans, schedules and the release gate never start these checks. Save each run's results in their own
application. This is a limited test, not a penetration test by a person. It has been tried only against practice sites made by its tests.

**Signed-in testing** is part of the same window and follows the same rules. Use **dedicated test accounts with made-up data and only the
access the test needs**. Choose how to sign in:

| Way | What you give | Notes |
|---|---|---|
| Session cookie | The cookie after you sign in yourself in a browser | Works with many single sign-on and multi-factor logins; some sites tie a session to your computer |
| Access token | A bearer token | For APIs and token-based apps |
| Sign-in form | Test user name and password, and the sign-in page | One POST to a form on the same site. Not for script-built or single sign-on pages |
| Sign-in API | Test user name and password, the API address, field names, and the answer's token field | One POST with JSON |

Also give a **signed-in check page**, and if possible text that only a signed-in user sees there. Nothing is tested unless the check shows the
account is signed in and a visitor is not. It is checked again after pages are tested, so that an ended session is not reported as clean.
Sign-in details are sent to your Falcon Scan server for that run, then sent only to the approved site over HTTPS (plain HTTP only on the
same computer). They are **not saved, logged or put in results**. Use Falcon Scan over HTTPS yourself if it runs on another computer.
A password sign-in is tried once. There are **no scheduled sign-ins**, because penetration runs are manual. The server's memory is not wiped
specially. Sign out the test session afterwards.

The **two-account permission test** (`PT-AC-*`) opens pages that belong to the first account without signing in, and with the second
account. Add ` | owner-only text` after a page: a finding is High when that text appears to someone else. Without it, a nearly identical
page is Medium and needs checking by hand; different content is reported as undecided. Page contents are not kept. It tries only the pages
you list and only reading, so it **does not prove permissions are correct**: changing and deleting, other records and business rules still
need a person.

**Site checks** (`WEB-SITE-*` rules) are read-only `GET` requests: the page, up to 10 of its own scripts and their source maps,
a cross-origin check, and whether `/.env` and `/.git/HEAD` are public (nothing from them is kept). There is no sign-in, form submission,
crawling or attack input. Cookie values and page contents are not stored. Development sites get a lower severity for a few findings.
A saved site is only an address: **every scan visits it again**. If it cannot be checked, it is listed as **NOT scanned** and the gate fails.
Repeat scans use the code you uploaded, not newer code.

**Permission.** Each site needs the confirmation that you own it or may test it, and every visit is written to the audit log. This is the
person's statement; Falcon Scan does not verify ownership. Check the rules of your hosting provider before testing.

**Private addresses.** The server refuses local and private network addresses. To allow your own development sites, set
`FALCON_WEB_PRIVATE_HOSTS` to a comma-separated list of hosts (best with the port) and restart the backend, for example
`FALCON_WEB_PRIVATE_HOSTS=localhost:3000,dev.intranet.example:443`. List only what you need, and never the Falcon Scan server itself or an
internal admin service: anyone with the assessor role can then have the server read from it. Link-local and cloud metadata addresses are
always refused. Redirects to another site are not followed. Proxy settings are not used.

**Pipelines:** before a release, scan the code; after it, check the live site. Ready-to-copy templates for GitHub Actions, Azure DevOps and
GitLab are in [pipelines.md](pipelines.md).

```
python falconscan.py --web-code ./my-app
python falconscan.py --web-url https://www.your-site.com --environment Production --when "After release" --i-am-authorized
```

**Not covered:** full tracing of data through the program, other server languages, other pages of the site, pages behind sign-in (except the separate signed-in checks above),
attack testing beyond the separate safe penetration checks above, and server settings that cannot be seen from outside. No findings does not mean an application is secure.
Tested with made-up projects and test sites, Falcon Scan's own React code and one public static site.

## Desktop applications (C#, Java, C and C++)

Add the source folder or .zip the same way as a web application. It is treated as a desktop application when it holds C or C++
files, or uses a window toolkit (Windows Forms, WPF, Avalonia, Swing, JavaFX, AWT, SWT).

| Rule | What it reports |
|---|---|
| DSK-NET-001 | An outside address built into the program |
| DSK-NET-002 | Network code whose destination is decided while the program runs |
| DSK-NET-003 | The program listens for incoming connections |
| DSK-API-001 | A third-party service library (error reporting, analytics, cloud, payments, messaging, AI) |
| DSK-LIB-001 | A library added as a built file (.dll, .jar, .lib), with no package record |
| DSK-LIB-002 | Code loaded while the program runs |

The scan details list the outside addresses, services, libraries and native code found. Limits: source only (compiled files are
listed, not read) and memory safety in C and C++ is not checked. Run the application and watch its network traffic to confirm what it contacts. 

**Approved list.** In Scan Configuration, enter the domains, libraries, built files and service names you allow, one per line.
A domain also covers the names under it (`mycompany.com` covers `api.mycompany.com`). Approved items are still listed in the
scan details but are not flagged. With sign-in on, the list is shared by everyone. The list is never read from the scanned
project, so an application cannot approve itself.

## Trial and Premium licences

Both plans open every feature; they differ in the end date. Licensing is off until you create your signing key once:

    cd backend
    python make_license.py init
    python make_license.py issue --plan trial --name "Panda Test Company"
    python make_license.py issue --plan premium --name "Panda Test Company" --ends 2027-12-31

A trial lasts 30 days unless `--ends` is given. The key is pasted into the Trial and Premium page (header link) (an
administrator, when sign-in is on). When a licence ends, saved results can still be read but new scans, fixes and scheduled
scans stop. Keep the private key in your user folder safe: it is what makes licences. The command-line scanner is not
licensed, and someone with the source code can remove the check, so sell this as a hosted service if that matters.

**OWASP Desktop App Security Top 10 (2021).** Every item has at least one rule:

| Item | Rules |
|---|---|
| DA1 Injections | DSK-INJ-001, DSK-INJ-002, WEB-SQL-002, WEB-CODE-011 |
| DA2 Broken Authentication and Session Management | DSK-AUTH-001, DSK-AUTH-002 |
| DA3 Sensitive Data Exposure | DSK-DATA-001, WEB-SEC-001, WEB-CODE-008 |
| DA4 Improper Cryptography Usage | DSK-CRY-001, WEB-CODE-005, WEB-CODE-006 |
| DA5 Improper Authorization | DSK-AUTHZ-001, DSK-AUTHZ-002 |
| DA6 Security Misconfiguration | DSK-CFG-001, DSK-NET-003 |
| DA7 Insecure Communication | DSK-TLS-001, WEB-NET-001, WEB-NET-002 |
| DA8 Poor Code Quality | DSK-CODE-001, DSK-LIB-002, WEB-CODE-001 |
| DA9 Using Components with Known Vulnerabilities | WEB-LIB-001, WEB-LIB-003, DSK-LIB-001 |
| DA10 Insufficient Logging and Monitoring | DSK-LOG-001, WEB-CODE-016 |

The rules read source code and have been tried on made-up code only. These need other evidence: the settings of the computer it runs on
(Group Policy, firewall, hardening), whether the built program is signed and obfuscated, secrets left in memory, race conditions and
most memory faults, monitoring of the logs, and known flaws in C and C++ libraries.

## Selling Premium and the desktop app

Prices are in `backend/prices.json` (individual: CAD 49 a month or 530 a year; organisation, 10 licences: CAD 490 or 5,300).

**Once, before the first sale**

1. `cd backend` then `python make_license.py init`. This switches licensing on for this installation too, so then issue
   yourself a key: `python make_license.py issue --plan premium --name "Your name"` (no end date) and paste it in the
   Trial and Premium page. Back up `~/.falconscan/license_private.pem`; never share it.
2. Build the desktop download: `pip install pyinstaller`, `npm run build` in `frontend/`, then `python build_desktop.py`
   in `backend/`. Rebuild after every change you want buyers to get.

**Each sale**

1. The buyer chooses a price under Premium and sends the order form. No card or bank details are asked for.
2. Open **Orders and payments**, email your invoice and collect the money.
3. Press **Mark paid**. The buyer is emailed their key file when a mail account is set up (below); otherwise press
   **Download key file** and attach it yourself. A desktop buyer saves the file next to `FalconScan.exe`.

**Download.** The **Desktop app** icon in the header lets anyone download the program; it does not scan without a key.

**Email.** Set these before starting the server (use an app password, and never save it in the project):
`FALCON_SMTP_HOST`, `FALCON_SMTP_PORT` (587 or 465), `FALCON_SMTP_USER`, `FALCON_SMTP_PASSWORD`, `FALCON_SMTP_FROM`,
and `FALCON_PUBLIC_URL` (the address buyers use).

**Renewals.** The buyer sees a reminder 7 days before a monthly licence ends and 30 days before a longer one; the desktop
app also shows a Windows message when it starts and daily. After the end date new scans stop and saved results stay
readable. The Orders page marks orders "Renewal due"; when the money arrives press **Renewal paid** and the new keys are sent.
A monthly buyer therefore needs a new key each month.

**Limits**

- The order page works only where the Falcon Scan server runs. The public website shows prices but takes no orders, and
  download links work for buyers only once the server has an address they can reach.
- A key is checked without contacting you: it cannot count computers (an organisation's 10 keys could be copied) and
  cannot be cancelled before its end date.
- The licence check keeps honest buyers to their dates. Someone determined can get around it.
- The `.exe` is not code-signed, so Windows will warn buyers when they first run it.
- Orders hold names, emails and addresses. They are kept in the encrypted database; delete those you no longer need.

### Owner and tester access keys

`python make_license.py access` (once) makes five keys of 21 letters and digits (grouped 4-4-4-4-5, capitals matter) with no end date, saved in
`~/.falconscan/access-keys.txt`. The project holds only their fingerprints (`backend/access_keys.sha256`), which the desktop
build includes. Give a tester one key; they paste it on the Trial and Premium page or save it as `licence-key.txt` next to
`FalconScan.exe`. A key cannot be cancelled in copies already built: delete its line and rebuild to leave it out of new ones.
Never put the keys themselves in the repository.

**Installing.** The zip holds `Setup.exe`, which copies the program to `%LOCALAPPDATA%\Programs\FalconScan` (no
administrator rights) and adds Desktop and Start menu icons. Windows does not allow a program to pin itself to the taskbar:
right-click the desktop icon, *Show more options*, *Pin to taskbar*. To remove it, delete that folder and the two icons.
