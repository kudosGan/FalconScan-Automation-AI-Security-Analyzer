import "./Landing.css";
import { useEffect } from "react";
import AppLink, { LIVE_APP, LOCAL_APP } from "../components/AppLink";
import Logo from "../components/Logo";
import SiteHeader from "../components/SiteHeader";
import { BRAND, TUTORIAL_URL } from "../brand";
import { useSession } from "../context/SessionContext";
import PencilIcon, { type IconName } from "../components/PencilIcon";

// "Full" means every item of the named public standard has at least one rule and a test; "standard" names it on the card.
const platforms: { title: string; status: string; text: string; standard?: string }[] = [
  { title: "Power Automate", status: "Full", standard: "OWASP Low-Code/No-Code Top 10: 10 of 10 categories checked", text: "Cloud flows and solution .zip files: triggers, actions, connectors, secrets, data flow and DLP policy." },
  { title: "Model-driven apps", status: "Full", standard: "OWASP Low-Code/No-Code Top 10: 10 of 10 categories checked", text: "Power Platform solutions: security roles, sensitive columns, auditing, form scripts, plug-in registration and environment variables." },
  { title: "UiPath", status: "Full", standard: "OWASP Low-Code/No-Code Top 10: 10 of 10 categories checked", text: "project.json, .xaml workflows and .nupkg packages: credentials, insecure calls, logging and dependencies." },
  { title: "n8n and Make", status: "Full", standard: "OWASP Low-Code/No-Code Top 10: 10 of 10 categories checked", text: "Workflow exports: open webhooks, hard-coded secrets, plain HTTP, disabled TLS checks, shell and code steps, SQL built from data and AI services." },
  { title: "Web applications", status: "Full", standard: "OWASP Top 10 (2021): 10 of 10 categories checked; design review (A04) needs other evidence",
    text: "JavaScript/TypeScript, C#, Python (Flask, Django, FastAPI), Java (Spring), PHP (Laravel) and Go code: injection, access control, unsafe deserialization, path traversal, SSRF, weak crypto and tokens, sign-in and cookie settings, error handling, logging and possible backdoors, followed through variables. Plus the library check, package and build pipeline checks and read-only checks of running sites. Other languages are reported as not scanned." },
  { title: "Desktop applications", status: "Full", standard: "OWASP Desktop App Security Top 10 (2021): 10 of 10 checked in source, on made-up code so far",
    text: "C#, Java and C/C++ source: injection from screen input, passwords, secrets, weak encryption, administrator rights, build protections, unsafe functions, outside addresses, third-party services and libraries built in. Running-computer settings, code signing of the built program and memory faults need other evidence. Add the source .zip under web applications." },
  { title: "API description files", status: "Full", standard: "OWASP API Security Top 10 (2023): 10 of 10 covered",
    text: "OpenAPI and Swagger files: access to other people's records, admin actions, weak sign-in, fields callers should not set, secret fields in answers, size and rate limits, addresses the server may call, error details, old versions and unchecked webhooks." },
  { title: "Cloud setup files", status: "Full", standard: "CIS AWS and Azure Foundations, OWASP Kubernetes Top 10 (2022), CIS Docker Benchmark section 4",
    text: "Terraform, Bicep, Kubernetes, Dockerfile and Docker Compose: open networks and storage, weak encryption and passwords, full permissions, audit logging, key rotation, backups, updates, metadata v1, risky RBAC, network policies, root and privileged containers, and secrets in images. Every item a file can show is checked; 7 account or process items need other evidence." },
  { title: "Libraries and parts list", status: "Full", standard: "OWASP Top 10 Open Source Software Risks (2023): 9 of 10 checked, 1 needs other evidence",
    text: "npm, NuGet, Python, Java, Go, Ruby, PHP and Rust: known vulnerabilities with patch advice, flaws attackers are using and how likely each is to be exploited, deprecated and unmaintained packages, old versions, licences, immature projects, typo and look-alike names, install scripts and unpinned versions, plus a parts list (SBOM). Online parts run only when chosen." },
  { title: "MCP servers and AI agents", status: "Full", standard: "OWASP Low-Code/No-Code Top 10: 10 of 10 categories checked; also AI agent risks such as prompt injection and excessive agency", text: "MCP configs and agent definitions: risky tools, auto-approval, exposed secrets and unsafe prompts." },
  { title: "Automation Anywhere and Blue Prism", status: "Full", standard: "OWASP Low-Code/No-Code Top 10: 10 of 10 categories checked, on made-up exports so far",
    text: "Bots and processes: hard-coded secrets and http:// addresses, named accounts, powerful system actions, data sent to personal mailboxes or file-sharing services, certificate checks switched off, ignored errors, queries built from variables, code downloaded at run time, test addresses and logging. Not yet tried on real exports." },
];

const risks: { icon: IconName; title: string; text: string }[] = [
  { icon: "search", title: "Hard-coded secrets", text: "Keys, passwords and tokens left in definitions, with the value hidden in the report." },
  { icon: "chart", title: "Data leakage", text: "Sensitive data sent to the wrong connector, and connector policy breaches." },
  { icon: "puzzle", title: "Destructive actions", text: "Delete, run-anything and auto-approved tools that can do damage unattended." },
  { icon: "link", title: "Insecure connections", text: "Plain HTTP, disabled certificate checks and unprotected inputs and outputs." },
];

const needs: { icon: IconName; title: string; text: string }[] = [
  { icon: "link", title: "Release gate", text: "A command-line check that stops a release when blocking findings remain. Waivers need a reason and an expiry." },
  { icon: "puzzle", title: "Fix guidance and auto-fix", text: "Each finding explains the fix. A few mechanical problems can be corrected in a copy of the file." },
  { icon: "chart", title: "Assessment reports", text: "SA&A report, POA&M spreadsheet, executive summary and PDF, with indicative links to NIST, ISO 27001, SOC 2, CIS, PCI DSS, HIPAA and ITSG-33 controls." },
  { icon: "search", title: "Shared workspace", text: "Sign-in with roles, an audit log, scheduled scans and tickets in Jira or Azure DevOps." },
];

export default function Landing() {
  const { authEnabled, user, staticSite } = useSession();
  const local = staticSite && (!LIVE_APP || LOCAL_APP);      // this public website has no application of its own behind it
  const cta = staticSite && !LIVE_APP ? { to: "#local", text: "Run it on your PC" } : !authEnabled || user ? { to: "/workbench", text: "Open workbench" } : { to: "/login", text: "Login to start scanning" };
  // Coming from another page with an address such as /#how, the section exists only after this page is drawn.
  useEffect(() => { if (window.location.hash) document.getElementById(window.location.hash.slice(1))?.scrollIntoView(); }, []);
  return (
    <div className="site">
      <SiteHeader />
      <section className="hero">
        <Logo size={90} />
        <h1>{BRAND.name}</h1>
        <p className="tagline">{BRAND.tagline}</p>
        <p className="statement">{BRAND.statement}</p>
        <p>Check automations, AI agents, web applications, API description files and cloud setup files for hard-coded secrets, insecure connections, risky actions and known library flaws. Get a fix for each finding, and reports for approval before go-live.</p>
        <AppLink className="btn big" to={cta.to}>{cta.text}</AppLink>{" "}
        <a className="btn big ghost" href="#platforms">See what it scans</a>{" "}
        <a className="btn big ghost" href={TUTORIAL_URL} target="_blank" rel="noopener noreferrer">Tutorial: learn Falcon Scan</a>
        {staticSite && LOCAL_APP && <p className="hero-note">Login opens Falcon Scan running on your own PC. Not installed yet? See <a href="#local">Run it on your PC</a>.</p>}
      </section>

      <section id="platforms" className="band">
        <h2>What it scans</h2>
        <p className="legend muted"><span className="pill full">Full</span> every category of the named public standard has rules and tests. What a file cannot show is listed as needing other evidence, and a card says so when it has only been tried on made-up files.</p>
        <div className="cards">
          {platforms.map((p) => (
            <div key={p.title} className="card">
              <span className={"pill " + (p.status === "Full" ? "full" : p.status === "Active" || p.status === "New" ? "on" : "basic")}>{p.status}</span>
              <h3>{p.title}</h3>
              {p.standard && <p className="standard">{p.standard}</p>}
              <p className="muted">{p.text}</p>
            </div>
          ))}
        </div>
      </section>

      <section id="risks" className="band alt">
        <h2>The risks it looks for</h2>
        <div className="cards">
          {risks.map((f) => (
            <div key={f.title} className="card">
              <div className="icon"><PencilIcon name={f.icon} size={40} /></div>
              <h3>{f.title}</h3>
              <p className="muted">{f.text}</p>
            </div>
          ))}
        </div>
      </section>

      <section id="needs" className="band">
        <h2>From finding to approval</h2>
        <div className="cards">
          {needs.map((f) => (
            <div key={f.title} className="card">
              <div className="icon"><PencilIcon name={f.icon} size={40} /></div>
              <h3>{f.title}</h3>
              <p className="muted">{f.text}</p>
            </div>
          ))}
        </div>
      </section>

      <section id="how" className="band alt steps">
        <h2>How it works</h2>
        <ol>
          <li>{local ? "Start it on your PC" : "Sign in"}</li><li>Upload files or a solution .zip</li><li>Review findings and fixes</li><li>Report or gate the release</li>
        </ol>
        <p className="muted">Falcon Scan never runs your automations or uploaded code. Automations are scanned from exported files. A web site is visited only when you give its address and confirm you may test it, using read-only requests.</p>
        <AppLink className="btn big" to={cta.to}>{cta.text}</AppLink>
      </section>
      {local && (
        <section id="local" className="band steps">
          <h2>Runs on your own computer</h2>
          <p className="muted">Falcon Scan is not hosted online. You run it on your own Windows computer, so your exported files never leave it. Your team can also run its checks on every change with a GitHub Actions pipeline that calls the same command-line scanner and stops a release when blocking findings remain. The Tutorial explains each step.</p>
          <a className="btn big" href={TUTORIAL_URL} target="_blank" rel="noopener noreferrer">Tutorial: learn Falcon Scan</a>
        </section>
      )}
      <footer className="site-foot">{BRAND.name}&trade; is a proprietary software application developed and owned by MurphyGAN. &copy; {new Date().getFullYear()} MurphyGAN. All rights reserved.</footer>
    </div>
  );
}
