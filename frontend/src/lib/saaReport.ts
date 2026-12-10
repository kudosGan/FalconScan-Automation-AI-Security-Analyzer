import { logoSrc } from "./logoData";
import { notScannedHtml } from "./report";
import type { FrameworkKey, IssueState, QReport, Rule, ScanRecord } from "../types";
import type { FindingRow } from "./findingRows";
import type { Diff } from "./compare";
import { FRAMEWORKS, controlRows, controlText } from "./controls";
import { ITSG_FAMILIES, checkedControls, coverage, parseProfile } from "./itsgCoverage";

/** Security Assessment and Authorization (SA&A) report and POA&M built from one assessment and its triage state. */
export type SaaMeta = { system: string; organization: string; assessor: string; authorizingOfficial: string; purpose: string;
  /** "summary": an attestation with counts and the POA&M but no finding detail. "full": the whole report, to keep as evidence. */
  detail?: "summary" | "full";
  /** List only High findings in the detail, accepted-risk and POA&M sections; the counts still cover everything. */
  highOnly?: boolean;
  /** Control frameworks to map the findings to; none when empty. */
  frameworks?: FrameworkKey[];
  /** The control list of the ITSG-33 profile assessed against (for example PBMM), pasted as text. Used when ITSG-33 is chosen. */
  itsgProfile?: string;
  /** A name for that profile, such as "PBMM". */
  itsgProfileName?: string };
type IssueOf = (row: FindingRow) => IssueState;

const esc = (s: unknown) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]!));
/** The client's questionnaire as scope and assumptions. A summary attestation carries only the assumptions. */
function questionnaireHtml(qa: QReport | null, assumptionsOnly: boolean): string {
  if (!qa) return "";
  const list = `<h3>Assumptions</h3><ul>${qa.assumptions.map((a) => `<li>${esc(a)}</li>`).join("")}</ul>`
    + (qa.notes?.length ? `<h3>Analyst notes</h3><ul>${qa.notes.map((n) => `<li>${esc(n.text)} <i>(${n.source === "assistant" ? `suggested by a local AI model${n.model ? ` (${esc(n.model)})` : ""}, accepted by ${esc(n.by)}` : `${esc(n.by)}`})</i></li>`).join("")}</ul>` : "");
  if (assumptionsOnly || qa.sections.length === 0) return `<h3>Application questionnaire</h3>${list}`;
  const when = qa.receivedAt ? ` Answers received ${esc(new Date(qa.receivedAt).toLocaleDateString())}.` : "";
  return `<h3>Application questionnaire (scope and assumptions)</h3><p>Answers given by the client in the "${esc(qa.template)}" questionnaire.${when} Falcon Scan has not verified them.</p>`
    + qa.sections.map((s) => `<h4>${esc(s.title)}</h4><table>${s.items.map((i) => `<tr><td style="width:42%">${esc(i.q)}</td><td>${esc(i.a)}</td></tr>`).join("")}</table>`).join("") + list;
}

const LCNC_TITLES: Record<string, string> = {
  "LCNC-SEC-01": "Account Impersonation", "LCNC-SEC-02": "Authorization Misuse", "LCNC-SEC-03": "Data Leakage and Unexpected Consequences",
  "LCNC-SEC-04": "Authentication and Secure Communication Failures", "LCNC-SEC-05": "Security Misconfiguration",
  "LCNC-SEC-06": "Injection Handling Failures", "LCNC-SEC-07": "Vulnerable and Untrusted Components",
  "LCNC-SEC-08": "Data and Secret Handling Failures", "LCNC-SEC-09": "Asset Management Failures",
  "LCNC-SEC-10": "Security Logging and Monitoring Failures",
};
const SEV = ["High", "Medium", "Low"] as const;
const rank = (s: string) => SEV.indexOf(s as (typeof SEV)[number]);
const isOpen = (s: string) => s === "Open" || s === "In progress";
const day = (iso: string) => new Date(iso).toLocaleDateString(undefined, { year: "numeric", month: "long", day: "numeric" });

/** Findings in report order (High first) with a stable report ID. */
function ordered(rows: FindingRow[]) {
  return [...rows].sort((a, b) => rank(a.severity) - rank(b.severity) || a.sink.localeCompare(b.sink) || a.trace - b.trace)
    .map((r, i) => ({ r, id: `F-${String(i + 1).padStart(3, "0")}` }));
}

export function toPoamCsv(record: ScanRecord, rows: FindingRow[], issueOf: IssueOf, rules: Rule[] = []): string {
  const ruleOf = new Map(rules.map((r) => [r.id, r]));
  const head = ["POA&M ID", "Weakness", "Weakness description", "Rule", "CWE", "OWASP", "OWASP LCNC", ...FRAMEWORKS.map((f) => f.label), "Severity", "Flow", "Location", "Status",
    "Recommended remediation", "Responsible party", "Resources required", "Scheduled completion date", "Milestones", "Comments", "Date detected", "Assessment ID"];
  const q = (v: unknown) => `"${String(v ?? "").replace(/"/g, '""')}"`;
  const lines = ordered(rows).filter(({ r }) => isOpen(issueOf(r).status)).map(({ r, id }) =>
    [id.replace("F-", "POAM-"), r.type, r.detail, r.ruleId, r.cwe, r.owasp, r.lcnc || ruleOf.get(r.ruleId)?.lcnc, ...FRAMEWORKS.map((f) => (r.controls ?? ruleOf.get(r.ruleId)?.controls)?.[f.key]?.join(" ") ?? ""), r.severity, r.sink, r.source, issueOf(r).status,
      r.fix.map((t, n) => `${n + 1}. ${t}`).join(" "), "", "", "", "", issueOf(r).comment, record.createdAt.slice(0, 10), record.id].map(q).join(","));
  return "﻿" + [head.map(q).join(","), ...lines].join("\r\n");   // BOM so Excel reads UTF-8
}

export function toSaaHtml(record: ScanRecord, rows: FindingRow[], issueOf: IssueOf, diff: Diff | null, meta: SaaMeta, rules: Rule[] = [], qa: QReport | null = null): string {
  const lcncOf = new Map(rules.map((r) => [r.id, r]));
  rows = rows.map((r) => ({ ...r, lcnc: r.lcnc || lcncOf.get(r.ruleId)?.lcnc || "", controls: r.controls ?? lcncOf.get(r.ruleId)?.controls }));
  const frameworks = FRAMEWORKS.filter((f) => meta.frameworks?.includes(f.key));
  const everything = ordered(rows);                                  // numbering and counts always cover every finding
  const attestation = meta.detail === "summary";
  const highOnly = !!meta.highOnly;
  const items = highOnly ? everything.filter(({ r }) => r.severity === "High") : everything;
  const hiddenCount = everything.length - items.length;
  const results = record.response.results;
  const scanned = results.filter((f) => !f.notScanned);
  const missed = results.length - scanned.length;
  const st = (r: FindingRow) => issueOf(r).status;
  const openAll = everything.filter(({ r }) => isOpen(st(r)));
  const openRows = items.filter(({ r }) => isOpen(st(r)));
  const accepted = items.filter(({ r }) => st(r) === "Accepted risk");
  const fixed = everything.filter(({ r }) => st(r) === "Fixed").length;
  const noise = everything.filter(({ r }) => st(r) === "Noise").length;
  const openBy = (s: string) => openAll.filter(({ r }) => r.severity === s).length;
  const total = (s: string) => rows.filter((r) => r.severity === s).length;
  const system = meta.system.trim() || record.appName || "Not stated";
  const off = record.disabled ?? [];

  const found = openBy("High") > 0
    ? { cls: "bad", text: `Not ready for production: ${openBy("High")} High finding(s) are still open. Remediate them, or accept the risk formally, before the system is promoted.` }
    : openBy("Medium") > 0
      ? { cls: "warn", text: `Conditionally ready: no High findings are open, but ${openBy("Medium")} Medium finding(s) need to be tracked in the POA&M.` }
      : { cls: "ok", text: "No High or Medium findings are open at the time of this assessment." };
  const indicator = !missed ? found : { cls: "bad", text: `Assessment incomplete: ${missed} item(s) were not scanned, so readiness cannot be judged.${
    openBy("High") > 0 ? ` In the files that were scanned, ${openBy("High")} High finding(s) are still open.` : ""}` };

  const flowRows = results.map((f) => {
    const m = f.metadata ?? {};
    return `<tr><td>${esc(f.name)}</td><td>${esc(m["Type"] ?? "")}</td><td>${esc(f.state ?? m["State"] ?? "")}</td><td>${esc(m["Owner"] ?? "Not in export")}</td><td>${f.triggerCount ?? ""} / ${f.actionCount ?? ""}</td><td>${esc(f.connectors.join(", "))}</td><td class="${esc(f.risk)}">${f.notScanned ? "<b>NOT SCANNED</b>" : esc(f.risk)}</td><td>${f.notScanned ? "" : f.findings.length}</td></tr>`;
  }).join("");

  const statuses = ["Open", "In progress", "Fixed", "Accepted risk", "Noise"];
  const sevStatus = SEV.map((s) => `<tr><td class="${s}">${s}</td>${statuses.map((x) => `<td>${rows.filter((r) => r.severity === s && st(r) === x).length}</td>`).join("")}<td><b>${total(s)}</b></td></tr>`).join("");

  const cats = [...new Set(rows.map((r) => r.classification))].sort();
  const catRows = cats.map((c) => `<tr><td>${esc(c)}</td>${SEV.map((s) => `<td>${rows.filter((r) => r.classification === c && r.severity === s).length}</td>`).join("")}<td><b>${rows.filter((r) => r.classification === c).length}</b></td></tr>`).join("");

  const exposure = results.flatMap((f) => (f.connections ?? []).filter((c) => c.thirdParty || c.ai).map((c) =>
    `<tr><td>${esc(f.name)}</td><td>${esc(c.name)}</td><td>${esc(c.publisher)}</td><td>${c.ai ? esc("AI: " + c.ai.provider + (c.ai.microsoft ? " (Microsoft)" : " (third party)")) : "Third party"}</td><td>${esc(c.sensitivity)}</td></tr>`)).join("");
  const flows = results.flatMap((f) => (f.dataFlows ?? []).map((d) =>
    `<tr><td>${esc(f.name)}</td><td>${esc(d.from)} (${esc(d.fromConnector)})</td><td>${esc(d.to)} (${esc(d.toConnector)})</td><td>${esc(d.sensitivity)}</td><td>${d.ai ? "AI service" : d.thirdParty ? "Third party" : ""}</td></tr>`)).join("");

  const detail = items.map(({ r, id }) => {
    const i = issueOf(r);
    return `<tr><td>${id}</td><td class="${r.severity}">${r.severity}</td><td>${esc(i.status)}</td>
<td><b>${esc(r.type)}</b>${r.isNew ? " <b>(new)</b>" : ""}<br><small>${esc(r.ruleId)} · ${esc(r.cwe)} · ${esc(r.owasp)}${r.lcnc ? " · " + esc(r.lcnc) : ""}</small>${frameworks.map((f) => `<br><small>${esc(f.label)}: ${esc(controlText(r.controls, f.key))}</small>`).join("")}</td>
<td>${esc(r.sink)}<br><small>${esc(r.source)}</small></td>
<td>${esc(r.detail)}${r.fix.length ? `<br><b>Recommended remediation:</b><ol>${r.fix.map((t) => `<li>${esc(t)}</li>`).join("")}</ol>` : ""}${i.comment ? `<br><i>Assessor/owner comment: ${esc(i.comment)}${i.updatedAt ? ` (${esc(day(i.updatedAt))})` : ""}</i>` : ""}</td></tr>`;
  }).join("");

  const acceptedRows = accepted.map(({ r, id }) => {
    const i = issueOf(r);
    return `<tr><td>${id}</td><td class="${r.severity}">${r.severity}</td><td>${esc(r.type)}<br><small>${esc(r.sink)} · ${esc(r.source)}</small></td><td>${i.comment ? esc(i.comment) : "<b>No justification recorded</b>"}</td><td>${i.updatedAt ? esc(day(i.updatedAt)) : ""}</td></tr>`;
  }).join("");

  const poam = openRows.map(({ r, id }) => `<tr><td>${id.replace("F-", "POAM-")}</td><td class="${r.severity}">${r.severity}</td><td>${esc(r.type)}<br><small>${esc(r.sink)} · ${esc(r.source)}</small></td><td>${esc(r.fix[0] ?? "See finding " + id)}</td><td></td><td></td><td>${esc(st(r))}</td></tr>`).join("");

  const scopeNote = highOnly && hiddenCount ? ` Sections 5 to 7 list High findings only; ${hiddenCount} Medium and Low finding(s) are counted above but not listed. Run the report with "all findings" to see them.` : "";

  // OWASP Low-Code/No-Code Top 10: which categories Falcon Scan has checks for, and what it found in each.
  const lcncNames = new Map<string, string>();
  const checks = new Map<string, number>();
  for (const r of rules) if (r.lcnc) { lcncNames.set(r.lcnc, r.lcncTitle ?? r.lcnc); checks.set(r.lcnc, (checks.get(r.lcnc) ?? 0) + 1); }
  const lcncRows = [...lcncNames.keys()].sort().length ? Array.from({ length: 10 }, (_, i) => `LCNC-SEC-${String(i + 1).padStart(2, "0")}`).map((code) => {
    const mine = rows.filter((r) => r.lcnc === code);
    const n = checks.get(code) ?? 0;
    return `<tr><td>${code}</td><td>${esc(lcncNames.get(code) ?? LCNC_TITLES[code])}</td><td>${n ? n : "<b>None yet</b>"}</td><td>${mine.length}</td><td class="High">${mine.filter((r) => r.severity === "High" && isOpen(st(r))).length || ""}</td></tr>`;
  }).join("") : "";

  const controlTables = frameworks.map((f) => {
    const body = controlRows(rules, rows, f.key).map((c) => {
      const mine = c.findings;
      const open = (s: string) => mine.filter((r) => r.severity === s && isOpen(st(r))).length || "";
      return `<tr><td>${esc(c.id)}</td><td>${c.checks}</td><td>${mine.length}</td><td class="High">${open("High")}</td><td class="Medium">${open("Medium")}</td><td><small>${esc([...new Set(mine.map((r) => r.ruleId))].join(", "))}</small></td></tr>`;
    }).join("");
    return body ? `<h3>${esc(f.label)}</h3><table><tr><th>Control</th><th>Related checks</th><th>Findings</th><th>Open High</th><th>Open Medium</th><th>Rules with findings</th></tr>${body}</table>` : "";
  }).join("");

  const itsg = frameworks.some((f) => f.key === "itsg") ? itsgHtml(rules, rows, st, meta) : "";

  return `<!doctype html><html><head><meta charset="utf-8"><title>Security Assessment Report: ${esc(system)}</title><style>
body{font:13px/1.5 Segoe UI,Arial,sans-serif;color:#1b2333;margin:28px;max-width:1100px}
h1{font-size:24px;margin:0;color:#06142a}h2{font-size:16px;margin:26px 0 6px;color:#06142a;border-bottom:2px solid #19b8f2;padding-bottom:3px;break-after:avoid}h3{font-size:13px;margin:14px 0 4px}
table{border-collapse:collapse;width:100%;margin:6px 0}th,td{border:1px solid #c9cfdd;padding:5px 8px;text-align:left;vertical-align:top}th{background:#eef3fb}
tr{break-inside:avoid}.kpi{display:flex;gap:10px;margin:10px 0;flex-wrap:wrap}.kpi div{border:1px solid #c9cfdd;padding:8px 14px;border-radius:4px;min-width:90px}.kpi b{font-size:20px;display:block}
td.High,.High{color:#b42318;font-weight:700}td.Medium,.Medium{color:#b54708;font-weight:700}td.Low,.Low{color:#067647;font-weight:700}small{color:#667}td ol{margin:4px 0 0;padding-left:18px}
.banner{padding:10px 14px;border-radius:4px;border:1px solid;margin:10px 0;font-weight:600}.banner.bad{background:#fef3f2;border-color:#fda29b}.banner.warn{background:#fffaeb;border-color:#fec84b}.banner.ok{background:#ecfdf3;border-color:#75e0a7}
.cover{display:flex;align-items:center;gap:14px;margin-bottom:6px}.sign td{height:42px}.pb{break-before:page}.note{color:#555}
@page{margin:14mm}@media print{body{margin:0}}</style></head><body>
<div class="cover"><img src="${logoSrc()}" height="64" alt=""><div><h1>Security Assessment Report</h1><div class="note">Falcon Scan: Automation &amp; AI Security Analyzer</div></div></div>
<table><tr><th>System / application</th><td>${esc(system)}</td><th>Report ID</th><td>${esc(record.id)}</td></tr>
<tr><th>Organization</th><td>${esc(meta.organization || "Not stated")}</td><th>Assessment date</th><td>${esc(day(record.createdAt))}</td></tr>
<tr><th>Assessor</th><td>${esc(meta.assessor || "Not stated")}</td><th>Report generated</th><td>${esc(day(new Date().toISOString()))}</td></tr>
<tr><th>Report type</th><td>${attestation ? "Summary attestation" : "Full report"}</td><th>Findings listed</th><td>${highOnly ? "High only" : "All"}</td></tr>
<tr><th>Authorizing official</th><td>${esc(meta.authorizingOfficial || "Not stated")}</td><th>Scan configuration</th><td>${esc(record.config ?? "Normal scan")}</td></tr></table>
${meta.purpose.trim() ? `<h3>Purpose</h3><p>${esc(meta.purpose)}</p>` : ""}

<h2>1. Executive summary</h2>
<div class="banner ${indicator.cls}">${esc(indicator.text)}</div>
${notScannedHtml(results)}
<div class="kpi"><div><b>${scanned.length}</b>Flows assessed</div><div><b>${rows.length}</b>Findings</div><div><b>${openAll.length}</b>Open</div><div class="High"><b>${openBy("High")}</b>Open High</div><div class="Medium"><b>${openBy("Medium")}</b>Open Medium</div><div class="Low"><b>${openBy("Low")}</b>Open Low</div><div><b>${everything.filter(({ r }) => st(r) === "Accepted risk").length}</b>Accepted risk</div><div><b>${fixed}</b>Fixed</div><div><b>${noise}</b>Noise</div></div>
<p>This indicator comes from an automated static analysis of exported automation definitions. It supports, and does not replace, the judgement of the assessor and the authorizing official.</p>
${diff ? `<p>Compared with the previous assessment of this application: <b>${diff.added}</b> new finding(s), <b>${diff.fixed.length}</b> fixed, <b>${diff.unchanged}</b> unchanged.</p>` : ""}

<h2>2. Scope and method</h2>
<p><b>In scope:</b> ${scanned.length} definition(s) supplied for ${esc(system)} (web application code or live sites, Power Automate cloud flows, model-driven solution components, n8n or Make exports, MCP server configurations, AI agent definitions or RPA files from UiPath, Automation Anywhere or Blue Prism), listed below. <b>Method:</b> static analysis of each trigger, action, connection reference and expression, and for AI files each MCP server, tool, permission and instruction text, against the enabled Falcon Scan rules${off.length ? ` (${off.length} switched off in this configuration: ${esc(off.join(", "))})` : " (none switched off)"}. Uploaded files were not executed and no run history was read.${
    results.some((f) => String(f.metadata?.["Type"] ?? "").startsWith("Live site")) ? " Running websites were checked with read-only requests, without signing in, submitting forms or sending attack input." : ""}</p>
<p><b>Not covered:</b> runtime behaviour, run history and live model behaviour; tenant settings such as data loss prevention policies, sharing and licensing; the identity and permissions of each connection; network and infrastructure controls; and any automation not supplied for this assessment. Findings reflect the exported definitions at the assessment date only.</p>
${questionnaireHtml(qa, meta.detail === "summary")}
<h3>Flows assessed</h3>
<table><tr><th>Flow</th><th>Type</th><th>State</th><th>Owner</th><th>Triggers / actions</th><th>Connectors</th><th>Risk</th><th>Findings</th></tr>${flowRows}</table>

<h2>3. Results summary</h2>
<h3>By severity and triage status</h3>
<table><tr><th>Severity</th>${statuses.map((s) => `<th>${s}</th>`).join("")}<th>Total</th></tr>${sevStatus}</table>
<h3>By category</h3>
<table><tr><th>Category</th><th>High</th><th>Medium</th><th>Low</th><th>Total</th></tr>${catRows || '<tr><td colspan="5">No findings.</td></tr>'}</table>

${lcncRows ? `<h3>OWASP Low-Code/No-Code Top 10</h3>
<table><tr><th>Category</th><th>Risk</th><th>Checks in Falcon Scan</th><th>Findings</th><th>Open High</th></tr>${lcncRows}</table>
<p class="note">"None yet" means Falcon Scan has no check for that risk, so an empty row is not evidence that the risk is absent.</p>` : ""}
${itsg}
${controlTables ? `${controlTables}
<p class="note">Control mapping is indicative and has not been reviewed by an assessor. It shows which controls each finding relates to. A finding does not by itself mean a control has failed, and a control with no findings, or one not listed, has not been shown to be met.</p>` : ""}

<h2>4. Data exposure</h2>
${attestation ? "<p>Not included in a summary attestation. Produce the full report for the detail.</p>" : ""}
${attestation ? "" : exposure ? `<h3>Third-party and AI services used</h3><table><tr><th>Flow</th><th>Connector</th><th>Publisher</th><th>Type</th><th>Data sensitivity</th></tr>${exposure}</table>` : "<p>No third-party or AI connectors were identified.</p>"}
${!attestation && flows ? `<h3>Traced data flows to third-party or AI services</h3><table><tr><th>Flow</th><th>From</th><th>To</th><th>Sensitivity</th><th>Destination</th></tr>${flows}</table>` : ""}

<h2 class="pb">5. Detailed findings</h2>
${attestation ? "<p>Not included in a summary attestation. The findings are counted in section 3 and carried into the POA&amp;M.</p>" : detail ? `<table><tr><th>ID</th><th>Severity</th><th>Status</th><th>Weakness</th><th>Where</th><th>Description and remediation</th></tr>${detail}</table>` : "<p>No findings were raised.</p>"}

<h2>6. Residual risk and accepted risks</h2>
<p>${openAll.length} finding(s) remain open. ${everything.filter(({ r }) => st(r) === "Accepted risk").length} finding(s) are marked as accepted risk${accepted.length ? "; each should have a written justification and an approver" : ""}.${scopeNote}</p>
${acceptedRows ? `<table><tr><th>ID</th><th>Severity</th><th>Weakness</th><th>Justification</th><th>Recorded</th></tr>${acceptedRows}</table>` : ""}

<h2 class="pb">7. Plan of action and milestones (POA&amp;M)</h2>
${scopeNote ? "<p class=\"note\">High findings only.</p>" : ""}${poam ? `<table><tr><th>ID</th><th>Severity</th><th>Weakness</th><th>Planned remediation</th><th>Responsible party</th><th>Scheduled completion</th><th>Status</th></tr>${poam}</table><p class="note">Responsible party and scheduled completion are left blank for the system owner to complete. The same items are available as a CSV export.</p>` : "<p>There are no open findings, so no POA&amp;M items are required.</p>"}

<h2>8. Limitations</h2>
<p>This is an automated, static assessment. Checks on AI agents and MCP servers are configuration reviews; the prompt-injection and data-exposure checks are heuristics based on tool names and descriptions and indicate combinations to review, not proven exploits. CWE and OWASP references${frameworks.length ? " and control numbers" : ""} are indicative mappings to support triage; they are not a compliance certification. A complete authorization decision needs evidence this tool does not collect.</p>

<h2>9. Review and sign-off</h2>
${attestation ? "" : "<p class=\"note\">Full report: store a copy in your evidence repository and reference it in the authorization package.</p>"}
<table class="sign"><tr><th>Role</th><th>Name</th><th>Signature</th><th>Date</th></tr>
<tr><td>Assessor</td><td>${esc(meta.assessor)}</td><td></td><td></td></tr>
<tr><td>System owner</td><td></td><td></td><td></td></tr>
<tr><td>Authorizing official</td><td>${esc(meta.authorizingOfficial)}</td><td></td><td></td></tr></table>
</body></html>`;
}

/** ITSG-33 coverage: each control of the profile, or each control family, and whether this scan gives any evidence for it. */
function itsgHtml(rules: Rule[], rows: FindingRow[], st: (r: FindingRow) => string, meta: SaaMeta): string {
  const profile = parseProfile(meta.itsgProfile ?? "");
  const name = (meta.itsgProfileName ?? "").trim() || "the profile";
  const openOf = (list: FindingRow[], s: string) => list.filter((r) => r.severity === s && isOpen(st(r))).length;
  const caveat = `<p class="note">ITSG-33 is a risk management process. This page shows where an automated scan of the supplied files gives evidence; it does not show that any control is met, and it is not an authorization. "No open findings" means the related checks found nothing in the files scanned. Controls marked "Needs other evidence" are about policy, people, operations, physical security or settings outside the files, and must be assessed another way. The mapping is indicative and has not been reviewed by an assessor.</p>`;
  if (profile.length) {
    const cov = coverage(profile, rules, rows);
    const checked = cov.filter((c) => c.checks > 0);
    const withOpen = checked.filter((c) => c.findings.some((r) => isOpen(st(r))));
    const body = cov.map((c) => {
      const open = c.findings.filter((r) => isOpen(st(r)));
      const status = !c.checks ? "Needs other evidence" : open.length ? `<b>Open findings</b>` : "Checked: no open findings";
      return `<tr><td>${esc(c.id)}</td><td>${status}</td><td>${c.checks || ""}</td><td>${c.findings.length || ""}</td><td class="High">${openOf(c.findings, "High") || ""}</td><td class="Medium">${openOf(c.findings, "Medium") || ""}</td></tr>`;
    }).join("");
    return `<h3>ITSG-33 coverage of ${esc(name)}</h3>
<div class="kpi"><div><b>${profile.length}</b>Controls in ${esc(name)}</div><div><b>${checked.length}</b>With related checks</div><div class="High"><b>${withOpen.length}</b>With open findings</div><div><b>${profile.length - checked.length}</b>Need other evidence</div></div>
<table><tr><th>Control</th><th>Evidence from this scan</th><th>Related checks</th><th>Findings</th><th>Open High</th><th>Open Medium</th></tr>${body}</table>${caveat}`;
  }
  const all = checkedControls(rules);
  const body = ITSG_FAMILIES.map(([fam, title]) => {
    const mine = all.filter((c) => c.startsWith(fam + "-"));
    const found = rows.filter((r) => r.controls?.itsg?.some((c) => c.startsWith(fam + "-")));
    return `<tr><td>${fam}</td><td>${esc(title)}</td><td>${mine.length ? esc(mine.join(", ")) : "<i>Needs other evidence</i>"}</td><td>${found.length || ""}</td><td class="High">${openOf(found, "High") || ""}</td></tr>`;
  }).join("");
  return `<h3>ITSG-33 coverage by control family</h3>
<p>No profile control list was given, so coverage is shown by family. To see each control of the profile you assess against, such as PBMM, paste its control list when making the report.</p>
<table><tr><th>Family</th><th>Name</th><th>Controls Falcon Scan has checks for</th><th>Findings</th><th>Open High</th></tr>${body}</table>${caveat}`;
}
