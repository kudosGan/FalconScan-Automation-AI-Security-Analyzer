import type {
  AccountState, AdminUser, AuditEntry, AuditVerify, Bootstrap, DirectoryInfo, Env, Flow, FlowResult, FixResult, PentestConfig, PentestRun, QAssist, QAssistStatus, QDefinition, QPlan, QReport, QState, QStatus, QTemplate, IssueState, License, Order, OrderReceipt, OrderRequest, PlanInfo, LoginInfo, Policy, Role, Rule, ScanRecord,
  ScanResponse, Schedule, SchedulesResponse, SessionUser, SolutionFlows, TicketConfig, TicketLink,
} from "../types";

const wire = (p?: Policy) => (p ? { disabled: p.disabled, severity: p.severity, custom: p.custom ?? [], approved: p.approved ?? [] } : undefined);
const JSON_HEADERS = { "Content-Type": "application/json" };
const json = (body: unknown) => ({ headers: JSON_HEADERS, body: JSON.stringify(body) });

/** Anything that changes something carries this header; the server refuses such requests without it (CSRF protection). */
function withCsrf(init?: RequestInit): RequestInit {
  const method = (init?.method ?? "GET").toUpperCase();
  if (method === "GET" || method === "HEAD") return { ...init, credentials: "same-origin" };
  return { ...init, credentials: "same-origin", headers: { ...(init?.headers as Record<string, string> | undefined), "X-Falcon-CSRF": "1" } };
}

async function failure(r: Response): Promise<Error> {
  const body = await r.json().catch(() => null);
  // A non-JSON 500 from the dev proxy means the backend is not running.
  if (!body && r.status >= 500) return new Error("Cannot reach the backend. Start it with: uvicorn main:app --reload (in the backend folder).");
  return new Error(typeof body?.detail === "string" ? body.detail : r.statusText);
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const r = await fetch(`/api${path}`, withCsrf(init));
  if (r.status === 401) window.dispatchEvent(new Event("falcon:unauthorized"));
  if (!r.ok) throw await failure(r);
  return r.json();
}

export const api = {
  // ---- Power Platform sign-in (Microsoft), unchanged ----
  login: () => request<LoginInfo>("/auth/login", { method: "POST" }),
  status: () => request<{ status: string; user?: string; error?: string }>("/auth/status"),
  logout: () => request<unknown>("/auth/logout", { method: "POST" }),
  environments: () => request<Env[]>("/environments"),
  flows: (env: string, admin: boolean) => request<Flow[]>(`/environments/${env}/flows?admin=${admin}`),
  flow: (env: string, id: string, admin: boolean) => request<unknown>(`/environments/${env}/flows/${id}?admin=${admin}`),
  rules: () => request<Rule[]>("/rules"),
  plans: () => request<PlanInfo>("/plans"),
  order: (order: OrderRequest) => request<OrderReceipt>("/orders", { method: "POST", ...json(order) }),
  orders: () => request<Order[]>("/admin/orders"),
  orderPaid: (id: string) => request<Order[]>(`/admin/orders/${encodeURIComponent(id)}/paid`, { method: "POST" }),
  orderDelete: (id: string) => request<Order[]>(`/admin/orders/${encodeURIComponent(id)}`, { method: "DELETE" }),
  license: () => request<License>("/license"),
  activateLicense: (key: string) => request<License>("/admin/license", { method: "PUT", ...json({ key }) }),
  scanUpload: (files: { filename: string; content: unknown }[], policy?: Policy, signal?: AbortSignal) =>
    request<ScanResponse>("/scan/upload", { method: "POST", signal, ...json({ files, policy: wire(policy) }) }),
  /** Print report HTML to a PDF on the backend (uses the Edge or Chrome installed there). */
  reportPdf: async (html: string): Promise<Blob> => {
    const r = await fetch("/api/report/pdf", withCsrf({ method: "POST", ...json({ html }) }));
    if (r.status === 401) window.dispatchEvent(new Event("falcon:unauthorized"));
    if (!r.ok) throw await failure(r);
    return r.blob();
  },
  /** A CycloneDX list of the libraries in the uploaded code. Nothing leaves the server. */
  sbom: (name: string, documents: unknown[]) => request<{ bom: unknown; components: number; notes: string[] }>("/sbom", { method: "POST", ...json({ name, documents }) }),
  extractWeb: (filename: string, contentBase64: string) =>
    request<SolutionFlows>("/web/extract", { method: "POST", ...json({ filename, contentBase64 }) }),
  extractSolution: (filename: string, contentBase64: string) =>
    request<SolutionFlows>("/solution/extract", { method: "POST", ...json({ filename, contentBase64 }) }),
  fixFlow: (filename: string, content: unknown, policy?: Policy) =>
    request<FixResult>("/fix", { method: "POST", ...json({ filename, content, policy: wire(policy) }) }),
  scan: (environmentId: string, flowIds: string[], admin: boolean, policy?: Policy) =>
    request<ScanResponse>("/scan", { method: "POST", ...json({ environmentId, flowIds, admin, policy: wire(policy) }) }),

  // ---- application accounts and roles ----
  accountState: () => request<AccountState>("/account/state"),
  accountLogin: (username: string, password: string, code = "") =>
    request<{ user?: SessionUser; mfaRequired?: boolean }>("/account/login", { method: "POST", ...json({ username, password, code }) }),
  mfaStart: () => request<{ secret: string; uri: string }>("/account/mfa/start", { method: "POST" }),
  mfaConfirm: (code: string) => request<{ recoveryCodes: string[]; user: SessionUser }>("/account/mfa/confirm", { method: "POST", ...json({ code }) }),
  mfaOff: (password: string, code: string) => request<{ user: SessionUser }>("/account/mfa/off", { method: "POST", ...json({ password, code }) }),
  accountSetup: (username: string, password: string, displayName: string, setupToken: string) =>
    request<{ user: SessionUser }>("/account/setup", { method: "POST", ...json({ username, password, displayName, setupToken }) }),
  accountLogout: () => request<unknown>("/account/logout", { method: "POST" }),
  accountPassword: (current: string, next: string) => request<unknown>("/account/password", { method: "POST", ...json({ current, new: next }) }),

  // ---- administration ----
  adminUsers: () => request<AdminUser[]>("/admin/users"),
  adminResetMfa: (id: number) => request<AdminUser>(`/admin/users/${id}/mfa/reset`, { method: "POST" }),
  adminCreateUser: (u: { username: string; password: string; role: Role; displayName: string }) => request<AdminUser>("/admin/users", { method: "POST", ...json(u) }),
  adminUpdateUser: (id: number, patch: Partial<{ role: Role; active: boolean; password: string; displayName: string; unlock: boolean }>) =>
    request<AdminUser>(`/admin/users/${id}`, { method: "PATCH", ...json(patch) }),
  adminAudit: (action = "", before?: number) =>
    request<{ entries: AuditEntry[]; verify: AuditVerify }>(`/admin/audit?limit=100&action=${encodeURIComponent(action)}${before ? `&before=${before}` : ""}`),

  // ---- shared data ----
  directories: () => request<DirectoryInfo>("/admin/directory"),
  directorySync: () => request<{ checked: number; updated: number; removed: number; errors: string[] }>("/admin/directory/sync", { method: "POST" }),
  directoryTest: (name: string) => request<{ message: string }>(`/admin/directory/${encodeURIComponent(name)}/test`, { method: "POST" }),
  appAccess: (appId: string) => request<{ principals: string[] }>(`/admin/access/${encodeURIComponent(appId)}`),
  setAppAccess: (appId: string, principals: string[]) => request<{ principals: string[] }>(`/admin/access/${encodeURIComponent(appId)}`, { method: "PUT", ...json({ principals }) }),
  reportEvent: (report: string, appId: string, assessmentId: string) => request<unknown>("/data/report-events", { method: "POST", ...json({ report, appId, assessmentId }) }),
  questionnaireTemplates: () => request<QTemplate[]>("/questionnaire/templates"),
  questionnaireTemplate: (id: string) => request<QDefinition>(`/questionnaire/templates/${encodeURIComponent(id)}`),
  questionnaireSave: (id: string, def: unknown) => request<QDefinition>(`/questionnaire/custom/${encodeURIComponent(id)}`, { method: "PUT", ...json(def) }),
  questionnaireImportFile: (def: unknown) => request<QDefinition>("/questionnaire/custom-import", { method: "POST", ...json(def) }),
  questionnaireForm: async (templateId: string, application: string): Promise<Blob> => {
    const r = await fetch("/api/questionnaire/client-form", withCsrf({ method: "POST", ...json({ templateId, application }) }));
    if (!r.ok) throw await failure(r);
    return r.blob();
  },
  questionnaireStatus: () => request<QStatus>("/questionnaire/status"),
  questionnaireApp: (appId: string) => request<{ questionnaire: QState | null; blocked: string | null }>(`/questionnaire/app/${encodeURIComponent(appId)}`),
  questionnaireSend: (appId: string, templateId: string) => request<QState>(`/questionnaire/app/${encodeURIComponent(appId)}`, { method: "PUT", ...json({ templateId }) }),
  questionnaireImport: (appId: string, file: unknown) => request<{ questionnaire: QState; notes: string[] }>(`/questionnaire/app/${encodeURIComponent(appId)}/answers`, { method: "POST", ...json(file) }),
  questionnaireEdit: (appId: string, answers: unknown) => request<{ questionnaire: QState; notes: string[] }>(`/questionnaire/app/${encodeURIComponent(appId)}/answers`, { method: "PATCH", ...json({ answers }) }),
  questionnairePlan: (appId: string) => request<QPlan>(`/questionnaire/app/${encodeURIComponent(appId)}/plan`),
  questionnaireAssistant: () => request<QAssistStatus>("/questionnaire/assistant"),
  questionnaireAssist: (appId: string) => request<QAssist>(`/questionnaire/app/${encodeURIComponent(appId)}/assist`, { method: "POST" }),
  questionnaireNote: (appId: string, text: string, assisted: boolean) => request<QState>(`/questionnaire/app/${encodeURIComponent(appId)}/notes`, { method: "POST", ...json({ text, assisted }) }),
  questionnaireNoteRemove: (appId: string, id: string) => request<QState>(`/questionnaire/app/${encodeURIComponent(appId)}/notes/${encodeURIComponent(id)}`, { method: "DELETE" }),
  questionnaireReport: (appId: string) => request<QReport>(`/questionnaire/app/${encodeURIComponent(appId)}/report`),
  questionnaireOverride: (appId: string, reason: string) => request<QState>(`/admin/questionnaire/override/${encodeURIComponent(appId)}`, { method: "PUT", ...json({ reason }) }),
  questionnaireClearOverride: (appId: string) => request<QState>(`/admin/questionnaire/override/${encodeURIComponent(appId)}`, { method: "DELETE" }),
  questionnairePolicy: (requiredForAll: boolean) => request<{ requiredForAll: boolean }>("/admin/questionnaire/policy", { method: "PUT", ...json({ requiredForAll }) }),
  pentestConfig: () => request<PentestConfig>("/pentest/config"),
  pentestToken: (url: string) => request<{ token: string; address: string }>(`/pentest/token?url=${encodeURIComponent(url)}`),
  pentestRun: (run: PentestRun) => request<{ result: FlowResult }>("/pentest/run", { method: "POST", ...json(run) }),
  bootstrap: () => request<Bootstrap>("/data/bootstrap"),
  saveApp: (app: unknown) => request<unknown>("/data/applications", { method: "POST", ...json(app) }),
  deleteApp: (id: string) => request<unknown>(`/data/applications/${encodeURIComponent(id)}`, { method: "DELETE" }),
  addAssessment: (rec: ScanRecord) => request<ScanRecord>("/data/assessments", { method: "POST", ...json(rec) }),
  completeAssessment: (id: string) => request<unknown>(`/data/assessments/${encodeURIComponent(id)}`, { method: "PATCH" }),
  deleteAssessment: (id: string) => request<unknown>(`/data/assessments/${encodeURIComponent(id)}`, { method: "DELETE" }),
  deleteAllAssessments: () => request<{ deleted: number }>("/data/assessments", { method: "DELETE" }),
  setIssue: (key: string, patch: Partial<Pick<IssueState, "status" | "comment">>) => request<IssueState>("/data/issues", { method: "PUT", ...json({ key, ...patch }) }),
  setPolicy: (p: Policy) => request<Policy>("/data/policy", { method: "PUT", ...json(p) }),
  importBundle: (bundle: unknown) => request<Record<string, number>>("/data/import", { method: "POST", ...json(bundle) }),

  // ---- schedules and tickets ----
  schedules: () => request<SchedulesResponse>("/schedules"),
  createSchedule: (s: { name: string; sourceType: string; sourceRef: string; intervalMinutes: number; failOn: string }) =>
    request<Schedule>("/schedules", { method: "POST", ...json(s) }),
  updateSchedule: (id: number, patch: Partial<{ name: string; intervalMinutes: number; failOn: string; enabled: boolean }>) =>
    request<Schedule>(`/schedules/${id}`, { method: "PATCH", ...json(patch) }),
  deleteSchedule: (id: number) => request<unknown>(`/schedules/${id}`, { method: "DELETE" }),
  runSchedule: (id: number) => request<Schedule>(`/schedules/${id}/run`, { method: "POST" }),
  ticketConfig: () => request<TicketConfig>("/tickets/config"),
  createTicket: (finding: unknown) => request<TicketLink>("/tickets", { method: "POST", ...json(finding) }),
};
