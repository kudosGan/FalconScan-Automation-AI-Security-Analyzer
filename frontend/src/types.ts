export type Severity = "High" | "Medium" | "Low";
export type Risk = Severity | "Unknown";

export type Env = { id: string; displayName: string; type: string; isDefault: boolean };
export type Flow = { id: string; displayName: string; state: string; lastModifiedTime: string; creator: string };
export type LoginInfo = { user_code: string; verification_uri: string };

export type Finding = {
  severity: Severity; ruleId: string; title: string; detail: string; location: string; jsonPath?: string[]; fix?: string[];
  cwe?: string | null; owasp?: string | null; owaspApi?: string | null; lcnc?: string | null; controls?: Controls | null; category?: string; fingerprint?: string;
  alternative?: { title: string; steps: string[] } | null;
  example?: { before: string; after: string } | null;
};
export type Connection = {
  connector: string; name: string; publisher: string; category: string; thirdParty: boolean;
  destination: string; direction: string; sensitivity: "High" | "Medium" | "Low"; dataTypes: string[];
  ai: { provider: string; microsoft: boolean } | null; target: string | null; why: string;
};
export type DataFlow = {
  from: string; to: string; fromConnector: string; toConnector: string;
  sensitivity: string; thirdParty: boolean; ai: boolean; via: string;
};
export type Step = {
  connection?: Connection | null;
  id: string; kind: "trigger" | "action" | "flow"; name: string; type: string; path: string;
  depth: number; connector: string | null; json: unknown; findings: Finding[];
};
export type FlowResult = {
  steps?: Step[];
  dataFlows?: DataFlow[];
  connections?: (Pick<Connection, "connector" | "name" | "publisher" | "thirdParty" | "sensitivity" | "ai"> & { usedBy: string[] })[];
  metadata?: Record<string, string | number | null>;
  flowId: string; name: string; state?: string; connectors: string[];
  triggerCount?: number; actionCount?: number; findings: Finding[];
  risk: Risk; score: number; error?: string; notScanned?: boolean;
};
export type ScanResponse = { environmentId: string; results: FlowResult[] };

export type ScanRecord = {
  id: string; createdAt: string; source: "upload" | "live" | "scheduled"; response: ScanResponse; completed: boolean; createdBy?: string;
  appId?: string; appName?: string; config?: string; disabled?: string[];
};

export type FlowFile = { filename: string; content: unknown };
export type Application = {
  id: string; name: string; description: string; workingDir: string; createdAt: string; flows: FlowFile[];
};

export type Rule = {
  id: string; title: string; severity: Severity; category: string;
  cwe: string | null; owasp: string | null; owaspApi?: string | null; description: string;
  /** OWASP Low-Code/No-Code Top 10 category, e.g. LCNC-SEC-08, and its name. */
  lcnc?: string; lcncTitle?: string; controls?: Controls;
};
/** A named scan configuration: which rules run and any severity overrides. */
/** A word or phrase that must not appear in an automation file. Plain text, matched without regard to capitals. */
export type CustomRule = { id: string; title: string; severity: Severity; text: string; fix: string; enabled: boolean };
export type Policy = { name: string; disabled: string[]; severity: Record<string, Severity>; custom?: CustomRule[]; approved?: string[] };

export type License = { enforced: boolean; plan: "trial" | "premium" | null; name: string; ends: string | null; daysLeft: number | null; active: boolean; message: string; warning: string };

export type PlanInfo = { selling: boolean; downloadReady: boolean };
export type OrderRequest = { buyer: "individual" | "organisation"; period: "monthly" | "yearly"; product: "browser" | "desktop";
  organisation: string; name: string; email: string; phone: string; address: string; country: string };
export type OrderReceipt = { id: string; amount: number; currency: string; period: string; seats: number; product: string; email: string };
export type Order = OrderRequest & { id: string; created: string; seats: number; amount: number; currency: string; paid: string | null;
  ends: string | null; keys: string[]; emailed: string | null; emailError: string; daysLeft: number | null; state: string };

export type IssueStatus = "Open" | "In progress" | "Fixed" | "Accepted risk" | "Noise";
export const ISSUE_STATUSES: IssueStatus[] = ["Open", "In progress", "Fixed", "Accepted risk", "Noise"];
export type IssueState = { status: IssueStatus; comment: string; updatedAt: string };

export type SolutionFlows = { flows: { filename: string; content: unknown }[]; skipped: { file: string; reason: string }[];
  /** Present when nothing at all could be read from the zip. */
  warning?: string };

type Counts = { total: number; High: number; Medium: number; Low: number };
export type FixResult = {
  content: unknown;
  applied: { ruleId: string; title: string; location: string; change: string }[];
  skipped: { ruleId: string; title: string; reason: string; count: number }[];
  before: Counts; after: Counts;
};

// ---- accounts, shared data, schedules and tickets ----
export type Role = "viewer" | "assessor" | "admin";
export type SessionUser = { id: number; username: string; displayName: string; role: Role; source?: string;
  /** Two-step sign-in is on for this account. */ mfa?: boolean;
  /** The server requires two-step sign-in for this account and it is not set up yet: nothing else works until it is. */ mfaSetupRequired?: boolean };
export type AccountState = { authEnabled: boolean; setupRequired: boolean; github?: boolean; directory?: boolean; user: SessionUser | null;
  /** Why GitHub sign-in is off: names of settings the server cannot see (never values). Sent only before the first account exists. */
  githubHint?: { missing: string[]; empty: string[]; similar: string[] } };
export type AdminUser = SessionUser & { active: boolean; createdAt: string | null; lastLogin: string | null; locked: boolean; groups?: string[]; directoryStatus?: string };
export type DirectoryInfo = {
  directories: { name: string; type: string; server: string; encrypted: boolean; groupRules: { group: string; role: Role }[] }[];
  problem: string | null; syncMinutes: number;
};
export type PentestConfig = { enabled: boolean; targets: string[]; proofPath: string };
/** Sign-in details for one run only. They are sent to the Falcon Scan server, used, and not saved. */
export type PentestSignIn = {
  type: "none" | "cookie" | "bearer" | "form" | "json"; value?: string; username?: string; password?: string;
  loginPage?: string; userField?: string; passwordField?: string; tokenField?: string; checkPage?: string; checkText?: string;
};
export type PentestRun = {
  url: string; pages: string[]; environment: string; confirmed: boolean; kind: "probes" | "access"; signIn?: PentestSignIn; secondSignIn?: PentestSignIn;
};
export type AuditEntry = { id: number; ts: string; actor: string; role: string; action: string; target: string; detail: Record<string, unknown>; ip: string; hash: string };
export type AuditAnchors = { configured: boolean; checked: number; last: string | null; lastId: number | null; problem: string | null; brokenAt: number | null };
export type AuditVerify = { ok: boolean; checked: number; brokenAt: number | null; head: string; anchors?: AuditAnchors };
export type Schedule = {
  id: number; name: string; sourceType: "application" | "folder"; sourceRef: string; intervalMinutes: number; failOn: string; enabled: boolean;
  nextRun: number; lastRun: number | null; lastStatus: string; lastAssessmentId: string | null; createdBy: string; createdAt: string;
};
export type SchedulesResponse = { schedules: Schedule[]; folderSchedules: boolean; scanRootName: string | null; minIntervalMinutes: number };
export type TicketLink = { system: string; id: string; url: string; createdAt: string; createdBy: string };
export type TicketConfig = { configured: boolean; system: string | null; target: string | null; problem: string | null };
export type Bootstrap = {
  applications: Application[]; assessments: ScanRecord[]; issues: Record<string, IssueState & { updatedBy?: string }>;
  policy: Policy; tickets: Record<string, TicketLink>;
};

/** Related controls per framework, as control numbers. Indicative mappings, not a compliance result. */
export type FrameworkKey = "nist" | "iso" | "soc2" | "cis" | "pci" | "hipaa" | "itsg";
export type Controls = Record<FrameworkKey, string[]>;

// ---- questionnaires ----
export type QType = "text" | "longtext" | "choice" | "multi" | "yesno" | "date";
export type Question = {
  id: string; label: string; type: QType; required: boolean; options?: string[]; help?: string; hidden?: boolean; types?: string[];
  showIf?: { q: string; has?: string[]; not?: string[]; notEmpty?: boolean };
};
export type QSection = { id: string; title: string; intro: string; questions: Question[] };
export type QDefinition = { format: string; version: number; id: string; revision: number; name: string; description: string; base: string; builtin: boolean; fixed: Record<string, string[]>; sections: QSection[] };
export type QTemplate = { id: string; name: string; description: string; builtin: boolean };
export type QAnswers = Record<string, string | string[]>;
export type QState = {
  appId: string; status: string; definition: QDefinition; answers: QAnswers; digest: string; complete: boolean; missing: { id: string; label: string }[];
  notes: QNote[]; visible: string[]; sentAt: string | null; receivedAt: string | null; updatedAt: string; updatedBy: string; override: { reason: string; by: string; at: string } | null;
};
export type QPlan = {
  appId: string; complete: boolean; missing: { id: string; label: string }[]; override: { reason: string; by: string; at: string } | null;
  scans: { id: string; title: string; ready: boolean; why: string }[]; warnings: string[]; note: string;
  webScan: { name: string | null; urls: Record<string, string>; timing: string; librariesAllowed: boolean } | null;
  saa: { system: string | null; organization: string | null; authorizingOfficial: string | null; purpose: string }; frameworks: string[];
};
export type QStatus = { requiredForAll: boolean; apps: Record<string, { status: string; complete: boolean; missing: number; overridden: boolean; template: string; reason: string | null }> };
export type QReport = {
  template: string; status: string; receivedAt: string | null; sections: { title: string; items: { q: string; a: string }[] }[]; assumptions: string[];
  notes: { text: string; by: string; source: "analyst" | "assistant"; model: string }[];
};
export type QNote = { id: string; text: string; by: string; at: string; source: "analyst" | "assistant"; model: string };
export type QAssistStatus = { enabled: boolean; model: string | null; problem: string | null };
export type QAssist = {
  model: string; read: number; seconds: number; dropped: number; questions: string[];
  observations: { kind: "technology" | "risk" | "missing_detail" | "instruction_in_answer"; answerId: string; quote: string; why: string }[];
};
