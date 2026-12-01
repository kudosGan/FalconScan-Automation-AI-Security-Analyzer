import type { QAnswers, QDefinition, QPlan, Question } from "../types";

/** Questions that must be kept in every custom questionnaire, because reports and checks depend on them. */
export const CORE_QUESTIONS = ["app_name", "org", "approver", "app_type", "permission_written", "declared_by"];

const list = (v: unknown): string[] => (Array.isArray(v) ? v.map(String) : v ? [String(v)] : []);

/** The questions to show, given the answers so far. This mirrors the rules on the server. */
export function visibleQuestions(def: QDefinition, answers: QAnswers): Question[] {
  const values: QAnswers = { ...answers, ...def.fixed };
  return def.sections.flatMap((s) => s.questions).filter((q) => {
    const c = q.showIf;
    if (!c) return true;
    const got = list(values[c.q]);
    if (c.has && !c.has.some((x) => got.includes(x))) return false;
    if (c.not && (got.length === 0 || c.not.some((x) => got.includes(x)))) return false;
    if (c.notEmpty && got.length === 0) return false;
    return true;
  });
}

export const isEmpty = (v: unknown) => v === undefined || v === null || v === "" || (Array.isArray(v) && v.length === 0);

export function missingQuestions(def: QDefinition, answers: QAnswers): Question[] {
  const values: QAnswers = { ...answers, ...def.fixed };
  return visibleQuestions(def, answers).filter((q) => q.required && isEmpty(values[q.id]));
}

/** What an application's sign-in status means in one line. */
export function planLine(plan: QPlan): string {
  const ready = plan.scans.filter((s) => s.ready).length;
  return `${ready} of ${plan.scans.length} suggested scans are ready. ${plan.warnings.length} warning(s).`;
}

export const slug = (text: string) => text.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 28) || "questionnaire";
export const randomId = (prefix: string) => `${prefix}${Math.random().toString(36).slice(2, 7)}`;
