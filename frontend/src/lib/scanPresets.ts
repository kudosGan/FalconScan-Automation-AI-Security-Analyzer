import type { Rule } from "../types";

/** OWASP Low-Code/No-Code categories about data: 03 data leakage, 08 data and secret handling. */
const DATA_CATEGORIES = new Set(["LCNC-SEC-03", "LCNC-SEC-08"]);

/** Whether a rule runs in the "Secrets, data & AI" preset. It goes by what the rule is about, not by a list of platforms,
 *  so the secret and data checks of a newly added platform are included without changing this. */
export const inSecretsDataAi = (r: Rule) =>
  DATA_CATEGORIES.has(r.lcnc ?? "") || r.id.startsWith("AG-") || /^PA-(CON|AI)-/.test(r.id);
