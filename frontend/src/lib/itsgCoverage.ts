import type { Rule } from "../types";
import type { FindingRow } from "./findingRows";

/** The security control families of ITSG-33 Annex 3A, in catalogue order. */
export const ITSG_FAMILIES: [string, string][] = [
  ["AC", "Access Control"], ["AT", "Awareness and Training"], ["AU", "Audit and Accountability"],
  ["CA", "Security Assessment and Authorization"], ["CM", "Configuration Management"], ["CP", "Contingency Planning"],
  ["IA", "Identification and Authentication"], ["IR", "Incident Response"], ["MA", "Maintenance"], ["MP", "Media Protection"],
  ["PE", "Physical and Environmental Protection"], ["PL", "Planning"], ["PS", "Personnel Security"], ["RA", "Risk Assessment"],
  ["SA", "System and Services Acquisition"], ["SC", "System and Communications Protection"], ["SI", "System and Information Integrity"],
];

/** "AC-02 (05)", "ac-2(5)" and "AC-2(5)" all become "AC-2(5)". */
export function normalizeControl(id: string): string | null {
  const m = /^\s*([A-Za-z]{2})-0*(\d{1,3})\s*(?:\(\s*0*(\d{1,3})\s*\))?\s*$/.exec(id);
  return m ? `${m[1].toUpperCase()}-${m[2]}${m[3] ? `(${m[3]})` : ""}` : null;
}

/** The control numbers in pasted text (a list, a table copied from a document, or comma-separated), in order, once each. */
export function parseProfile(text: string): string[] {
  const out: string[] = [];
  for (const m of text.matchAll(/\b([A-Za-z]{2})-0*(\d{1,3})(?:\s*\(\s*0*(\d{1,3})\s*\))?/g)) {
    const id = normalizeControl(m[0]);
    if (id && ITSG_FAMILIES.some(([f]) => id.startsWith(f + "-")) && !out.includes(id)) out.push(id);
  }
  return out;
}

export type Coverage = { id: string; checks: number; findings: FindingRow[] };

/** For each control: how many Falcon Scan rules relate to it, and this assessment's findings under it. */
export function coverage(ids: string[], rules: Rule[], rows: FindingRow[]): Coverage[] {
  const checks = new Map<string, number>();
  for (const r of rules) for (const c of r.controls?.itsg ?? []) checks.set(c, (checks.get(c) ?? 0) + 1);
  return ids.map((id) => ({ id, checks: checks.get(id) ?? 0, findings: rows.filter((r) => r.controls?.itsg?.includes(id)) }));
}

/** Every ITSG-33 control any Falcon Scan rule relates to, sorted. */
export function checkedControls(rules: Rule[]): string[] {
  return [...new Set(rules.flatMap((r) => r.controls?.itsg ?? []))].sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
}
