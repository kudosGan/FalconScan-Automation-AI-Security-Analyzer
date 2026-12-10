import type { Controls, FrameworkKey, Rule } from "../types";
import type { FindingRow } from "./findingRows";

/** The control frameworks the backend maps rules to (backend/controls.py). The mappings are indicative. */
export const FRAMEWORKS: { key: FrameworkKey; label: string }[] = [
  { key: "nist", label: "NIST 800-53 Rev. 5" },
  { key: "iso", label: "ISO 27001:2022 Annex A" },
  { key: "soc2", label: "SOC 2 (TSC)" },
  { key: "cis", label: "CIS Controls v8" },
  { key: "pci", label: "PCI DSS v4.0.1" },
  { key: "hipaa", label: "HIPAA Security Rule" },
  { key: "itsg", label: "ITSG-33 Annex 3A" },
];

export const controlText = (c: Controls | null | undefined, key: FrameworkKey) => c?.[key]?.join(", ") || "—";

/** Every control of one framework that has a finding: how many rules relate to it, and the findings under it. */
export function controlRows(rules: Rule[], rows: FindingRow[], key: FrameworkKey) {
  const checks = new Map<string, number>();
  for (const r of rules) for (const id of r.controls?.[key] ?? []) checks.set(id, (checks.get(id) ?? 0) + 1);
  const found = new Map<string, FindingRow[]>();
  for (const row of rows) for (const id of row.controls?.[key] ?? []) found.set(id, [...(found.get(id) ?? []), row]);
  return [...found.keys()].sort((a, b) => a.localeCompare(b, undefined, { numeric: true }))
    .map((id) => ({ id, checks: checks.get(id) ?? 0, findings: found.get(id)! }));
}
