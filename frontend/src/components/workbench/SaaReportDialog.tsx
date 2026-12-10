import "./SaaReportDialog.css";
import "./NewApplicationWizard.css";
import { useState } from "react";
import { useSession } from "../../context/SessionContext";
import type { SaaMeta } from "../../lib/saaReport";
import { FRAMEWORKS } from "../../lib/controls";
import { parseProfile } from "../../lib/itsgCoverage";

type Props = {
  defaultSystem: string;
  onOpen: (m: SaaMeta) => void;
  onDownload: (m: SaaMeta) => void;
  onPdf: (m: SaaMeta) => void;
  onClose: () => void;
  title?: string;
  systemLabel?: string;
  /** Show the report type and "High findings only" choices (the SA&A report only). */
  withScope?: boolean;
  /** Details from the client's questionnaire. */
  prefill?: Partial<SaaMeta>;
};

const KEY = "falconscan.saa";
const load = (): Partial<SaaMeta> & { assessorFor?: string } => { try { return JSON.parse(localStorage.getItem(KEY) ?? "{}"); } catch { return {}; } };

/** Who the report is for. The people and organization are remembered; the system name follows the assessment. */
export default function SaaReportDialog({ defaultSystem, onOpen, onDownload, onPdf, onClose, title = "SA&A assessment report", systemLabel = "System / application", withScope = false, prefill }: Props) {
  const saved = load();
  const { user } = useSession();
  // A remembered name belongs to the account that typed it; anyone else starts with their own.
  const assessor = (saved.assessorFor === user?.username && saved.assessor) || user?.displayName || "";
  const [m, setM] = useState<SaaMeta>({
    system: prefill?.system || defaultSystem, organization: prefill?.organization || (saved.organization ?? ""), assessor,
    authorizingOfficial: prefill?.authorizingOfficial || (saved.authorizingOfficial ?? ""), purpose: prefill?.purpose ?? "", detail: "full", highOnly: true,
    frameworks: prefill?.frameworks?.length ? prefill.frameworks : ["nist"],
    itsgProfileName: saved.itsgProfileName ?? "", itsgProfile: saved.itsgProfile ?? "",
  });
  const profileCount = parseProfile(m.itsgProfile ?? "").length;
  const set = (k: keyof SaaMeta) => (e: { target: { value: string } }) => setM((c) => ({ ...c, [k]: e.target.value }));
  const remember = () => {
    try { localStorage.setItem(KEY, JSON.stringify({ organization: m.organization, assessor: m.assessor, assessorFor: user?.username, authorizingOfficial: m.authorizingOfficial,
        itsgProfileName: m.itsgProfileName, itsgProfile: m.itsgProfile })); }
    catch { /* storage full: ignore */ }
  };
  const go = (fn: (m: SaaMeta) => void) => () => { remember(); fn(m); onClose(); };

  return (
    <div className="wiz-backdrop">
      <div className="saa" role="dialog" aria-label={title}>
        <div className="wiz-title"><span>{title}</span><button onClick={onClose} aria-label="Close">✕</button></div>
        <div className="saa-body">
          <p className="saa-note">Built from your assessments and triage decisions. Fields left blank print as "Not stated".{prefill?.organization || prefill?.authorizingOfficial ? " System, organisation, authorizing official, purpose and frameworks were filled in from the client's questionnaire: check them." : ""}</p>
          <label>{systemLabel}<input value={m.system} onChange={set("system")} /></label>
          <label>Organization<input value={m.organization} onChange={set("organization")} /></label>
          <label>Assessor<input value={m.assessor} onChange={set("assessor")} /></label>
          <label>Authorizing official<input value={m.authorizingOfficial} onChange={set("authorizingOfficial")} /></label>
          {withScope && (
            <>
              <label>Report type
                <select value={m.detail} onChange={(e) => setM((c) => ({ ...c, detail: e.target.value as SaaMeta["detail"] }))}>
                  <option value="summary">Summary attestation (counts and POA&amp;M, no finding detail)</option>
                  <option value="full">Full report (keep as evidence)</option>
                </select></label>
              <label className="saa-check"><input type="checkbox" checked={!!m.highOnly} onChange={(e) => setM((c) => ({ ...c, highOnly: e.target.checked }))} />
                List High findings only (Medium and Low are still counted)</label>
              <fieldset className="saa-frameworks">
                <legend>Control mapping (indicative)</legend>
                {FRAMEWORKS.map((f) => (
                  <label key={f.key} className="saa-check"><input type="checkbox" checked={!!m.frameworks?.includes(f.key)}
                    onChange={(e) => setM((c) => ({ ...c, frameworks: e.target.checked ? [...(c.frameworks ?? []), f.key] : (c.frameworks ?? []).filter((k) => k !== f.key) }))} />
                    {f.label}</label>
                ))}
              </fieldset>
              {m.frameworks?.includes("itsg") && (
                <fieldset className="saa-frameworks">
                  <legend>ITSG-33 profile (optional)</legend>
                  <label>Profile name<input value={m.itsgProfileName} placeholder="For example PBMM" onChange={set("itsgProfileName")} /></label>
                  <label>Controls in the profile
                    <textarea rows={3} value={m.itsgProfile} placeholder="Paste the profile's control list, for example AC-2, AC-2(1), AC-3 …" onChange={set("itsgProfile")} /></label>
                  <p className="saa-note">{profileCount ? `${profileCount} control(s) read. The report lists each one and whether the scan gives evidence for it.`
                    : "Copy the list from your department's profile, such as PBMM in ITSG-33 Annex 4A. Left empty, the report shows coverage by control family."}</p>
                </fieldset>
              )}
            </>
          )}
          <label>Purpose or notes (optional)<textarea rows={3} value={m.purpose} onChange={set("purpose")} /></label>
        </div>
        <div className="saa-foot">
          <button onClick={onClose}>Cancel</button>
          <button onClick={go(onDownload)}>Download (.html)</button>
          <button onClick={go(onOpen)}>Open (print)</button>
          <button className="primary" onClick={go(onPdf)}>Download PDF</button>
        </div>
      </div>
    </div>
  );
}
