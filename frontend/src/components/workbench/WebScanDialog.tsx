import "./NewApplicationWizard.css";
import "./WebScanDialog.css";
import "../FileDropzone.css";
import { useState, type FormEvent } from "react";
import { api } from "../../api/client";
import { toBase64 } from "../../lib/solutionZip";
import type { Application, FlowFile } from "../../types";

const ENVIRONMENTS = ["Development", "Test", "Production"] as const;
const TIMINGS = [
  { id: "Before release", note: "Check the code and the development or test site before you deploy." },
  { id: "After release", note: "Check the live site once the release is out." },
  { id: "Routine check", note: "A regular check of what is already running." },
] as const;
const REPEATS: [string, number][] = [["Once, now", 0], ["Now, then every hour", 60], ["Now, then every 6 hours", 360], ["Now, then every day", 1440], ["Now, then every week", 10080]];

/** Details the planner filled in from the client's answers. They are suggestions: permission still has to be confirmed here. */
export type WebScanPrefill = { appId: string; urls: Record<string, string>; timing: string; librariesAllowed: boolean };

export type WebScanRequest = { appId: string; name: string; files: FlowFile[]; everyMinutes: number; failOn: string };

type Props = {
  apps: Application[];
  selectedId: string | null;
  /** Repeat scans need the shared database, which is on when sign-in is on. */
  canRepeat: boolean;
  onCancel: () => void;
  onStart: (request: WebScanRequest) => void;
  prefill?: WebScanPrefill;
};

/** Set up a web application scan: the source code, the running site in each environment, or both. */
export default function WebScanDialog({ apps, selectedId, canRepeat, onCancel, onStart, prefill }: Props) {
  const planned = prefill ? apps.find((a) => a.id === prefill.appId) : undefined;
  const found = apps.filter((a) => a.flows.some((f) => String((f.content as { format?: string }).format ?? "").startsWith("web-")));
  const webApps = planned && !found.includes(planned) ? [...found, planned] : found;
  const [appId, setAppId] = useState(planned ? planned.id : webApps.some((a) => a.id === selectedId) ? selectedId! : "");
  const [name, setName] = useState("");
  const [zip, setZip] = useState<File | null>(null);
  const [urls, setUrls] = useState<Record<string, string>>(prefill?.urls ?? {});
  const [timing, setTiming] = useState<string>(prefill?.timing ?? "Before release");
  const [everyMinutes, setEvery] = useState(0);
  const [failOn, setFailOn] = useState("High");
  const [allowed, setAllowed] = useState(false);
  const [libraries, setLibraries] = useState(prefill?.librariesAllowed ?? false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const existing = apps.find((a) => a.id === appId);
  const sites = ENVIRONMENTS.filter((e) => urls[e]?.trim());

  const start = async (event: FormEvent) => {
    event.preventDefault();
    setError("");
    if (!existing && !name.trim()) return setError("Give the application a name.");
    if (!existing && !zip && sites.length === 0) return setError("Add the source code .zip, a site address, or both.");
    const wrong = sites.find((e) => !/^https?:\/\/\S+$/i.test(urls[e].trim()));
    if (wrong) return setError(`The ${wrong} address must start with http:// or https://.`);
    if (sites.length > 0 && !allowed) return setError("Confirm that you own these sites or have permission to test them.");
    setBusy(true);
    try {
      const files: FlowFile[] = [];
      if (zip) {
        const got = await api.extractWeb(zip.name, await toBase64(zip));
        if (!got.flows.length) throw new Error(got.warning ?? "No web application source was found, so nothing was scanned.");
        // One fixed name, so that adding newer code to the same application replaces the old code.
        files.push({ filename: "Web code.json", content: { ...(got.flows[0].content as Record<string, unknown>), ...(libraries ? { libraryLookup: true } : {}) } as FlowFile["content"] });
      }
      for (const environment of sites) {
        files.push({ filename: `Web site (${environment}).json`, content: { format: "web-site", url: urls[environment].trim().split(/[?#]/)[0], environment, phase: timing, authorized: true } });
      }
      onStart({ appId, name: existing?.name ?? name.trim(), files, everyMinutes: canRepeat ? everyMinutes : 0, failOn });
    } catch (e) { setError((e as Error).message); setBusy(false); }
  };

  return (
    <div className="wiz-backdrop">
      <form className="wiz web-scan" role="dialog" aria-label="Web application scan" onSubmit={start} noValidate>
        <div className="wiz-title"><span>Web application scan</span><button type="button" onClick={onCancel} aria-label="Close">✕</button></div>
        <div className="wiz-head">
          <h4>HTML, CSS, JavaScript, TypeScript, React, Next.js, Node and C#/.NET</h4>
          <span className="muted">Give the source code, the site address, or both.</span>
        </div>
        <div className="wiz-body">
          {prefill && <p className="file-warning ok" role="status">Filled in from the client's answers. Check the addresses and timing. You still confirm permission below, and the library check is only ticked because the client allowed it.</p>}
          {webApps.length > 0 && (
            <label className="web-row">Add to
              <select value={appId} onChange={(e) => setAppId(e.target.value)}>
                <option value="">A new application</option>
                {webApps.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
              </select>
            </label>
          )}
          {!existing && <label className="web-row">Application name<input value={name} onChange={(e) => setName(e.target.value)} autoFocus /></label>}

          <fieldset className="wiz-group"><legend>Source code (optional)</legend>
            <input type="file" accept=".zip" aria-label="Source code .zip" onChange={(e) => setZip(e.target.files?.[0] ?? null)} />
            <p className="muted">A .zip of the project folder, including its pipeline files, lock file, any API description (OpenAPI or Swagger) and cloud setup files (Terraform, Bicep, Kubernetes, Dockerfile, Docker Compose). Libraries and build output are skipped. Typed secrets are removed before anything is saved. The code is never run.</p>
            {zip && (
              <>
                <label className="web-confirm"><input type="checkbox" checked={libraries} onChange={(e) => setLibraries(e.target.checked)} />
                  Check libraries (vulnerabilities, maintenance, licences)</label>
                <p className="muted">If ticked, package names, versions and the package system are sent to OSV.dev (known vulnerabilities) and to Google's deps.dev (licences, release dates, deprecation and project health), and the CVE numbers found are sent to FIRST (how likely each is to be exploited). Your code is not sent. If problems are found, the server also downloads CISA's public list of flaws attackers are using, to mark them. The choice is saved with the code, so later scans and repeats send them again. Do not tick it if your package names are confidential.</p>
              </>
            )}
          </fieldset>

          <fieldset className="wiz-group"><legend>Running site addresses (optional)</legend>
            {ENVIRONMENTS.map((e) => (
              <label key={e} className="web-row">{e}
                <input type="url" value={urls[e] ?? ""} placeholder={e === "Production" ? "https://www.your-site.com" : `https://${e === "Test" ? "test" : "dev"}.your-site.com`}
                  onChange={(x) => setUrls({ ...urls, [e]: x.target.value })} />
              </label>
            ))}
            <p className="muted">Read-only checks: no sign-in, no forms and no attack input. Anything after ? or # is dropped, because it can hold a token. A site on your own computer or private network works only after an administrator lists it in FALCON_WEB_PRIVATE_HOSTS on the server.</p>
            {sites.length > 0 && (
              <label className="web-confirm"><input type="checkbox" checked={allowed} onChange={(e) => setAllowed(e.target.checked)} />
                I own these sites or have permission to test them.</label>
            )}
          </fieldset>

          <fieldset className="wiz-group"><legend>When is this scan?</legend>
            {TIMINGS.map((t) => (
              <label key={t.id} className="wiz-radio"><input type="radio" name="timing" checked={timing === t.id} onChange={() => setTiming(t.id)} /> {t.id}: <span className="muted">{t.note}</span></label>
            ))}
          </fieldset>

          <label className="web-row">How often
            <select value={canRepeat ? everyMinutes : 0} disabled={!canRepeat} onChange={(e) => setEvery(Number(e.target.value))}>
              {REPEATS.map(([label, v]) => <option key={v} value={v}>{label}</option>)}
            </select>
          </label>
          {canRepeat && everyMinutes > 0 && (
            <>
              <label className="web-row">Repeat scans fail on
                <select value={failOn} onChange={(e) => setFailOn(e.target.value)}>
                  <option value="High">High</option><option value="Medium">Medium or higher</option><option value="Low">Low or higher</option><option value="none">Report only</option>
                </select>
              </label>
              <p className="muted">Each repeat visits the sites again. It checks the code you uploaded, not newer code: upload it again after changes. The server must stay running.</p>
            </>
          )}
          {!canRepeat && <p className="muted">Repeat scans need sign-in to be on. You can still scan again at any time with ▶ Scan.</p>}
          {error && <div className="file-warning" role="alert"><p>{error}</p></div>}
        </div>
        <div className="wiz-foot">
          <button type="submit" className="primary" disabled={busy}>{busy ? "Reading…" : "Scan"}</button>
          <button type="button" onClick={onCancel}>Cancel</button>
        </div>
      </form>
    </div>
  );
}
