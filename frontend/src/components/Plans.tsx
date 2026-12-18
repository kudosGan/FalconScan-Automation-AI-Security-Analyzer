import "./Plans.css";
import { useEffect, useState } from "react";
import { api } from "../api/client";
import { useSession } from "../context/SessionContext";
import type { License } from "../types";

const PLANS = [
  { id: "trial", label: "Trial", title: "Every feature until the end date",
    points: ["All platforms, checks and reports", "Has a fixed end date (30 days unless agreed otherwise)", "After it ends, saved results can still be read but new scans stop"] },
  { id: "premium", label: "Premium", title: "Every feature for your licensed period",
    points: ["All platforms, checks and reports", "Runs until the licence end date, or with no end date", "Enter the new key to renew; your data stays"] },
] as const;

/** The two plans as tabs, with the licence of this installation and, for an administrator, a place to enter a key. */
export default function Plans() {
  const { staticSite, authEnabled, user, can } = useSession();
  const [tab, setTab] = useState<"trial" | "premium">("trial");
  const [license, setLicense] = useState<License | null>(null);
  const [key, setKey] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    if (staticSite) return;
    api.license().then((l) => { setLicense(l); if (l.plan) setTab(l.plan); }).catch(() => setLicense(null));
  }, [staticSite]);

  const plan = PLANS.find((p) => p.id === tab)!;
  const mayActivate = license?.enforced && (!authEnabled || (user && can("admin")));
  const activate = () => api.activateLicense(key).then((l) => { setLicense(l); setKey(""); setError(""); if (l.plan) setTab(l.plan); }).catch((e) => setError(e.message));

  return (
    <section id="plans" className="band plans">
      <h2>Trial and Premium</h2>
      <div className="plan-tabs" role="tablist">
        {PLANS.map((p) => <button key={p.id} role="tab" aria-selected={tab === p.id} className={tab === p.id ? "on" : ""} onClick={() => setTab(p.id)}>{p.label}</button>)}
      </div>
      <div className="plan-panel" role="tabpanel">
        <h3>{plan.title}{license?.plan === plan.id && <span className={"pill " + (license.active ? "on" : "basic")}>{license.active ? "Your plan" : "Ended"}</span>}</h3>
        <ul>{plan.points.map((t) => <li key={t}>{t}</li>)}</ul>
        {license && <p className={license.active ? "muted" : "error"}>{license.message}</p>}
        {mayActivate && (
          <div className="plan-key">
            <textarea rows={2} value={key} onChange={(e) => setKey(e.target.value)} aria-label="Licence key" placeholder="Paste your licence key" />
            <button className="primary" disabled={!key.trim()} onClick={activate}>Activate</button>
          </div>
        )}
        {error && <p className="error">{error}</p>}
      </div>
    </section>
  );
}
