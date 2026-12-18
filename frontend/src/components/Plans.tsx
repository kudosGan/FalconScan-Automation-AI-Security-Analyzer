import "./Plans.css";
import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import prices from "../../../backend/prices.json";
import { api } from "../api/client";
import { useSession } from "../context/SessionContext";
import type { License, PlanInfo } from "../types";
import OrderForm, { type Choice } from "./OrderForm";

const PLANS = [
  { id: "trial", label: "Trial", title: "Every feature until the end date",
    points: ["All platforms, including desktop applications (C#, Java, C/C++), with every check and report",
      "Has a fixed end date (30 days unless agreed otherwise)", "After it ends, saved results can still be read but new scans stop"] },
  { id: "premium", label: "Premium", title: "Every feature for your licensed period",
    points: ["All platforms, including desktop applications (C#, Java, C/C++), with every check and report",
      "Use it in the browser or download the Windows desktop app", "Paid monthly or yearly by invoice; you are reminded before it ends"] },
] as const;

const BUYERS = ["individual", "organisation"] as const;
const money = (n: number) => `${prices.currency} $${n.toLocaleString("en-CA")}`;

/** The two plans as tabs: prices and the order form for Premium, and this installation's licence with a place to enter a key. */
export default function Plans() {
  const { staticSite, authEnabled, user, can } = useSession();
  const [tab, setTab] = useState<"trial" | "premium">("trial");
  const [license, setLicense] = useState<License | null>(null);
  const [info, setInfo] = useState<PlanInfo | null>(null);
  const [choice, setChoice] = useState<Choice>({ buyer: "individual", period: "yearly" });
  const [key, setKey] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    if (staticSite) return;
    api.license().then((l) => { setLicense(l); if (l.plan) setTab(l.plan); }).catch(() => setLicense(null));
    api.plans().then(setInfo).catch(() => setInfo(null));
  }, [staticSite]);

  const plan = PLANS.find((p) => p.id === tab)!;
  const isAdmin = !authEnabled || Boolean(user && can("admin"));
  const activate = () => api.activateLicense(key).then((l) => {
    setLicense(l); setKey(""); setError(""); if (l.plan) setTab(l.plan); window.dispatchEvent(new Event("falcon:license"));
  }).catch((e) => setError(e.message));

  return (
    <section id="plans" className="band plans">
      <h2>Trial and Premium</h2>
      <div className="plan-tabs" role="tablist">
        {PLANS.map((p) => <button key={p.id} role="tab" aria-selected={tab === p.id} className={tab === p.id ? "on" : ""} onClick={() => setTab(p.id)}>{p.label}</button>)}
      </div>
      <div className="plan-panel" role="tabpanel">
        <h3>{plan.title}{license?.plan === plan.id && <span className={"pill " + (license.active ? "on" : "basic")}>{license.active ? "Your plan" : "Ended"}</span>}</h3>
        <ul>{plan.points.map((t) => <li key={t}>{t}</li>)}</ul>
        {tab === "premium" && (
          <div className="plan-prices">
            {BUYERS.map((id) => {
              const p = prices.plans[id];
              return (
                <div key={id} className="plan-price">
                  <strong>{p.label}</strong>
                  <span className="muted">{p.seats === 1 ? "1 licence" : `${p.seats} licences`}</span>
                  {(["monthly", "yearly"] as const).map((period) => (
                    <button key={period} disabled={!info?.selling} onClick={() => setChoice({ buyer: id, period })}>
                      {money(p[period])} {period === "monthly" ? "a month" : "a year"}
                    </button>
                  ))}
                </div>
              );
            })}
          </div>
        )}
        {tab === "premium" && staticSite && <p className="muted">Ordering is not available on this public page yet.</p>}
        {tab === "premium" && info?.selling && <OrderForm choice={choice} />}
        {license && <p className={license.active ? "muted" : "error"}>{license.message}</p>}
        {license?.enforced && isAdmin && (
          <div className="plan-key">
            <textarea rows={2} value={key} onChange={(e) => setKey(e.target.value)} aria-label="Licence key" placeholder="Paste your licence key" />
            <button className="primary" disabled={!key.trim()} onClick={activate}>Activate</button>
          </div>
        )}
        {error && <p className="error">{error}</p>}
        {info?.selling && isAdmin && <p><Link to="/orders">Orders and payments (administrator)</Link></p>}
      </div>
    </section>
  );
}
