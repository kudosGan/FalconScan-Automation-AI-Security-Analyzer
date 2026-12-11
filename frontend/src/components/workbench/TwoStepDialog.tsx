import "./SaaReportDialog.css";
import "./NewApplicationWizard.css";
import "./TwoStepDialog.css";
import { useState, type FormEvent } from "react";
import { api } from "../../api/client";
import type { SessionUser } from "../../types";
import { useSession } from "../../context/SessionContext";

/**
 * Set up or turn off two-step sign-in for your own local account. With `required` the server will not let you do anything else
 * until it is set up, so there is no Cancel; signing out is the only other way out.
 */
export default function TwoStepDialog({ onClose, required = false }: { onClose: () => void; required?: boolean }) {
  const { user, refreshUser, logout } = useSession();
  const [setup, setSetup] = useState<{ secret: string; uri: string } | null>(null);
  const [code, setCode] = useState("");
  const [password, setPassword] = useState("");
  const [recovery, setRecovery] = useState<string[] | null>(null);
  const [updated, setUpdated] = useState<SessionUser | null>(null);     // applied on Close, so the recovery codes stay on screen
  const [msg, setMsg] = useState("");
  const [busy, setBusy] = useState(false);
  if (!user) return null;

  const run = async (fn: () => Promise<void>) => {
    setBusy(true); setMsg("");
    try { await fn(); } catch (x) { setMsg((x as Error).message); } finally { setBusy(false); }
  };
  const begin = () => run(async () => { setSetup(await api.mfaStart()); setCode(""); });
  const confirm = (e: FormEvent) => { e.preventDefault(); run(async () => { const r = await api.mfaConfirm(code); setRecovery(r.recoveryCodes); setUpdated(r.user); }); };
  const turnOff = (e: FormEvent) => { e.preventDefault(); run(async () => { const r = await api.mfaOff(password, code); refreshUser(r.user); setMsg("Two-step sign-in is off."); }); };
  const close = () => { if (updated) refreshUser(updated); onClose(); };
  const copy = (text: string) => { navigator.clipboard?.writeText(text).catch(() => undefined); };

  let body;
  if (recovery) {
    body = (
      <>
        <p>Two-step sign-in is on. Keep these <b>recovery codes</b> somewhere safe and offline, such as a printed copy. Each works once, if you lose your phone. They are shown only now.</p>
        <pre className="two-step-codes">{recovery.join("\n")}</pre>
        <button type="button" onClick={() => copy(recovery.join("\n"))}>Copy the codes</button>
      </>
    );
  } else if (user.mfa) {
    body = (
      <form id="two-step" onSubmit={turnOff}>
        <p>Two-step sign-in is <b>on</b> for your account.</p>
        {required ? <p className="saa-note">It is required on this server, so it cannot be turned off. If you lose your phone, use a recovery code or ask an administrator.</p> : (
          <>
            <label>Password<input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required /></label>
            <label>Code from your app<input value={code} onChange={(e) => setCode(e.target.value)} inputMode="numeric" autoComplete="one-time-code" required /></label>
          </>
        )}
      </form>
    );
  } else if (setup) {
    body = (
      <form id="two-step" onSubmit={confirm}>
        <ol className="two-step-steps">
          <li>Open an authenticator app on your phone, choose to add an account, and pick <b>enter a setup key</b>.</li>
          <li>Account name: <b>Falcon Scan</b>. Key: <code className="two-step-key">{setup.secret}</code> <button type="button" onClick={() => copy(setup.secret.replace(/ /g, ""))}>Copy</button>
            <br /><small className="muted">Type of key: time based. On a phone you can open <a href={setup.uri}>this link</a> instead.</small></li>
          <li>Type the 6-digit code the app shows now.</li>
        </ol>
        <label>Code<input value={code} onChange={(e) => setCode(e.target.value)} inputMode="numeric" autoComplete="one-time-code" autoFocus required /></label>
        <p className="saa-note">Treat the key like a password: anyone who has it can make your codes.</p>
      </form>
    );
  } else {
    body = (
      <>
        {required && <p><b>This server requires two-step sign-in for your account.</b> Set it up to continue.</p>}
        <p>With two-step sign-in, signing in needs your password and a 6-digit code from an authenticator app on your phone, so a stolen password is not enough.</p>
      </>
    );
  }

  return (
    <div className="wiz-backdrop">
      <div className="saa" role="dialog" aria-label="Two-step sign-in">
        <div className="wiz-title"><span>Two-step sign-in</span>{(!required || recovery) && <button type="button" onClick={close} aria-label="Close">✕</button>}</div>
        <div className="saa-body">
          {body}
          {msg && <p className={msg.endsWith("off.") ? "saa-note" : "error"} role="alert">{msg}</p>}
        </div>
        <div className="saa-foot">
          {required && !recovery ? <button type="button" onClick={logout}>Sign out</button> : <button type="button" onClick={close}>{recovery || msg.endsWith("off.") ? "Close" : "Cancel"}</button>}
          {!recovery && !user.mfa && !setup && <button className="primary" disabled={busy} onClick={begin}>Set up</button>}
          {!recovery && !user.mfa && setup && <button className="primary" form="two-step" disabled={busy}>Turn on</button>}
          {!recovery && user.mfa && !required && !msg.endsWith("off.") && <button className="primary" form="two-step" disabled={busy}>Turn off</button>}
        </div>
      </div>
    </div>
  );
}
