import "./AdminPanel.css";
import "./AssessmentsTable.css";
import "./DirectoryAccess.css";
import { useCallback, useEffect, useState } from "react";
import { api } from "../../api/client";
import type { Application, DirectoryInfo } from "../../types";

/** Connected directories and their group rules, and who may see each application and its reports. Administrators only. */
export default function DirectoryAccess({ apps }: { apps: Application[] }) {
  const [info, setInfo] = useState<DirectoryInfo | null>(null);
  const [msg, setMsg] = useState("");
  const [appId, setAppId] = useState("");
  const [entries, setEntries] = useState("");
  const [saved, setSaved] = useState("");
  const [busy, setBusy] = useState(false);

  const load = useCallback(() => api.directories().then(setInfo).catch((e) => setMsg(e.message)), []);
  useEffect(() => { load(); }, [load]);
  useEffect(() => {
    setEntries(""); setSaved("");
    if (appId) api.appAccess(appId).then((r) => { const t = r.principals.join("\n"); setEntries(t); setSaved(t); }).catch((e) => setMsg(e.message));
  }, [appId]);

  const act = async (fn: () => Promise<string>) => {
    setBusy(true); setMsg("");
    try { setMsg(await fn()); } catch (e) { setMsg((e as Error).message); } finally { setBusy(false); }
  };
  const sync = () => act(async () => {
    const r = await api.directorySync();
    await load();
    return `Checked ${r.checked} account(s): ${r.updated} updated, ${r.removed} signed out or removed.${r.errors.length ? ` Problems: ${r.errors.join("; ")}` : ""}`;
  });
  const save = () => act(async () => {
    const r = await api.setAppAccess(appId, entries.split("\n").map((l) => l.trim()).filter(Boolean));
    const t = r.principals.join("\n"); setEntries(t); setSaved(t);
    return r.principals.length ? "Saved. Only administrators and the listed people can now see this application and its reports." : "Saved. Every signed-in user can see this application.";
  });

  return (
    <div className="directory-access">
      {msg && <p className="admin-msg" role="status">{msg}</p>}
      <h4>Directories (Active Directory and LDAP)</h4>
      {info?.problem && <p className="error">{info.problem}</p>}
      {info && info.directories.length === 0 && !info.problem && <p className="muted">None connected. Set FALCON_DIRECTORIES on the server; see deploy/directories.example.json.</p>}
      {info && info.directories.length > 0 && (
        <>
          <table className="grid">
            <thead><tr><th>Name</th><th>Type</th><th>Server</th><th>Connection</th><th>Group rules (group → role)</th><th /></tr></thead>
            <tbody>
              {info.directories.map((d) => (
                <tr key={d.name} className="row">
                  <td><b>{d.name}</b></td><td>{d.type.toUpperCase()}</td><td>{d.server}</td>
                  <td className={d.encrypted ? "" : "bad-text"}>{d.encrypted ? "Encrypted" : "NOT encrypted (lab only)"}</td>
                  <td>{d.groupRules.map((g) => <div key={g.group}><code>{g.group}</code> → <b>{g.role}</b></div>)}</td>
                  <td><button disabled={busy} onClick={() => act(async () => (await api.directoryTest(d.name)).message)}>Test connection</button></td>
                </tr>
              ))}
            </tbody>
          </table>
          <div className="admin-form">
            <button disabled={busy} onClick={sync}>Sync accounts now</button>
            <span className="muted">{info.syncMinutes ? `Also runs about every ${info.syncMinutes} minutes.` : "The timed sync is off."}</span>
          </div>
        </>
      )}

      <h4>Who may see each application and its reports</h4>
      <p className="muted">An empty list means every signed-in user. With a list, only administrators and those listed can see the application, its results, triage notes, tickets and schedules. Roles still apply: a listed viewer can read, not change.</p>
      <div className="admin-form">
        <select aria-label="Application" value={appId} onChange={(e) => setAppId(e.target.value)}>
          <option value="">Choose an application…</option>
          {apps.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
        </select>
      </div>
      {appId && (
        <>
          <textarea aria-label="Access list" rows={5} value={entries} onChange={(e) => setEntries(e.target.value)}
            placeholder={"user:alice\nuser:bob@corp\ngroup:corp/CN=Falcon Reviewers,OU=Groups,DC=example,DC=com"} />
          <div className="admin-form"><button disabled={busy || entries === saved} onClick={save}>Save access list</button></div>
          <p className="muted">One entry on each line: <code>user:name</code>, or <code>group:directory/full group DN</code>. Changes are written to the audit log. Reports someone has already downloaded cannot be taken back.</p>
        </>
      )}
    </div>
  );
}
