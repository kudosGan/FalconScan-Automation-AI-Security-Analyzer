import "./NewApplicationWizard.css";
import "./WebScanDialog.css";
import "./SendQuestionnaireDialog.css";
import { useEffect, useState, type FormEvent } from "react";
import { api } from "../../api/client";
import { downloadBlob } from "../../lib/report";
import type { Application, QDefinition, QStatus } from "../../types";

type Props = {
  templateId: string;
  apps: Application[];
  status: QStatus;
  onCancel: () => void;
  /** Makes an empty application for a client who has no application in Falcon Scan yet. Returns its id. */
  onNewApp: (name: string) => string;
  onSent: (appId: string, appName: string) => void;
};

/** Choose the application, then download the fill-in form for the client. Nothing is sent from here: the analyst emails the file. */
export default function SendQuestionnaireDialog({ templateId, apps, status, onCancel, onNewApp, onSent }: Props) {
  const [def, setDef] = useState<QDefinition | null>(null);
  const [appId, setAppId] = useState("");
  const [name, setName] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState("");
  useEffect(() => { api.questionnaireTemplate(templateId).then(setDef).catch((e) => setError(e.message)); }, [templateId]);

  const existing = apps.find((a) => a.id === appId);
  const had = appId ? status.apps[appId] : undefined;
  const questions = def ? def.sections.reduce((n, s) => n + s.questions.filter((q) => !q.hidden).length, 0) : 0;

  const send = async (event: FormEvent) => {
    event.preventDefault();
    setError("");
    if (!existing && !name.trim()) return setError("Choose an application, or type the name of a new one.");
    setBusy(true);
    try {
      const id = existing?.id ?? onNewApp(name.trim());
      const label = existing?.name ?? name.trim();
      await api.questionnaireSend(id, templateId);
      downloadBlob(`Falcon Scan questionnaire - ${label.replace(/[^\w .()-]+/g, "_")}.html`, await api.questionnaireForm(templateId, label));
      setDone(label);
      onSent(id, label);
    } catch (e) { setError((e as Error).message); }
    finally { setBusy(false); }
  };

  return (
    <div className="wiz-backdrop">
      <form className="wiz web-scan send-q" role="dialog" aria-label="Send a questionnaire to the client" onSubmit={send} noValidate>
        <div className="wiz-title"><span>Send a questionnaire to the client</span><button type="button" onClick={onCancel} aria-label="Close">✕</button></div>
        <div className="wiz-head">
          <h4>{def?.name ?? "Questionnaire"}</h4>
          <span className="muted">{def ? `${def.description} ${def.sections.length} sections, ${questions} questions.` : "Loading…"}</span>
        </div>
        <div className="wiz-body">
          {!done ? (
            <>
              <label className="web-row">Application
                <select aria-label="Application" value={appId} onChange={(e) => setAppId(e.target.value)}>
                  <option value="">A new application…</option>
                  {apps.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
                </select>
              </label>
              {!existing && <label className="web-row">New application name<input aria-label="New application name" value={name} onChange={(e) => setName(e.target.value)} autoFocus /></label>}
              {had && <p className="muted">This application already has a questionnaire ({had.template}, {had.status}). Sending again keeps answers only if it is the same questionnaire.</p>}
              <ol className="send-steps">
                <li>Click <b>Download the client form</b>. You get one file that works offline in the client's browser.</li>
                <li>Email it to the client. They answer and save a file called <code>questionnaire-answers.json</code>.</li>
                <li>When they return it, choose <b>Questionnaire ▸ Upload the client's answers</b>.</li>
              </ol>
              <p className="muted">The form sends nothing over the internet and holds no Falcon Scan data. It tells the client not to write passwords, keys or tokens. You can also open the questionnaire later and type in answers yourself, for example from a call.</p>
            </>
          ) : (
            <div className="file-warning ok" role="status">
              <p><b>The client form for "{done}" was downloaded.</b> Email that file to the client. Scans of this application wait until the required answers are in.</p>
            </div>
          )}
          {error && <div className="file-warning" role="alert"><p>{error}</p></div>}
        </div>
        <div className="wiz-foot">
          {!done && <button type="submit" className="primary" disabled={busy || !def}>{busy ? "Preparing…" : "Download the client form"}</button>}
          <button type="button" onClick={onCancel}>{done ? "Close" : "Cancel"}</button>
        </div>
      </form>
    </div>
  );
}
