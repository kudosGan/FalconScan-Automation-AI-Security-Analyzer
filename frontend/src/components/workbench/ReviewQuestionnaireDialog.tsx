import "./NewApplicationWizard.css";
import "./WebScanDialog.css";
import "./ReviewQuestionnaireDialog.css";
import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "../../api/client";
import QuestionFields from "./QuestionFields";
import { missingQuestions, planLine } from "../../lib/questionnaire";
import type { Application, QAnswers, QAssist, QAssistStatus, QPlan, QState, QStatus } from "../../types";

type Props = {
  apps: Application[];
  status: QStatus;
  initialAppId: string;
  canEdit: boolean;
  isAdmin: boolean;
  onClose: () => void;
  onChanged: () => void;
  onWebScan: (appId: string, plan: QPlan) => void;
};

/** Upload the client's answers, correct or fill in answers, see what the planner suggests, and (administrators) allow a scan to go ahead. */
export default function ReviewQuestionnaireDialog({ apps, status, initialAppId, canEdit, isAdmin, onClose, onChanged, onWebScan }: Props) {
  const withQ = apps.filter((a) => status.apps[a.id]);
  const [appId, setAppId] = useState(initialAppId && status.apps[initialAppId] ? initialAppId : withQ[0]?.id ?? "");
  const [state, setState] = useState<QState | null>(null);
  const [answers, setAnswers] = useState<QAnswers>({});
  const [plan, setPlan] = useState<QPlan | null>(null);
  const [notes, setNotes] = useState<string[]>([]);
  const [reason, setReason] = useState("");
  const [msg, setMsg] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const file = useRef<HTMLInputElement>(null);
  const [assistStatus, setAssistStatus] = useState<QAssistStatus | null>(null);
  const [assist, setAssist] = useState<QAssist | null>(null);
  const [assisting, setAssisting] = useState(false);
  const [noteText, setNoteText] = useState("");
  useEffect(() => { api.questionnaireAssistant().then(setAssistStatus).catch(() => setAssistStatus(null)); }, []);
  useEffect(() => { setAssist(null); }, [appId]);

  const load = useCallback(async (id: string) => {
    if (!id) return;
    try {
      const { questionnaire } = await api.questionnaireApp(id);
      setState(questionnaire);
      setAnswers(questionnaire?.answers ?? {});
      setPlan(questionnaire ? await api.questionnairePlan(id) : null);
      setError("");
    } catch (e) { setError((e as Error).message); }
  }, []);
  useEffect(() => { load(appId); }, [appId, load]);

  const run = async (fn: () => Promise<string | void>) => {
    setBusy(true); setError(""); setMsg("");
    try { const m = await fn(); if (m) setMsg(m); await load(appId); onChanged(); } catch (e) { setError((e as Error).message); }
    finally { setBusy(false); }
  };
  const upload = (f: File | undefined) => {
    if (!f) return;
    run(async () => {
      let body: unknown;
      try { body = JSON.parse(await f.text()); } catch { throw new Error("That file could not be read. Choose the questionnaire-answers.json file the client sent."); }
      const r = await api.questionnaireImport(appId, body);
      setNotes(r.notes);
      return `Answers received: ${r.questionnaire.missing.length === 0 ? "all required questions are answered." : `${r.questionnaire.missing.length} required question(s) are still unanswered.`}`;
    });
    if (file.current) file.current.value = "";
  };

  const ask = async () => {
    setAssisting(true); setError(""); setMsg(""); setAssist(null);
    try { setAssist(await api.questionnaireAssist(appId)); } catch (e) { setError((e as Error).message); } finally { setAssisting(false); }
  };
  const addNote = (text: string, assisted: boolean) => run(async () => { await api.questionnaireNote(appId, text, assisted); if (!assisted) setNoteText(""); return "Note added."; });

  const def = state?.definition;
  const dirty = state ? JSON.stringify(answers) !== JSON.stringify(state.answers) : false;
  const left = def ? missingQuestions(def, answers) : [];
  const app = apps.find((a) => a.id === appId);

  return (
    <div className="wiz-backdrop">
      <div className="wiz web-scan review-q" role="dialog" aria-label="Client answers and scan plan">
        <div className="wiz-title"><span>Client answers and scan plan</span><button type="button" onClick={onClose} aria-label="Close">✕</button></div>
        <div className="wiz-head">
          <h4>{app?.name ?? "No application chosen"}</h4>
          <span className="muted">{state ? `${state.definition.name}. Status: ${state.status}.` : "Send a questionnaire first (Questionnaire ▸ Send to client)."}</span>
        </div>
        <div className="wiz-body">
          {withQ.length === 0 && <p className="muted">No application has a questionnaire yet. Use <b>Questionnaire ▸ Send to client</b> first.</p>}
          {withQ.length > 0 && (
            <label className="web-row">Application
              <select aria-label="Application" value={appId} onChange={(e) => { setAppId(e.target.value); setNotes([]); setMsg(""); }}>
                {withQ.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
              </select>
            </label>
          )}
          {msg && <div className="file-warning ok" role="status"><p>{msg}</p></div>}
          {error && <div className="file-warning" role="alert"><p>{error}</p></div>}
          {notes.length > 0 && <div className="file-warning" role="alert">{notes.map((n) => <p key={n}>{n}</p>)}</div>}

          {state && def && (
            <>
              <fieldset className="wiz-group"><legend>1. Upload the client's answers</legend>
                <input ref={file} type="file" accept=".json,application/json" aria-label="Client answers file" hidden onChange={(e) => upload(e.target.files?.[0])} />
                <button type="button" disabled={!canEdit || busy} onClick={() => file.current?.click()}>Choose the answers file…</button>
                <span className="muted"> questionnaire-answers.json, from the client's form. Their answers are not verified by Falcon Scan.</span>
              </fieldset>

              <fieldset className="wiz-group"><legend>2. Check the answers {left.length > 0 ? `(${left.length} required still unanswered)` : "(all required answered)"}</legend>
                {left.length > 0 && <ul className="rq-missing">{left.slice(0, 8).map((q) => <li key={q.id}>{q.label}</li>)}{left.length > 8 && <li>and {left.length - 8} more</li>}</ul>}
                <div className="rq-fields">
                  <QuestionFields definition={def} answers={answers} readOnly={!canEdit} onChange={(id, v) => setAnswers((a) => ({ ...a, [id]: v }))} />
                </div>
                <button type="button" disabled={!canEdit || busy || !dirty} onClick={() => run(async () => {
                  const r = await api.questionnaireEdit(appId, answers); setNotes(r.notes); return "Answers saved.";
                })}>Save answers</button>
              </fieldset>

              {plan && (
                <fieldset className="wiz-group"><legend>3. Scan plan</legend>
                  <p className="muted">{planLine(plan)} {plan.note}</p>
                  <ul className="rq-scans">{plan.scans.map((s) => <li key={s.id} className={s.ready ? "ready" : "wait"}><b>{s.ready ? "Ready" : "Not ready"}:</b> {s.title}<div className="muted">{s.why}</div></li>)}</ul>
                  {plan.warnings.length > 0 && (<><b>Warnings</b><ul className="rq-warn">{plan.warnings.map((w) => <li key={w}>{w}</li>)}</ul></>)}
                  <div className="rq-actions">
                    {plan.webScan && <button type="button" disabled={!canEdit} onClick={() => onWebScan(appId, plan)}>Open the web scan window with these details</button>}
                    <span className="muted">The SA&amp;A report is filled in from these answers when you open it for this application.</span>
                  </div>
                </fieldset>
              )}

              <fieldset className="wiz-group"><legend>4. Local assistant (optional)</legend>
                {!assistStatus?.enabled && (
                  <p className="muted">Off. {assistStatus?.problem ? `${assistStatus.problem} ` : ""}An administrator can turn on a small model that runs on this same computer (see the guide). It only suggests things to check.</p>
                )}
                {assistStatus?.enabled && (
                  <>
                    <p className="muted">Reads the long written answers with <b>{assistStatus.model}</b>, which runs on this computer. Nothing leaves it. It can be slow (about a minute), can miss things and can be wrong, and it cannot decide, approve or start anything. You choose what to keep.</p>
                    <button type="button" disabled={!canEdit || assisting || busy} onClick={ask}>{assisting ? "Reading… this can take a few minutes" : "Ask the local assistant to read the answers"}</button>
                  </>
                )}
                {assist && (
                  <div className="rq-assist" aria-label="Assistant suggestions">
                    <p className="rq-ai"><b>Suggested by a local model ({assist.model}). Not checked.</b> Read {assist.read} answer(s) in {assist.seconds} s. {assist.dropped > 0 ? `${assist.dropped} suggestion(s) were thrown away because they did not quote the client or made claims only people can make.` : ""}</p>
                    {assist.observations.length === 0 && assist.questions.length === 0 && <p className="muted">It found nothing specific to point out.</p>}
                    <ul className="rq-suggest">
                      {assist.observations.map((o) => (
                        <li key={o.answerId + o.quote}>
                          <span className={"rq-kind " + o.kind}>{o.kind.replace(/_/g, " ")}</span> <q>{o.quote}</q>
                          <div className="muted">{o.why}</div>
                          <button type="button" disabled={!canEdit || busy} onClick={() => addNote(`${o.quote} — ${o.why}`, true)}>Add to notes</button>
                        </li>
                      ))}
                      {assist.questions.map((q) => (
                        <li key={q}><span className="rq-kind question">question to ask</span> {q}
                          <div><button type="button" disabled={!canEdit || busy} onClick={() => addNote(`Ask the client: ${q}`, true)}>Add to notes</button></div></li>
                      ))}
                    </ul>
                  </div>
                )}
              </fieldset>

              <fieldset className="wiz-group"><legend>5. Notes for the report</legend>
                {state.notes.length === 0 && <p className="muted">No notes yet. Notes appear in the SA&amp;A report.</p>}
                <ul className="rq-notes">
                  {state.notes.map((n) => (
                    <li key={n.id}>{n.text}
                      <div className="muted">{n.source === "assistant" ? `Suggested by the local model ${n.model || ""}, accepted by ${n.by}` : `Written by ${n.by}`}
                        {canEdit && <> <button type="button" disabled={busy} onClick={() => run(async () => { await api.questionnaireNoteRemove(appId, n.id); return "Note removed."; })}>Remove</button></>}</div>
                    </li>
                  ))}
                </ul>
                {canEdit && (
                  <>
                    <textarea aria-label="New note" rows={2} maxLength={1000} placeholder="Write a note for the report. Never write passwords." value={noteText} onChange={(e) => setNoteText(e.target.value)} />
                    <button type="button" disabled={busy || noteText.trim().length < 3} onClick={() => addNote(noteText.trim(), false)}>Add note</button>
                  </>
                )}
              </fieldset>

              <fieldset className="wiz-group"><legend>Scanning this application</legend>
                {state.complete && <p className="rq-ok">The required questions are answered. Scanning is allowed.</p>}
                {!state.complete && !state.override && <p className="rq-block"><b>Scanning is blocked</b> until the {state.missing.length} required question(s) are answered{isAdmin ? ", or you allow it below" : ". An administrator can allow it with a written reason"}.</p>}
                {state.override && (
                  <p className="rq-block">Scanning was allowed by {state.override.by} without complete answers. Reason: {state.override.reason}
                    {isAdmin && <> <button type="button" disabled={busy} onClick={() => run(async () => { await api.questionnaireClearOverride(appId); return "Permission removed."; })}>Remove permission</button></>}</p>
                )}
                {isAdmin && !state.complete && !state.override && (
                  <>
                    <textarea aria-label="Reason for allowing the scan" rows={2} placeholder="Why may this be scanned before the questions are answered? This goes in the audit log and in the report." value={reason} onChange={(e) => setReason(e.target.value)} />
                    <button type="button" disabled={busy || reason.trim().length < 10} onClick={() => run(async () => { await api.questionnaireOverride(appId, reason.trim()); setReason(""); return "Scanning allowed. The reason was recorded."; })}>Allow scanning with a written reason</button>
                  </>
                )}
              </fieldset>
            </>
          )}
        </div>
        <div className="wiz-foot"><button type="button" className="primary" onClick={onClose}>Close</button></div>
      </div>
    </div>
  );
}
