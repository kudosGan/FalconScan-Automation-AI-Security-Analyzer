import "./NewApplicationWizard.css";
import "./WebScanDialog.css";
import "./QuestionnaireEditorDialog.css";
import { useState } from "react";
import { api } from "../../api/client";
import { downloadBlob } from "../../lib/report";
import { CORE_QUESTIONS, randomId, slug } from "../../lib/questionnaire";
import type { QDefinition, QSection, QType, Question } from "../../types";

type Props = {
  /** The questionnaire to start from: a built-in one to copy, or a custom one to change. */
  start: QDefinition;
  /** Set when changing an existing custom questionnaire; empty when making a copy. */
  editingId?: string;
  onClose: () => void;
  onSaved: () => void;
};

const TYPES: [QType, string][] = [["text", "Short text"], ["longtext", "Long text"], ["choice", "One choice"], ["multi", "Several choices"], ["yesno", "Yes, no or not sure"], ["date", "Date"]];

/** Copy a questionnaire and change it: wording, questions, choices and sections. The standard questionnaires are never changed. */
export default function QuestionnaireEditorDialog({ start, editingId, onClose, onSaved }: Props) {
  const [def, setDef] = useState<QDefinition>(() => JSON.parse(JSON.stringify({ ...start, name: editingId ? start.name : `${start.name} (copy)` })));
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const setSection = (si: number, fn: (s: QSection) => QSection) => setDef((d) => ({ ...d, sections: d.sections.map((s, i) => (i === si ? fn(s) : s)) }));
  const setQuestion = (si: number, qi: number, patch: Partial<Question>) => setSection(si, (s) => ({ ...s, questions: s.questions.map((q, i) => (i === qi ? { ...q, ...patch } : q)) }));
  const move = <T,>(list: T[], from: number, to: number) => { const c = [...list]; if (to < 0 || to >= c.length) return c; const [x] = c.splice(from, 1); c.splice(to, 0, x); return c; };
  const core = (q: Question) => CORE_QUESTIONS.includes(q.id);

  const save = async () => {
    setError(""); setBusy(true);
    try {
      const id = editingId ?? `custom-${slug(def.name)}-${randomId("").slice(0, 4)}`;
      await api.questionnaireSave(id, { ...def, builtin: false });
      onSaved(); onClose();
    } catch (e) { setError((e as Error).message); } finally { setBusy(false); }
  };

  return (
    <div className="wiz-backdrop">
      <div className="wiz web-scan editor-q" role="dialog" aria-label="Customize a questionnaire">
        <div className="wiz-title"><span>Customize a questionnaire</span><button type="button" onClick={onClose} aria-label="Close">✕</button></div>
        <div className="wiz-head">
          <h4>{editingId ? "Change your questionnaire" : `A copy of "${start.name}"`}</h4>
          <span className="muted">The built-in questionnaires are never changed. Questions marked <b>core</b> stay, because reports and checks use them. Conditions that show or hide a question are kept.</span>
        </div>
        <div className="wiz-body">
          <label className="web-row">Name<input aria-label="Questionnaire name" value={def.name} onChange={(e) => setDef({ ...def, name: e.target.value })} /></label>
          <label className="web-row">Description<input aria-label="Description" value={def.description} onChange={(e) => setDef({ ...def, description: e.target.value })} /></label>
          {error && <div className="file-warning" role="alert"><p>{error}</p></div>}

          {def.sections.map((s, si) => (
            <fieldset className="wiz-group eq-section" key={s.id}>
              <legend>Section {si + 1}</legend>
              <div className="eq-row">
                <input aria-label={`Section ${si + 1} title`} value={s.title} onChange={(e) => setSection(si, (x) => ({ ...x, title: e.target.value }))} />
                <button type="button" title="Move up" disabled={si === 0} onClick={() => setDef((d) => ({ ...d, sections: move(d.sections, si, si - 1) }))}>↑</button>
                <button type="button" title="Move down" disabled={si === def.sections.length - 1} onClick={() => setDef((d) => ({ ...d, sections: move(d.sections, si, si + 1) }))}>↓</button>
                <button type="button" title="Remove section" disabled={s.questions.some(core)} onClick={() => setDef((d) => ({ ...d, sections: d.sections.filter((_, i) => i !== si) }))}>Remove</button>
              </div>
              {s.questions.map((q, qi) => (
                <div className={"eq-q" + (q.hidden ? " hidden" : "")} key={q.id}>
                  <div className="eq-row">
                    <input aria-label={`Question wording: ${q.id}`} value={q.label} onChange={(e) => setQuestion(si, qi, { label: e.target.value })} />
                    <select aria-label={`Answer type: ${q.id}`} value={q.type} disabled={core(q)} onChange={(e) => setQuestion(si, qi, { type: e.target.value as QType, options: ["choice", "multi"].includes(e.target.value) ? q.options ?? ["Option 1", "Option 2"] : undefined })}>
                      {TYPES.map(([t, n]) => <option key={t} value={t}>{n}</option>)}
                    </select>
                    <label className="eq-req"><input type="checkbox" aria-label={`Required: ${q.id}`} checked={q.required} disabled={core(q) && !q.hidden} onChange={(e) => setQuestion(si, qi, { required: e.target.checked })} /> Required</label>
                    <button type="button" title="Move up" disabled={qi === 0} onClick={() => setSection(si, (x) => ({ ...x, questions: move(x.questions, qi, qi - 1) }))}>↑</button>
                    <button type="button" title="Move down" disabled={qi === s.questions.length - 1} onClick={() => setSection(si, (x) => ({ ...x, questions: move(x.questions, qi, qi + 1) }))}>↓</button>
                    {core(q) ? <span className="eq-core">core</span> : <button type="button" onClick={() => setSection(si, (x) => ({ ...x, questions: x.questions.filter((_, i) => i !== qi) }))}>Remove</button>}
                  </div>
                  {(q.type === "choice" || q.type === "multi") && (
                    <textarea aria-label={`Choices: ${q.id}`} rows={2} value={(q.options ?? []).join("\n")} placeholder="One choice on each line"
                      onChange={(e) => setQuestion(si, qi, { options: e.target.value.split("\n") })} onBlur={() => setQuestion(si, qi, { options: (q.options ?? []).map((o) => o.trim()).filter(Boolean) })} />
                  )}
                  <input className="eq-help" aria-label={`Help text: ${q.id}`} placeholder="Help text for the client (optional)" value={q.help ?? ""} onChange={(e) => setQuestion(si, qi, { help: e.target.value })} />
                  {q.showIf && <div className="muted">Shown only when an earlier answer matches (kept as it is).</div>}
                </div>
              ))}
              <button type="button" onClick={() => setSection(si, (x) => ({ ...x, questions: [...x.questions, { id: `q_${randomId("")}`, label: "New question", type: "text", required: false }] }))}>+ Add a question</button>
            </fieldset>
          ))}
          <button type="button" onClick={() => setDef((d) => ({ ...d, sections: [...d.sections, { id: `s_${randomId("")}`, title: "New section", intro: "", questions: [] }] }))}>+ Add a section</button>
        </div>
        <div className="wiz-foot">
          <button type="button" className="primary" disabled={busy} onClick={save}>{busy ? "Saving…" : editingId ? "Save changes" : "Save as a custom questionnaire"}</button>
          <button type="button" onClick={() => downloadBlob(`${slug(def.name)}.questionnaire.json`, new Blob([JSON.stringify({ ...def, builtin: false }, null, 2)], { type: "application/json" }))}>Export a file to share</button>
          <button type="button" onClick={onClose}>Cancel</button>
        </div>
      </div>
    </div>
  );
}
