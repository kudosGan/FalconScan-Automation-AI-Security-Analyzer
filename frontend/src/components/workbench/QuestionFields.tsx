import "./QuestionFields.css";
import { visibleQuestions } from "../../lib/questionnaire";
import type { QAnswers, QDefinition, Question } from "../../types";

type Props = {
  definition: QDefinition;
  answers: QAnswers;
  onChange: (id: string, value: string | string[]) => void;
  readOnly?: boolean;
};

/** The questions of a questionnaire, shown or hidden according to the answers. Used to fill in or correct a client's answers. */
export default function QuestionFields({ definition, answers, onChange, readOnly }: Props) {
  const shown = new Set(visibleQuestions(definition, answers).map((q) => q.id));
  const values: QAnswers = { ...answers, ...definition.fixed };
  const mark = (q: Question) => (q.required ? <span className="qf-req" aria-label="required"> *</span> : null);

  const field = (q: Question) => {
    const value = values[q.id];
    const id = `qf_${q.id}`;
    if (q.type === "choice" || q.type === "yesno") {
      return (
        <fieldset className="qf-q" key={q.id}><legend>{q.label}{mark(q)}</legend>
          {q.help && <div className="qf-help">{q.help}</div>}
          {(q.options ?? []).map((o) => (
            <label key={o} className="qf-opt"><input type="radio" name={id} disabled={readOnly} checked={value === o} onChange={() => onChange(q.id, o)} /> {o}</label>
          ))}
        </fieldset>
      );
    }
    if (q.type === "multi") {
      const picked = Array.isArray(value) ? value : [];
      return (
        <fieldset className="qf-q" key={q.id}><legend>{q.label}{mark(q)}</legend>
          {q.help && <div className="qf-help">{q.help}</div>}
          {(q.options ?? []).map((o) => (
            <label key={o} className="qf-opt"><input type="checkbox" disabled={readOnly} checked={picked.includes(o)}
              onChange={(e) => onChange(q.id, e.target.checked ? [...picked, o] : picked.filter((x) => x !== o))} /> {o}</label>
          ))}
        </fieldset>
      );
    }
    return (
      <div className="qf-q" key={q.id}>
        <label htmlFor={id}>{q.label}{mark(q)}</label>
        {q.help && <div className="qf-help">{q.help}</div>}
        {q.type === "longtext"
          ? <textarea id={id} rows={3} maxLength={4000} readOnly={readOnly} value={typeof value === "string" ? value : ""} onChange={(e) => onChange(q.id, e.target.value)} />
          : <input id={id} type={q.type === "date" ? "date" : "text"} maxLength={300} readOnly={readOnly} value={typeof value === "string" ? value : ""} onChange={(e) => onChange(q.id, e.target.value)} />}
      </div>
    );
  };

  return (
    <div className="qf">
      {definition.sections.map((s) => {
        const qs = s.questions.filter((q) => !q.hidden && shown.has(q.id));
        return qs.length === 0 ? null : (
          <section key={s.id}>
            <h4>{s.title}</h4>
            {s.intro && <p className="muted">{s.intro}</p>}
            {qs.map(field)}
          </section>
        );
      })}
    </div>
  );
}
