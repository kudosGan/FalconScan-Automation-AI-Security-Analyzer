import "./HelpHintTab.css";
import { useState } from "react";
import { BEFORE_YOU_UPLOAD, HELP_HINTS } from "../../data/helpHints";
import { TUTORIAL_URL } from "../../brand";

type Props = { onNewApp: () => void; readOnly?: boolean };

/** What Falcon Scan needs for each kind of application, and how to get that file. */
export default function HelpHintTab({ onNewApp, readOnly }: Props) {
  const [id, setId] = useState(HELP_HINTS[0].id);
  const h = HELP_HINTS.find((x) => x.id === id) ?? HELP_HINTS[0];

  return (
    <div className="help-tab">
      <nav className="help-list" aria-label="Application types">
        <p>Choose your application</p>
        {HELP_HINTS.map((x) => (
          <button key={x.id} className={x.id === h.id ? "on" : ""} aria-current={x.id === h.id} onClick={() => setId(x.id)}>{x.name}</button>
        ))}
      </nav>

      <article className="help-body">
        <h3>{h.name}</h3>
        <p className="help-tutorial">
          <a href={h.lesson ? `${TUTORIAL_URL}#/${h.lesson}` : TUTORIAL_URL} target="_blank" rel="noopener noreferrer">
            {h.lesson ? "Tutorial: follow the practice lesson" : "Tutorial: open Falcon Scan Academy"}
          </a> (opens in a new tab)
        </p>
        <div className="help-need"><b>What Falcon Scan needs</b>{h.need}</div>

        <h4>How to get the file</h4>
        <ol>{h.steps.map((s) => <li key={s}>{s}</li>)}</ol>

        {h.include && (
          <>
            <h4>Put these in the file. What is left out is not checked.</h4>
            <table>
              <thead><tr><th>What</th><th>Where to add it</th></tr></thead>
              <tbody>{h.include.map((r) => <tr key={r.what}><td>{r.what}</td><td>{r.where}</td></tr>)}</tbody>
            </table>
            <p className="help-muted">Menu names can differ slightly between product versions.</p>
          </>
        )}

        <h4>Then scan it</h4>
        <ol>
          <li>Create a new application and choose <b>{h.wizardType}</b>.</li>
          <li>Enter a name, then choose your files.</li>
          <li>Finish the wizard, then click <b>▶ Scan</b> in the toolbar.</li>
        </ol>
        <button className="btn" onClick={onNewApp} disabled={readOnly}>Create a new application…</button>

        <div className="help-cols">
          <section><h4>What is checked</h4><ul>{h.checks.map((s) => <li key={s}>{s}</li>)}</ul></section>
          <section><h4>Not checked</h4><ul>{h.notChecked.map((s) => <li key={s}>{s}</li>)}</ul></section>
        </div>

        {h.tips && <><h4>Hints</h4><ul>{h.tips.map((s) => <li key={s}>{s}</li>)}</ul></>}

        <div className="help-care"><h4>Before you upload</h4><ul>{BEFORE_YOU_UPLOAD.map((s) => <li key={s}>{s}</li>)}</ul></div>
      </article>
    </div>
  );
}
