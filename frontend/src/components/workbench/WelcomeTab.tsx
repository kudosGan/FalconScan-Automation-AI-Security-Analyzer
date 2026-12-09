import "./CenterTabs.css";
import { Link } from "react-router-dom";
import { BRAND } from "../../brand";

type Props = { onNewApp: () => void; onWebScan: () => void; onSample: () => void; onHelp: () => void; readOnly?: boolean };

export default function WelcomeTab({ onNewApp, onWebScan, onSample, onHelp, readOnly }: Props) {
  return (
    <div className="pane-pad">
      <h3>Welcome to {BRAND.name}</h3>
      <p><i>{BRAND.statement}</i></p>
      <p>{BRAND.scope}</p>
      <p>Not sure which file to use? Open <b>Help Hint</b> to see what each kind of application needs and how to get it.</p>
      <ol>
        <li>Create an application and add exported flow JSON files, a Power Platform solution .zip, MCP configuration files (such as mcp.json), AI agent definition files, or UiPath files (.xaml, project.json, .nupkg) to it. For web application code, API description files and cloud setup files, use <b>Scan a web application…</b> instead.</li>
        <li>Click <b>▶ Scan</b> in the toolbar. The Analysis perspective inspects every step.</li>
        <li>Review results in <b>My Assessments</b> and the <b>Findings</b> view (Triage perspective). Right-click a flow for <b>Generate fixed copy</b>, and use <b>Scan ▸ Release gate check</b> before promoting to production.</li>
      </ol>
      <div className="pane-actions">
        <button className="btn" onClick={onNewApp} disabled={readOnly}>Create a new application…</button>
        <button className="btn" onClick={onWebScan} disabled={readOnly}>Scan a web application…</button>
        <button className="btn ghost" onClick={onHelp}>Help Hint: how to get your files</button>
        <button className="btn ghost" onClick={onSample} disabled={readOnly}>Load sample application</button>
        <Link className="btn ghost" to="/scanner">Import from Power Platform…</Link>
      </div>
    </div>
  );
}
