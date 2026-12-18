import "./DesktopApp.css";
import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api/client";
import SiteHeader from "../components/SiteHeader";
import { useSession } from "../context/SessionContext";
import type { PlanInfo } from "../types";

/** Download of the Windows desktop app. Anyone may download it; a licence key switches it on. */
export default function DesktopApp() {
  const { staticSite } = useSession();
  const [info, setInfo] = useState<PlanInfo | null>(null);
  useEffect(() => { if (!staticSite) api.plans().then(setInfo).catch(() => setInfo(null)); }, [staticSite]);

  return (
    <div>
      <SiteHeader />
      <main className="desktop-app">
        <h2>Falcon Scan for Windows</h2>
        <p>The same checks, running on your own computer. You need a licence key to scan.</p>
        {info?.selling && info.downloadReady
          ? <a className="btn big" href="/api/download/desktop" download>Download for Windows (.zip)</a>
          : <p className="muted">{info && !info.selling ? "You are already using the desktop app." : "The download is not available here yet."}</p>}
        <ol>
          <li><Link to="/plans">Order Premium</Link>. When your payment arrives, your key file is sent to your email.</li>
          <li>Download the .zip and choose <strong>Extract All</strong>.</li>
          <li>Save <strong>licence-key.txt</strong> from the email in the <strong>FalconScan</strong> folder, next to FalconScan.exe.</li>
          <li>Run <strong>Setup.exe</strong>. It adds Falcon Scan icons to your Desktop and Start menu. If Windows warns you, choose <strong>More info</strong>, then <strong>Run anyway</strong>.</li>
          <li>To keep it on the taskbar, right-click the desktop icon, choose <strong>Show more options</strong>, then <strong>Pin to taskbar</strong>.</li>
        </ol>
      </main>
    </div>
  );
}
