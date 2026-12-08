import "./NewApplicationWizard.css";
import "./AdminWindow.css";
import { useEffect } from "react";
import AdminPanel from "./AdminPanel";
import type { Application } from "../../types";

/** All administration work (users, directory and access, audit log) in one window over the workbench. */
export default function AdminWindow({ apps, onClose }: { apps: Application[]; onClose: () => void }) {
  useEffect(() => {
    const key = (e: KeyboardEvent) => { if (e.key === "Escape") onClose(); };
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, [onClose]);

  return (
    <div className="wiz-backdrop">
      <div className="admin-window" role="dialog" aria-modal="true" aria-label="Administration">
        <div className="wiz-title"><b>Administration</b><button type="button" onClick={onClose} aria-label="Close">✕</button></div>
        <div className="admin-window-body"><AdminPanel apps={apps} /></div>
      </div>
    </div>
  );
}
