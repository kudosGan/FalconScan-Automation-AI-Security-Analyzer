import "./LicenseNotice.css";
import { useEffect, useState } from "react";
import { api } from "../api/client";
import { useSession } from "../context/SessionContext";
import type { License } from "../types";

/** A bar shown on every page when the licence ends soon, has ended or is missing. Checked again each hour. */
export default function LicenseNotice() {
  const { staticSite } = useSession();
  const [license, setLicense] = useState<License | null>(null);

  useEffect(() => {
    if (staticSite) return;
    const check = () => { api.license().then(setLicense).catch(() => undefined); };
    check();
    const timer = window.setInterval(check, 3600_000);
    window.addEventListener("falcon:license", check);
    return () => { window.clearInterval(timer); window.removeEventListener("falcon:license", check); };
  }, [staticSite]);

  const text = license?.enforced ? (license.active ? license.warning : license.message) : "";
  if (!text) return null;
  return (
    <div className={"license-notice" + (license!.active ? "" : " ended")} role="alert">
      {text} <a href="/plans">Renew or enter a key</a>
    </div>
  );
}
