import type { ReactNode } from "react";
import { Link } from "react-router-dom";

/** Where the live application runs. Set when the public website is built (VITE_APP_URL); empty inside the application itself. */
export const LIVE_APP = ((import.meta.env.VITE_APP_URL as string | undefined) ?? "").replace(/\/$/, "");

/** A link into the application: an ordinary route inside the app, or an address on the live application from the public website. */
export default function AppLink({ to, className, children }: { to: string; className?: string; children: ReactNode }) {
  return to.startsWith("#") ? <a className={className} href={to}>{children}</a> : LIVE_APP ? <a className={className} href={LIVE_APP + to}>{children}</a> : <Link className={className} to={to}>{children}</Link>;
}
