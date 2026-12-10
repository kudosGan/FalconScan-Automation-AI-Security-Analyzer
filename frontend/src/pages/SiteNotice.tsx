import "./Login.css";
import { Link } from "react-router-dom";
import Logo from "../components/Logo";
import { BRAND } from "../brand";

/** Shown instead of the login form on the public website, which has no application behind it. */
export default function SiteNotice() {
  return (
    <div className="login-page">
      <div className="login-card">
        <Link to="/" className="back">← Back to home</Link>
        <Logo size={84} />
        <h1>{BRAND.name}</h1>
        <p className="tag">{BRAND.tagline}</p>
        <h2>Runs on your own computer</h2>
        <p className="muted">This public website is an overview of {BRAND.name}. The application is not hosted online: it runs on the owner's own computer, so there is nothing to sign in to here.</p>
        <p className="muted">To ask about using it, contact the owner of this product.</p>
      </div>
    </div>
  );
}
