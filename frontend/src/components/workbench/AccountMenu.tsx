import "./AccountMenu.css";
import { useState } from "react";
import { useSession } from "../../context/SessionContext";
import ChangePasswordDialog from "./ChangePasswordDialog";
import TwoStepDialog from "./TwoStepDialog";

/** Who is signed in, with a role badge, a password change and sign out. Hidden when sign-in is switched off on the server. */
export default function AccountMenu() {
  const { authEnabled, user, logout } = useSession();
  const [pw, setPw] = useState(false);
  const [twoStep, setTwoStep] = useState(false);
  if (!authEnabled || !user) return null;
  return (
    <>
      <span className="who" title={`Signed in as ${user.username}`}>{user.displayName}<i className={`role ${user.role}`}>{user.role}</i></span>
      {(!user.source || user.source === "local") && <button className="btn ghost" onClick={() => setPw(true)}>Password</button>}
      {(!user.source || user.source === "local") && <button className="btn ghost" onClick={() => setTwoStep(true)} title={user.mfa ? "Two-step sign-in is on" : "Two-step sign-in is off"}>Two-step{user.mfa ? " ✓" : ""}</button>}
      <button className="btn ghost" onClick={logout}>Sign out</button>
      {pw && <ChangePasswordDialog onClose={() => setPw(false)} />}
      {twoStep && <TwoStepDialog onClose={() => setTwoStep(false)} />}
    </>
  );
}
