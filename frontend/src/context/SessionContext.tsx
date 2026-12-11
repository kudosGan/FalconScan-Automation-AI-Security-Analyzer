import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react";
import { api } from "../api/client";
import type { AccountState, Role, SessionUser } from "../types";

const RANK: Record<Role, number> = { viewer: 1, assessor: 2, admin: 3 };

type SessionState = {
  ready: boolean;                      // the first check with the server has finished
  authEnabled: boolean;                // false = single-user mode: no sign-in, data stays in this browser
  setupRequired: boolean;              // true until the first administrator exists
  github: boolean;                     // "Sign in with GitHub" is set up on the server
  staticSite: boolean;   // the public website: no server behind it
  githubHint: AccountState["githubHint"];   // why it is not, while the first-administrator screen is shown
  directory: boolean;                  // Active Directory or LDAP sign-in is set up on the server
  user: SessionUser | null;
  notice: string;
  /** Resolves to "code" when the password was right and the authenticator code is needed too. */
  login: (username: string, password: string, code?: string) => Promise<"code" | void>;
  /** Replace the signed-in user after a change to their own account (two-step sign-in on or off). */
  refreshUser: (u: SessionUser) => void;
  setup: (username: string, password: string, displayName: string, setupToken: string) => Promise<void>;
  logout: () => Promise<void>;
  can: (role: Role) => boolean;
};
const Ctx = createContext<SessionState | null>(null);

export const useSession = () => {
  const c = useContext(Ctx);
  if (!c) throw new Error("useSession outside SessionProvider");
  return c;
};

/** Who is signed in, and what they may do. With sign-in switched off on the server everyone is the local administrator. */
export function SessionProvider({ children, staticSite = false }: { children: ReactNode; staticSite?: boolean }) {
  const [ready, setReady] = useState(false);
  const [authEnabled, setAuthEnabled] = useState(true);
  const [setupRequired, setSetupRequired] = useState(false);
  const [github, setGithub] = useState(false);
  const [githubHint, setGithubHint] = useState<AccountState["githubHint"]>(undefined);
  const [directory, setDirectory] = useState(false);
  const [user, setUser] = useState<SessionUser | null>(null);
  const [notice, setNotice] = useState("");

  const refresh = useCallback(async () => {
    try {
      const s = await api.accountState();
      setAuthEnabled(s.authEnabled); setSetupRequired(s.setupRequired); setGithub(!!s.github); setGithubHint(s.githubHint); setDirectory(!!s.directory); setUser(s.user); setNotice("");
    } catch (e) { setNotice((e as Error).message); }
    setReady(true);
  }, []);

  // The public website has no server behind it: nobody is signed in and there is nothing to ask.
  useEffect(() => { if (staticSite) setReady(true); else refresh(); }, [refresh, staticSite]);
  // Any request the server refuses with "sign in required" ends the session here.
  useEffect(() => {
    const onOut = () => setUser((u) => { if (u) setNotice("Your session ended. Please sign in again."); return null; });
    window.addEventListener("falcon:unauthorized", onOut);
    return () => window.removeEventListener("falcon:unauthorized", onOut);
  }, []);

  const login: SessionState["login"] = async (username, password, code) => {
    const r = await api.accountLogin(username, password, code);
    if (r.mfaRequired || !r.user) return "code";
    setUser(r.user); setNotice("");
  };
  const refreshUser = (u: SessionUser) => setUser(u);
  const setup: SessionState["setup"] = async (u, p, n, t) => { const r = await api.accountSetup(u, p, n, t); setUser(r.user); setSetupRequired(false); setNotice(""); };
  const logout = async () => { try { await api.accountLogout(); } finally { setUser(null); setNotice(""); } };
  const can = (role: Role) => !authEnabled || (user !== null && RANK[user.role] >= RANK[role]);

  return <Ctx.Provider value={{ staticSite, ready, authEnabled, setupRequired, github, githubHint, directory, user, notice, login, setup, logout, can, refreshUser }}>{children}</Ctx.Provider>;
}
