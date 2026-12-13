# Falcon Scan security self-assessment (ITSG-33)

**Status: draft, written by the development team, not reviewed by an assessor. Dated 2026-12-10.**

This looks at Falcon Scan itself: the tool that stores the files and findings of the systems it scans. Those files can hold
Protected B information, such as automation definitions with connection details. It covers the technical controls the program
can provide, as it is built today and run on one Windows computer. It is not an authorization.

Each row says whether the control is **In place**, **Partly** in place, a **Gap**, or the **Owner's** responsibility (something
the person or department running Falcon Scan has to do, because the program cannot). The evidence column names the code.

## Access control (AC) and identification and authentication (IA)

| Control | Status | What Falcon Scan does | Evidence |
|---|---|---|---|
| AC-2 Account management | In place | Administrators create, disable and unlock accounts; directory (LDAP) accounts follow group rules; every change is in the audit log | `backend/accounts.py`, `backend/directory.py` |
| AC-3 Access enforcement | In place | Every request is checked on the server against the role; refusals are logged | `backend/enterprise.py` |
| AC-6 Least privilege | In place | Three roles: viewer (read only), assessor (scan and triage), admin (users and audit log) | `backend/accounts.py` |
| AC-7 Unsuccessful logon attempts | In place | Five wrong passwords lock the account for 15 minutes; guesses at unknown directory names are limited too | `backend/accounts.py` |
| AC-11 / AC-12 Session lock and termination | In place | Sessions end after 2 hours idle or 12 hours in all; an administrator can end all of a user's sessions | `backend/accounts.py` |
| IA-2 Identification and authentication | In place for local accounts | Each person has their own account. Two-step sign-in with an authenticator app code (IA-2(1), IA-2(2)) is built in, with single-use codes and recovery codes; `FALCON_MFA_REQUIRED=admins` or `all` makes it compulsory (default: optional). Directory and GitHub accounts rely on their provider's second step, which Falcon Scan does not check | `backend/mfa.py`, `backend/accounts.py` |
| IA-5 Authenticator management | In place | Passwords: at least 12 characters, common and username-based passwords refused, stored with scrypt and a salt. Session tokens are random and only their hash is stored | `backend/accounts.py` |
| SC-23 Session authenticity | In place | The session cookie is HttpOnly and SameSite=Strict; every change also needs a custom header, which blocks cross-site requests | `backend/enterprise.py` |

## Audit and accountability (AU)

| Control | Status | What Falcon Scan does | Evidence |
|---|---|---|---|
| AU-2 / AU-12 Event logging | In place | Sign-ins, failures, access refusals, changes, scans, website checks and library lookups are logged with user, role, time and address | `backend/audit.py`, `backend/enterprise.py` |
| AU-3 Content of audit records | In place | Who, role, what, target, when (UTC), from where | `backend/audit.py` |
| AU-9 Protection of audit information | In place | Entries form a hash chain, so editing or removing one in the middle is detected. The newest entry number and hash are copied to a file outside the database (`FALCON_AUDIT_ANCHOR`), so removal of the newest entries or a database put back from an older copy is detected too. The owner must set the file and keep it on another disk or share. Passwords and tokens are never written to the log | `backend/audit.py`, `backend/scheduler.py` |
| AU-11 Audit record retention | Owner | The log is never trimmed by the program. Decide how long to keep exports | |

## System and communications protection (SC)

| Control | Status | What Falcon Scan does | Evidence |
|---|---|---|---|
| SC-7 Boundary protection | Partly | Started on a PC without `--host`, it listens on 127.0.0.1 only, so other computers cannot reach it. The shared-server command in the guide uses `--host 0.0.0.0`, which opens it to the network: use that only behind HTTPS and a firewall. Website checks refuse private and internal addresses unless an administrator allows them. The optional AI assistant must be on the same computer | `backend/webfetch.py`, `backend/assistant.py` |
| SC-8 Transmission confidentiality | Partly | On one PC, traffic never leaves the computer. A shared server must sit behind HTTPS (the Linux setup uses nginx); the cookie is marked Secure and HSTS is sent when HTTPS is used. Outbound calls (OSV.dev, CISA, GitHub, Jira, Azure DevOps) use HTTPS | `backend/server.py`, `deploy/` |
| SC-28 Protection of information at rest | In place | The whole database file is encrypted (SQLCipher, AES-256), including users, uploaded files, results and the audit log. The key comes from the server's secret store (`FALCON_DB_KEY`) or a key file that, on Windows, opens only for the same Windows account. Older plain databases are encrypted once and the plain file overwritten. Typed-in passwords, keys and tokens are also replaced by a stand-in before saving, so the real value is never stored. The owner keeps the key apart from backups; BitLocker is still advised for temporary files | `backend/dbcrypt.py`, `backend/db.py`, `backend/secretmask.py` |
| SC-18 Mobile code / browser protections | In place | Content-Security-Policy allows only the program's own scripts; framing is refused; no referrer is sent | `backend/server.py` |

## Configuration management, integrity and acquisition (CM, SI, SA)

| Control | Status | What Falcon Scan does | Evidence |
|---|---|---|---|
| CM-6 Configuration settings | In place | Secure defaults: sign-in on, scheduler and online lookups only when chosen | `backend/enterprise.py` |
| CM-7 Least functionality | In place | Uploaded files and code are never run; the public website holds no application code | `frontend/src/siteMain.tsx` |
| SI-10 Information input validation | Partly | Uploaded files are read as data and never run. Source code .zip files have size and count limits; other uploads have no size limit of their own | `backend/webscan.py`, `backend/store.py` |
| SA-11 Developer testing | In place | About 750 automated tests run on Windows and Linux on each push | `backend/tests/`, `.github/workflows/tests.yml` |
| SA-12 Supply chain protection | In place | JavaScript and Python packages are locked to exact, tested versions. Python installs check each download against a recorded hash, so a changed or swapped package is refused. Test runs install from the same lock | `backend/requirements.txt`, `backend/requirements.in`, `frontend/package-lock.json` |
| CP-9 Backup | Owner | How to back up the database file and keep its encryption key apart is documented; the owner has to do it and protect the copies | `docs/deployment.md` |
| MP-6 Media sanitization | In place | Applications and assessments can be deleted. The database overwrites deleted rows (secure_delete), and the file is rewritten after the one-time masking of old data | `backend/db.py`, `backend/store.py` |

## Not covered by the program

Physical security of the computer, disk encryption, operating system patching, antivirus, user training, incident response,
and the decision to accept the remaining risk all belong to the owner. On a PC holding Protected B data, turn on BitLocker.

## Gaps to close, in order

1. **SC-28: encryption of the database file.** Typed-in secrets are masked before saving, and the database file is encrypted
   (both done 2026-12-10). Keep the key apart from backups, and on Linux give it as `FALCON_DB_KEY` from a secret store.
2. **IA-2: make two-step sign-in compulsory.** It is built (done 2026-12-10) but optional by default. Set
   `FALCON_MFA_REQUIRED=admins` (or `all`) on every server that holds Protected B data.
3. **SA-12: Python packages.** Locked to exact, tested versions with hashes (done 2026-12-10). Keep the lock files up to date
   when a package has a security fix.
4. **AU-9: newest audit entries.** The head hash is copied to a file outside the database (done 2026-12-10). Set
   `FALCON_AUDIT_ANCHOR` to a file on another disk or share on every server that holds Protected B data.
