# Running Falcon Scan for a team

Falcon Scan is one program: a Python server that also serves the website, with a SQLite database file.

| Way to run it | Good for | Tested |
|---|---|---|
| On Windows, as in the README | Trying it, development | Yes, this is where it is developed |
| Linux service (systemd) with nginx | A team server on your own network | The files are provided but **have not been run on a Linux server yet** |
| Docker Compose | Any computer with Docker | **Not yet run** with the compose file |

The `Tests` workflow in GitHub runs the automated tests on Linux and Windows after each push. Check that it passes before relying on Linux.

**Run one copy only.** The scheduler and SQLite expect a single process, so there is no high availability or load balancing.

## Linux service

Commands assume Ubuntu or a similar system, with Python 3.11 or later, Node 20 or later and nginx.

```bash
sudo useradd --system --home /opt/falconscan --shell /usr/sbin/nologin falconscan
sudo git clone https://github.com/kudosGan/FalconScan-Automation-AI-Security-Analyzer.git /opt/falconscan
cd /opt/falconscan
sudo python3 -m venv venv
sudo venv/bin/pip install -r backend/requirements.txt
cd frontend && sudo npm ci && sudo npm run build && cd ..
sudo mkdir -p /etc/falconscan
sudo cp deploy/falconscan.env.example /etc/falconscan/falconscan.env
sudo chmod 600 /etc/falconscan/falconscan.env      # then edit it: set FALCON_SETUP_TOKEN
sudo cp deploy/linux/falconscan.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now falconscan
sudo cp deploy/linux/nginx-falconscan.conf /etc/nginx/conf.d/falconscan.conf   # edit the name and certificate paths
sudo nginx -t && sudo systemctl reload nginx
```

For PDF reports, install Chromium (`chromium` or `chromium-browser`) or Google Chrome. Without it, use **Open (print)** and save as PDF.

## Docker Compose

```bash
cp deploy/falconscan.env.example falconscan.env      # edit it: set FALCON_SETUP_TOKEN
docker compose up -d --build
```

Open `http://localhost:8000` on that computer. The container has no browser for PDF files, so use **Open (print)**. Data is kept in the
`falconscan-data` volume.

## Backups and updates

Stop the program, then copy the database file (and its `-wal` file if present). Back up before updating: new versions add database
columns on start, and going back to an older version has not been tested.

The database is encrypted, so a backup is only useful with its key. Run `python dbcrypt.py show-key` once in `backend` and keep the
value in a password safe or sealed envelope, **not** with the backups. On a Linux server or in a container, prefer to give the key as
`FALCON_DB_KEY` from the host's secret store: the default key file sits next to the database, on the same disk. To restore on another
computer, put the database file back and start with `FALCON_DB_KEY` set to the saved value.

## Without internet access

Scanning uploaded files works without the internet. These parts need it, and stay off or fail visibly without it: the library check
(OSV.dev, deps.dev and FIRST EPSS, with CISA's known-exploited list), website checks of outside sites, Power Platform import, GitHub sign-in, and Jira or Azure DevOps tickets. Installing needs
package downloads, so prepare the packages or the container image on a connected computer.

## Sign-in with Active Directory or LDAP

1. Create a **read-only service account** in the directory, and groups for viewers, assessors and administrators.
2. Copy `deploy/directories.example.json` to the server and edit it. Use each group's **full distinguished name**.
3. Put each service account password in the environment variable the file names, not in the file.
4. Set `FALCON_DIRECTORIES` to the file's path and restart.
5. Keep at least one **local administrator**: it is how you get in when the directory is unreachable.
6. In **Administration ▸ Directory & access**, choose **Test connection**.

What happens:

- Connections use `ldaps://` or StartTLS and check the certificate (`caFile` for your own certificate authority). Referrals are not followed.
- The account is created at first sign-in, named `name@directory`. The highest role among matching groups applies. No matching group: no access.
- On Active Directory, groups inside groups count. The **primary group** (usually Domain Users) does not.
- Disabled and expired accounts are refused. A timed sync (default every 15 minutes) ends the sessions of people who were disabled,
  removed or taken out of the groups, and applies group changes. Between syncs an old session can continue. If the directory cannot be
  reached, the sync changes nothing and sessions end at their normal limit (12 hours at most).
- Five wrong passwords stop attempts for 15 minutes without asking the directory again. The count for names with no account yet is
  forgotten when the program restarts.
- Several directories can be listed. A name found in more than one must sign in as `name@directory`.

**Not included:** single sign-on (Kerberos, SAML or Microsoft Entra ID), multi-factor sign-in, SCIM provisioning, and Windows Group Policy
templates or extensions. "Group rules" here means directory groups deciding roles and application access inside Falcon Scan. These
checks were tested with a simulated directory, **not yet with a real Active Directory or LDAP server**.

## Who can see applications and reports

In **Administration ▸ Directory & access**, give an application a list of `user:name` and `group:directory/full group DN` entries. Then
only administrators and those listed can see the application, its saved results, triage notes, tickets and schedules. An application
without a list stays open to all signed-in users, so **new applications are open until you restrict them**. Folder schedules read the
folder set by `FALCON_SCAN_ROOT`, which any assessor can schedule, so do not put restricted files there.

Set `FALCON_AUDIT_ANCHOR` to a file on another disk or a network share (see "Audit log" in the guide), so that removal of the newest
audit entries, or a database put back from an older copy, is noticed.

The audit log records sign-ins, refused access, access list changes, directory sync results, penetration runs, and report exports made
with the app's buttons. Reports are built in the browser from data the person may already see, so someone determined can copy that data
without an export entry. Viewing screens is not logged. A downloaded report cannot be taken back.

## Safe penetration checks

Off unless the administrator sets `FALCON_PENTEST_TARGETS` (host, or host:port) and `FALCON_PENTEST_KEY` (16 random characters or more).
The approved site must publish the line from **Show the verification line** (or `python activetest.py token <site>`) at
`/.well-known/falconscan-pentest.txt`. See the user guide for the rules.
