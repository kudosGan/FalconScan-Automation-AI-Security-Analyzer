"""Vendor-aware checks of Automation Anywhere bots (.bot, A360 JSON) and Blue Prism processes (.bpprocess, .bprelease XML).

They follow the structure the vendors document: Automation Anywhere nodes with a commandName, a packageName and a list of
attributes, and Blue Prism stages with a type, a data type, an exposure, a resource (object and action) and its inputs. The names are
matched loosely (any case, several spellings), because exports differ between product versions. THIS HAS ONLY BEEN TRIED ON MADE-UP
FILES, NOT ON REAL EXPORTS: a finding says what the file holds, and a clean result does not prove a bot is safe.

The rules answer the OWASP Low-Code/No-Code Top 10 for these two platforms (rules.OWASP_LCNC_RPA lists them). Nothing is run or sent.
"""
import re



def _listed(items, n: int = 3) -> str:
    items = [str(i) for i in items]
    return ", ".join(items[:n]) + (f" and {len(items) - n} more" if len(items) > n else "")

EMAIL = re.compile(r"[\w.+\-]+@[\w\-]+(?:\.[\w\-]+)+")
DOMAIN_USER = re.compile(r"[A-Za-z0-9\-]{2,}\\[\w.\-]+")
PERSONAL_MAIL = re.compile(r"(?i)@(?:gmail|googlemail|yahoo|hotmail|outlook|live|msn|icloud|me|aol|proton(?:mail)?|pm|gmx|mail|yandex|qq)\.\w+")
URL = re.compile(r"(?i)\b(?:https?|ftp|sftp)://[^\s\"'<>\])]+")
AA_VAR = re.compile(r"\$[A-Za-z_][\w. ]{0,60}\$")
TEST_LABEL = re.compile(r"(?i)(?:dev|develop|development|test|testing|qa|uat|stage|staging|sandbox|demo|preprod|internal|local)(?:\d+|-.*)?")
SQL_TEXT = re.compile(r"(?is)\bselect\b[\s\S]{0,300}\bfrom\b|\binsert\s+into\b|\bupdate\s+\S+\s+set\b|\bdelete\s+from\b|\bexec(?:ute)?\s+\w|\bdrop\s+table\b")

POWER_LABEL = re.compile(r"(?i)registry|active ?directory|\bldap\b|windows ?service|service ?(?:control|manager)|kill ?process|terminate ?process|"
                         r"impersonat|\brun ?as\b|elevat|\bsudo\b|group ?policy|user ?account")
POWER_TEXT = re.compile(r"(?i)\bRemove-Item\b[^\n]*-Recurse|\brmdir\s+/s|\bdel\s+/[sfq]|\brm\s+-rf|\bformat\s+[a-z]:|\breg\s+(?:add|delete)\b|\bnet\s+(?:user|localgroup)\b|"
                        r"\bschtasks\b|\bSet-ExecutionPolicy\b|\bsc(?:\.exe)?\s+(?:stop|delete|config|create)\b|\bicacls\b|\btakeown\b|\btaskkill\b|"
                        r"\bAdd-LocalGroupMember\b|\bNew-LocalUser\b|\bStart-Process\b[^\n]*-Verb\s+RunAs")
DOWNLOAD_TEXT = re.compile(r"(?i)\bInvoke-WebRequest\b|\biwr\s|\bDownloadString\b|\bDownloadFile\b|\bInvoke-Expression\b|\biex\b|\bcertutil\b[^\n]*-urlcache|"
                           r"\bbitsadmin\b|\bcurl\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba)?sh|\bwget\b[^\n|]*\|\s*(?:ba)?sh|\bpip3?\s+install\b|\bnpm\s+install\b|\bnuget\s+install\b|"
                           r"\bInstall-Module\b|\bInstall-Package\b")
DOWNLOAD_RUN = re.compile(r"(?i)\bDownloadString\b[\s\S]{0,200}\b(?:iex|Invoke-Expression)\b|\b(?:iex|Invoke-Expression)\b[\s\S]{0,200}\bDownloadString\b|"
                          r"\bcurl\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba)?sh|\bwget\b[^\n|]*\|\s*(?:ba)?sh")
EXFIL_HOST = re.compile(r"(?i)(?:^|\.)(?:pastebin\.com|paste\.ee|transfer\.sh|file\.io|wetransfer\.com|mega\.nz|anonfiles\.com|gofile\.io|"
                        r"ngrok(?:-free)?\.(?:io|app|dev)|webhook\.site|requestbin\.(?:com|net)|pipedream\.net|interact\.sh|oastify\.com|"
                        r"discord(?:app)?\.com|api\.telegram\.org|dropbox\.com|drive\.google\.com|1drv\.ms)$")
SCRIPT_LABEL = re.compile(r"(?i)script|powershell|shell|terminal|\bcmd\b|python|javascript|vbscript|execute|run ?program|open ?program|command")
DB_LABEL = re.compile(r"(?i)database|\bsql\b|query")
LOG_LABEL = re.compile(r"(?i)log ?to ?file|write ?log|\blog\b|trace|message ?box|console")
SECRET_VAR = re.compile(r"(?i)password|passwd|pwd|secret|token|api_?key|credential|pin\b")
CERT_OFF_FALSE = re.compile(r"(?i)^(?:verify|validate|check|enforce)\w*(?:ssl|cert|tls|hostname)\w*$|^(?:ssl|tls|use ?ssl|enable ?ssl|secure|use ?tls|encrypt\w*)$")
CERT_OFF_TRUE = re.compile(r"(?i)^(?:ignore|skip|disable|bypass|trust|accept|allow)\w*(?:ssl|cert|tls|untrusted|invalid|all|hostname)\w*$|^insecure\w*$")
ERROR_IGNORED = re.compile(r"(?i)^(?:continue|ignore|skip|resume)\w*(?:on)?\w*error\w*$|^on ?error$|^error ?(?:handling|action|mode)$")
ERROR_IGNORED_VALUE = re.compile(r"(?i)^(?:ignore|continue|resume ?next|skip|suppress)\w*$")

TITLES = {"RPA-ACC-001": "Bot signs in with a named account", "RPA-ACT-001": "Powerful action on the system",
          "RPA-DATA-001": "Bot sends data to a risky place", "RPA-NET-002": "Certificate or encryption checks turned off",
          "RPA-CFG-001": "Errors are ignored", "RPA-INJ-001": "Query or command built from variables",
          "RPA-DEP-001": "Code downloaded or installed at run time", "RPA-GOV-001": "No description or owner note",
          "RPA-GOV-002": "Test or development address in the bot", "RPA-LOG-001": "Logging off, missing or leaking secrets",
          "RPA-SEC-002": "Password kept where others can read it"}


def _scalars(value, key: str = ""):
    """(name, value) for every plain value inside value, including the {"type": "STRING", "string": "x"} wrappers of Automation Anywhere."""
    if isinstance(value, dict):
        for k, v in value.items():
            if k in ("type", "uid", "version"):
                continue
            yield from _scalars(v, key if k in ("string", "boolean", "number", "variableName", "expression", "value", "list", "dictionary", "table") else str(k))
    elif isinstance(value, list):
        for v in value:
            yield from _scalars(v, key)
    elif isinstance(value, (str, bool, int, float)):
        yield key, value


def _flag(v):
    if isinstance(v, bool):
        return v
    if isinstance(v, str) and v.strip().lower() in ("true", "false", "yes", "no", "on", "off", "0", "1"):
        return v.strip().lower() in ("true", "yes", "on", "1")
    return None


def _empty(branch) -> bool:
    kids = branch.get("children") if isinstance(branch, dict) else None
    return not kids


class _Findings:
    def __init__(self, emit):
        self.emit, self.found = emit, {}

    def note(self, rule: str, severity: str, where: str, what: str) -> None:
        self.found.setdefault((rule, severity), []).append((where, what))

    def flush(self, platform: str) -> None:
        for (rule, severity), items in sorted(self.found.items()):
            items = list(dict.fromkeys(items))
            detail = f"{_listed([f'{what} ({where})' if where else what for where, what in items], 4)}."
            self.emit(severity, rule, TITLES[rule], detail, "findings", f"{len(items)} item(s)")


def _common(f: _Findings, where: str, label: str, pairs: list, text: str) -> None:
    """Checks that read the same way for both platforms: a step's label, its (name, value) pairs and all of its text."""
    if POWER_LABEL.search(label):
        f.note("RPA-ACT-001", "Medium", where, f"{label} changes accounts, services or the registry")
    for m in POWER_TEXT.finditer(text):
        f.note("RPA-ACT-001", "Medium", where, f"a powerful system command ({m.group(0).strip()[:40]})")
    if DOWNLOAD_RUN.search(text):
        f.note("RPA-DEP-001", "High", where, "downloads code and runs it straight away")
    elif DOWNLOAD_TEXT.search(text):
        f.note("RPA-DEP-001", "Medium", where, f"downloads or installs software at run time ({DOWNLOAD_TEXT.search(text).group(0).strip()[:30]})")
    for name, value in pairs:
        if isinstance(value, str):
            if re.search(r"(?i)user ?name|login|account|run ?as|domain", name) and not value.startswith(("$", "{", "[", "%")) and \
                    (EMAIL.fullmatch(value.strip()) or DOMAIN_USER.fullmatch(value.strip())):
                f.note("RPA-ACC-001", "Medium", where, f"{name} holds the account {value.strip()[:40]}")
            for u in URL.findall(value):
                host = re.sub(r"(?i)^[a-z]+://", "", u).split("/")[0].split(":")[0].lower()
                if any(TEST_LABEL.fullmatch(part) for part in host.split(".")):
                    f.note("RPA-GOV-002", "Low", where, f"{host} looks like a test or development system")
                if EXFIL_HOST.search(host):
                    f.note("RPA-DATA-001", "Medium", where, f"{host} is a file-sharing, paste, chat or tunnel service")
                if u.lower().startswith("ftp://"):
                    f.note("RPA-DATA-001", "Medium", where, f"{u[:50]} sends files over plain FTP")
            if PERSONAL_MAIL.search(value) and EMAIL.search(value):
                f.note("RPA-DATA-001", "Medium", where, f"sends or addresses a personal mailbox ({EMAIL.search(value).group(0)[:40]})")
        flag = _flag(value)
        if flag is not None:
            if (CERT_OFF_FALSE.match(name) and flag is False) or (CERT_OFF_TRUE.match(name) and flag is True):
                f.note("RPA-NET-002", "Medium", where, f"{name} is {'off' if flag is False else 'on'}")
            if ERROR_IGNORED.match(name) and ((re.search(r"(?i)^continue|^ignore|^skip|^resume", name) and flag is True) or
                                              (re.search(r"(?i)^stop", name) and flag is False)):
                f.note("RPA-CFG-001", "Low", where, f"{name} is set so that failures are passed over")
        elif isinstance(value, str) and ERROR_IGNORED.match(name) and ERROR_IGNORED_VALUE.match(value.strip()):
            f.note("RPA-CFG-001", "Low", where, f"{name} is '{value.strip()[:20]}': failures are passed over")
    if (DB_LABEL.search(label) or SCRIPT_LABEL.search(label)) and any(isinstance(v, str) and AA_VAR.search(v) and (SQL_TEXT.search(v) or SCRIPT_LABEL.search(label))
                                                                      for _, v in pairs):
        f.note("RPA-INJ-001", "Medium", where, f"{label} puts $variables$ into text that is run as a query or command")
    for name, value in pairs:
        if isinstance(value, str) and SQL_TEXT.search(value) and re.search(r"\"\s*&\s*\[|\]\s*&\s*\"|\"\s*\+\s*\[|\]\s*\+\s*\"", value):
            f.note("RPA-INJ-001", "Medium", where, f"{name} puts a data item into an SQL statement by joining text")
    if LOG_LABEL.search(label):
        for _, v in pairs:
            if isinstance(v, str) and any(SECRET_VAR.search(x) for x in AA_VAR.findall(v) + re.findall(r"\[[^\]]+\]", v)):
                f.note("RPA-LOG-001", "Medium", where, f"{label} writes a password, token or secret")
                break


# ---- Automation Anywhere ---------------------------------------------------------------------------------------------------
def _aa_commands(obj):
    stack = [obj]
    while stack:
        o = stack.pop()
        if isinstance(o, dict):
            if isinstance(o.get("commandName") or o.get("command"), str):
                yield o
            stack.extend(o.values())
        elif isinstance(o, list):
            stack.extend(o)


def check_aa(obj, emit) -> int:
    """Returns the number of commands read."""
    f = _Findings(emit)
    nodes = list(_aa_commands(obj))
    tries = 0
    for node in nodes:
        name = str(node.get("commandName") or node.get("command"))
        label = f"{node.get('packageName')} {name}".strip() if node.get("packageName") else name
        where = label[:50]
        pairs: list[tuple[str, object]] = []
        for k, v in node.items():
            if k in ("commandName", "command", "packageName", "uid", "children", "branches", "attributes", "disabled"):
                continue
            pairs += list(_scalars(v, k))
        for a in node.get("attributes") or []:
            if isinstance(a, dict) and isinstance(a.get("name"), str):
                pairs += list(_scalars(a.get("value"), a["name"]))
        text = " ".join(str(v) for _, v in pairs if isinstance(v, str))
        _common(f, where, label, pairs, text)
        if re.search(r"(?i)^try$|try ?catch|^tryCatch", name):
            tries += 1
            if any(re.search(r"(?i)catch", str(b.get("branchType") or b.get("type") or b.get("name") or "")) and _empty(b) for b in node.get("branches") or [] if isinstance(b, dict)):
                f.note("RPA-CFG-001", "Low", where, "a Try block catches errors and does nothing")
    if len(nodes) >= 8 and not tries:
        f.note("RPA-LOG-001", "Low", "", f"{len(nodes)} commands and no Try/Catch, so failures are not handled or logged")
    top = obj if isinstance(obj, dict) else {}
    if top and not any(str(top.get(k) or "").strip() for k in ("description", "note", "notes", "comment", "comments")):
        f.note("RPA-GOV-001", "Low", "", "the bot has no description or owner note")
    f.flush("Automation Anywhere")
    return len(nodes)


# ---- Blue Prism -------------------------------------------------------------------------------------------------------------
def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower()


def check_bp(root, emit) -> int:
    f = _Findings(emit)
    stages = [e for e in root.iter() if _local(e.tag) == "stage"]
    types = [str(e.get("type", "")).lower() for e in stages]
    inhibited = 0
    for stage in stages:
        kind, name = str(stage.get("type", "")), str(stage.get("name", ""))
        where = f"{kind} stage {name}"[:60]
        kids = {_local(c.tag): c for c in stage}
        for c in stage.iter():
            if _local(c.tag) == "loginhibit":
                inhibited += 1
        datatype = (kids["datatype"].text or "").strip().lower() if "datatype" in kids else ""
        exposure = (kids["exposure"].text or "").strip().lower() if "exposure" in kids else ""
        if datatype == "password" and exposure in ("environment", "session"):
            f.note("RPA-SEC-002", "Medium", where, f"a password data item is exposed as {exposure.upper()} data, readable outside the process")
        pairs: list[tuple[str, object]] = []
        label = kind
        for el in stage.iter():
            tag = _local(el.tag)
            if tag == "resource":
                label = f"{el.get('object', '')} {el.get('action', '')}".strip() or label
            for k, v in el.attrib.items():
                if k.lower() in ("stageid", "type", "name", "object", "action", "id", "x", "y", "w", "h"):
                    continue
                pairs.append((str(el.get("name") or k), v))
            if tag in ("expression", "code", "narrative", "initialvalue") and (el.text or "").strip():
                pairs.append((tag if tag != "initialvalue" else name, (el.text or "").strip()))
        pairs = [(n, _flag(v) if isinstance(v, str) and _flag(v) is not None and re.fullmatch(r"(?i)true|false", v.strip()) else v) for n, v in pairs]
        text = " ".join(str(v) for _, v in pairs if isinstance(v, str))
        _common(f, where, label, pairs, text)
    if inhibited:
        f.note("RPA-LOG-001", "Low", "", f"logging is switched off for {inhibited} stage(s)")
    if len(stages) >= 8 and "recover" not in types and "exception" not in types:
        f.note("RPA-LOG-001", "Low", "", f"{len(stages)} stages and no Recover or Exception stage, so failures are not handled or reported")
    if "recover" in types and "resume" in types and "exception" not in types and "alert" not in types:
        f.note("RPA-CFG-001", "Low", "", "errors are recovered and resumed without raising an exception or alert")
    process = next((e for e in root.iter() if _local(e.tag) == "process"), None)
    if process is not None and not str(process.get("narrative", "")).strip():
        f.note("RPA-GOV-001", "Low", "", "the process has no narrative (description or owner note)")
    f.flush("Blue Prism")
    return len(stages)


FIXES = {
    "RPA-ACC-001": ["Run the bot under a dedicated service account kept in the credential vault, not a named person's account typed into the file."],
    "RPA-ACT-001": ["Give the bot only the rights it needs. Avoid registry, account and service changes, and recursive deletes, in bots that run unattended.",
                    "If a powerful action is needed, restrict it to one reviewed step and one machine."],
    "RPA-DATA-001": ["Send data only to approved destinations: company mailboxes, sftp or ftps, and the approved file service. Remove personal mailboxes and sharing or tunnel services."],
    "RPA-NET-002": ["Turn certificate and SSL/TLS checks back on, and fix the certificate problem they were hiding."],
    "RPA-CFG-001": ["Handle each error: log it, stop or retry in a controlled way, and raise an alert for the people who run the bot."],
    "RPA-INJ-001": ["Pass values as query parameters or as separate arguments. Check each value against an allowed list before it reaches a query or a command."],
    "RPA-DEP-001": ["Do not download and run code from a bot. Install approved packages on the runners ahead of time, at fixed versions."],
    "RPA-GOV-001": ["Add a description, an owner and a contact to every bot or process, so someone is responsible for it."],
    "RPA-GOV-002": ["Point production bots at production systems only, and keep a separate copy of the bot for testing."],
    "RPA-LOG-001": ["Keep step logging on, add error handling with an alert, and never write passwords, tokens or secrets to a log."],
    "RPA-SEC-002": ["Keep passwords in the credential manager or vault and read them at run time. Do not expose a password data item as environment or session data."],
}
ALTERNATIVES = {
    "RPA-ACC-001": ("Credential vault", "Store the account in the vault and let the bot request it at run time."),
    "RPA-ACT-001": ("Approved service", "Let an approved service or an administrator's script do the powerful step, and call it from the bot."),
    "RPA-DATA-001": ("Approved gateway", "Send files and mail through an approved gateway that checks destinations."),
    "RPA-NET-002": ("Trusted certificate store", "Add the issuing certificate to the runner's trusted store."),
    "RPA-CFG-001": ("Central error handler", "Route every failure to one handler that logs it and alerts someone."),
    "RPA-INJ-001": ("Stored procedure", "Call a stored procedure that takes typed parameters."),
    "RPA-DEP-001": ("Golden image", "Build the runner image with the packages the bots need."),
    "RPA-GOV-001": ("Bot register", "Keep a register of every bot with its owner and purpose."),
    "RPA-GOV-002": ("Environment variables", "Read system addresses from per-environment settings."),
    "RPA-LOG-001": ("Orchestrator logging", "Use the control room's audit and run logs, and review them."),
    "RPA-SEC-002": ("Vault credentials", "Use a credential vault object for every password."),
}
