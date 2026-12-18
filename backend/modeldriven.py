"""Static analysis of the model-driven (Dataverse) parts of a Power Platform solution .zip.

Reads: solution.xml, customizations.xml (security roles, model-driven apps, tables and columns, web resource list, plug-in
assemblies and steps), the web resource files and the environment variable files.

`read_solution` turns those into one plain JSON document, so a solution is stored, re-scanned, gated and reported like any
other file. `scan_dataverse` applies the MD-* rules to that document.

Only the exported files are read. Nothing is run, no environment is contacted, and compiled plug-in assemblies and canvas
apps are listed but not opened. A solution holds only what its maker added to it: a role, table or column that is not in the
export is not checked, and who is assigned to a role is not part of a solution at all.
"""
import json
import re
import xml.etree.ElementTree as ET

import scanner
from agentscan import REDACTED, TOKEN_RES, _literal
from rpascan import _finish, _http_hits

FORMAT = "dataverse-solution"
MAX_XML_BYTES = 60 * 1024 * 1024
MAX_FILE_BYTES = 2 * 1024 * 1024        # one web resource
MAX_WEB_TOTAL = 5 * 1024 * 1024         # all web resource text kept in the document
MAX_SHOWN_LINES = 400
TEXT_WEB_TYPES = {"1": "HTML", "3": "JavaScript"}
ENV_TYPES = {"100000000": "Text", "100000001": "Number", "100000002": "Yes/No", "100000003": "JSON", "100000004": "Data source",
             "100000005": "Secret"}

# ---- reading the zip ------------------------------------------------------------------------------------------------


def _xml(data: bytes):
    if len(data) > MAX_XML_BYTES:
        raise ValueError("file is too large")
    upper = data.upper()
    if b"<!DOCTYPE" in upper or b"<!ENTITY" in upper:
        raise ValueError("file contains a DTD or entity definition, which is not read for safety")
    try:
        return ET.fromstring(data)
    except ET.ParseError:
        raise ValueError("not valid XML")


def _all(el, tag: str) -> list:
    tag = tag.lower()
    return [e for e in el.iter() if isinstance(e.tag, str) and e.tag.lower() == tag]


def _kid(el, tag: str):
    tag = tag.lower()
    return next((c for c in el if isinstance(c.tag, str) and c.tag.lower() == tag), None)


def _val(el, *names: str) -> str:
    """An attribute or child element of that name, whatever its capitals."""
    for name in names:
        low = name.lower()
        for k, v in el.attrib.items():
            if k.lower() == low and v.strip():
                return v.strip()
        child = _kid(el, name)
        if child is not None and (child.text or "").strip():
            return child.text.strip()
    return ""


def _section(root, tag: str, item: str) -> list:
    sec = _kid(root, tag)
    return [e for e in sec if isinstance(e.tag, str) and e.tag.lower() == item.lower()] if sec is not None else []


def _label(el) -> str:
    for tag in ("LocalizedName", "displayname"):
        for e in _all(el, tag):
            text = e.get("description") or e.get("default")
            if text:
                return text
    return ""


def _apps(root) -> list[dict]:
    return [{"name": _val(a, "UniqueName", "Name"), "label": _label(a),
             "roles": [r.get("id") or _val(r, "id") for r in _all(a, "Role")],
             "components": len(_all(a, "AppModuleComponent"))} for a in _section(root, "AppModules", "AppModule")]


def _roles(root) -> list[dict]:
    return [{"name": _val(r, "name") or "(unnamed role)",
             "privileges": [{"name": p.get("name", ""), "level": p.get("level", "")} for p in _all(r, "RolePrivilege")]}
            for r in _section(root, "Roles", "Role")]


def _tables(root) -> list[dict]:
    out = []
    for e in _section(root, "Entities", "Entity"):
        name_el = _kid(e, "Name")
        name = (name_el.text or "").strip() if name_el is not None else ""
        info = _kid(e, "EntityInfo")
        ent = _kid(info, "entity") if info is not None else None
        if ent is None:
            continue
        name = name or ent.get("Name", "")
        columns = []
        attrs = _kid(ent, "attributes")
        for a in (list(attrs) if attrs is not None else []):
            col = _val(a, "Name", "LogicalName", "PhysicalName")
            if col:
                columns.append({"name": col.lower(), "label": _label(a), "type": _val(a, "Type").lower(), "secured": _val(a, "IsSecured") == "1"})
        out.append({"name": name, "label": (name_el.get("LocalizedName", "") if name_el is not None else ""),
                    "audit": {"1": True, "0": False}.get(_val(ent, "IsAuditEnabled")), "columns": columns})
    return out


def _env_vars(files: dict, read) -> list[dict]:
    found: dict[str, dict] = {}
    for low in files:
        m = re.fullmatch(r"environmentvariabledefinitions/([^/]+)/(environmentvariabledefinition\.xml|environmentvariablevalues\.json)", low)
        if not m:
            continue
        data = read(low, MAX_FILE_BYTES)
        if data is None:
            continue
        var = found.setdefault(m.group(1), {"name": m.group(1), "type": "", "default": "", "value": ""})
        try:
            if low.endswith(".xml"):
                el = _xml(data)
                var["name"] = el.get("schemaname") or var["name"]
                var["type"] = ENV_TYPES.get(_val(el, "type"), _val(el, "type"))
                var["default"] = _val(el, "defaultvalue")
            else:
                doc = json.loads(data.decode("utf-8-sig"))
                rows = doc.get("environmentvariablevalues", {}).get("environmentvariablevalue", [])
                for row in rows if isinstance(rows, list) else [rows]:
                    var["value"] = str(row.get("value", "")) or var["value"]
        except (ValueError, UnicodeDecodeError, AttributeError):
            continue
    return list(found.values())


def read_solution(names: dict, read) -> tuple[dict | None, list[dict]]:
    """`names` maps lower-case archive paths to real ones; `read(lower_path, limit)` returns bytes, or None when missing or too big.

    Returns (document or None when the solution has no model-driven parts, skipped files)."""
    skipped: list[dict] = []
    if "customizations.xml" not in names:
        return None, skipped
    data = read("customizations.xml", MAX_XML_BYTES)
    try:
        if data is None:
            raise ValueError("file is too large")
        root = _xml(data)
    except ValueError as e:
        return None, [{"file": "customizations.xml", "reason": str(e)}]

    solution = {"uniqueName": "", "version": "", "managed": None, "publisher": None}
    manifest = read("solution.xml", MAX_FILE_BYTES) if "solution.xml" in names else None
    if manifest is not None:
        try:
            man = _xml(manifest)
            sm = (_all(man, "SolutionManifest") or [man])[0]
            solution = {"uniqueName": _val(sm, "UniqueName"), "version": _val(sm, "Version"),
                        "managed": {"1": True, "0": False}.get(_val(sm, "Managed")),
                        "publisher": _val(_kid(sm, "Publisher"), "UniqueName") if _kid(sm, "Publisher") is not None else ""}
        except ValueError as e:
            skipped.append({"file": "solution.xml", "reason": str(e)})

    web, total = [], 0
    for w in _section(root, "WebResources", "WebResource"):
        item = {"name": _val(w, "Name"), "type": _val(w, "WebResourceType"), "text": None}
        if item["type"] in TEXT_WEB_TYPES:
            path = _val(w, "FileName").lstrip("/").lower()
            body = read(path, MAX_FILE_BYTES) if path else None
            if body is None or total + len(body) > MAX_WEB_TOTAL:
                skipped.append({"file": item["name"] or path, "reason": "web resource not analysed (missing from the zip, or over the size limit)"})
            else:
                total += len(body)
                item["text"] = body.decode("utf-8-sig", errors="replace")
        web.append(item)

    assemblies = [{"name": (_val(a, "FullName", "Name") or "(unnamed)").split(",")[0], "isolation": _val(a, "IsolationMode")}
                  for a in _all(root, "PluginAssembly")]
    steps = [{"name": _val(s, "Name") or "(unnamed step)", "type": _val(s, "PluginTypeName"),
              "impersonates": _val(s, "ImpersonatingUserId", "ImpersonatingUserIdName"),
              "configuration": _val(s, "Configuration")} for s in _all(root, "SdkMessageProcessingStep")]

    doc = {"format": FORMAT, "solution": solution, "apps": _apps(root), "roles": _roles(root), "tables": _tables(root),
           "webResources": web, "pluginAssemblies": assemblies, "pluginSteps": steps,
           "environmentVariables": _env_vars(names, read),
           "canvasApps": sorted({names[n].rsplit("/", 1)[-1] for n in names if n.endswith(".msapp")}),
           "classicProcesses": sorted({names[n].rsplit("/", 1)[-1] for n in names if n.startswith("workflows/") and n.endswith(".xaml")})}
    parts = ("apps", "roles", "tables", "webResources", "pluginAssemblies", "pluginSteps", "environmentVariables")
    return (doc if any(doc[k] for k in parts) else None), skipped


# ---- rules ----------------------------------------------------------------------------------------------------------

ADMIN_PRIVILEGES = {p.lower() for p in (
    "prvCreateRole", "prvWriteRole", "prvAssignRole", "prvCreatePluginAssembly", "prvWritePluginAssembly",
    "prvCreateSdkMessageProcessingStep", "prvWriteSdkMessageProcessingStep", "prvCreateWebResource", "prvWriteWebResource",
    "prvImportCustomization", "prvWriteOrganization", "prvCreateFieldSecurityProfile", "prvWriteFieldSecurityProfile")}
DESTRUCTIVE_PRIVILEGES = {"prvbulkdelete", "prvdeleteauditpartitions", "prvdeleterecordchangehistory", "prvdeleteaudit"}
DELEGATE_PRIVILEGE = "prvactonbehalfofanotheruser"
BROAD_VERB = re.compile(r"^prv(Delete|Write|Assign|Share)(\w+)$", re.I)

SENSITIVE_PART = ("socialsecurity", "socialinsurance", "nationalid", "nationalinsurance", "passport", "dateofbirth", "birthdate",
                  "salary", "compensation", "iban", "bankaccount", "creditcard", "cardnumber", "taxid", "taxnumber", "medical",
                  "diagnosis", "healthcard", "ethnicity", "religion", "driverlicen", "driverslicen")
SENSITIVE_WORD = {"ssn", "sin", "dob", "cvv", "nin"}
CREDENTIAL_PART = ("password", "passwd", "clientsecret", "apikey", "secretkey", "accesstoken", "refreshtoken", "privatekey", "connectionstring")
NOT_A_CREDENTIAL = ("expir", "date", "lastchange", "reset", "policy", "required", "attempt", "count", "changed", "age", "hint")
TEXT_COLUMNS = {"", "nvarchar", "ntext", "memo", "text", "string", "multiline"}

JS_SECRET = re.compile(r"""(?ix)\b[\w$.]*(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|subscription[_-]?key)[\w$]*
                           ["']?\s*[:=]\s*(?P<q>["'])(?P<v>[^"'\n]{6,})(?P=q)""")
JS_HEADER = re.compile(r"""(?i)["'](authorization|x-api-key|ocp-apim-subscription-key)["']\s*[,:]\s*(?P<q>["'])(?:(?:bearer|basic)\s+)?(?P<v>[A-Za-z0-9+/_\-.=]{12,})(?P=q)""")
JS_BEARER = re.compile(r"""(?i)["'](?:bearer|basic)\s+(?P<v>[A-Za-z0-9+/_\-.=]{16,})["']""")
JS_EVAL = re.compile(r"""\beval\s*\(|\bnew\s+Function\s*\(|\bset(?:Timeout|Interval)\s*\(\s*["']""")
JS_HTML = re.compile(r"""\.(?:inner|outer)HTML\s*\+?=(?!=)(?!\s*(?:""|''|"[^"\n+]*"|'[^'\n+]*')\s*(?:;|$))|\bdocument\.write(?:ln)?\s*\(|\.insertAdjacentHTML\s*\(|(?:\$|jQuery)\([^;\n]*\)\.(?:html|append)\s*\(\s*[A-Za-z_$]""", re.M)
JS_STORAGE = re.compile(r"""(?i)\b(?:localStorage|sessionStorage)(?:\.setItem\s*\(|\[)[^,;\]\n]{0,80}(?:token|password|pwd|secret|api[_-]?key|credential|ssn)""")
JS_UNSUPPORTED = (
    (re.compile(r"\bXrm\.Page\b"), "uses Xrm.Page, which is deprecated"),
    (re.compile(r"(?i)XRMServices/2011"), "calls the removed or deprecated 2011 web service endpoint"),
    (re.compile(r"\b(?:window\.(?:top|parent)|parent)\.(?:Xrm|document)\b"), "reaches into the parent page, which is not supported"),
    (re.compile(r"""(?i)\.open\s*\(\s*["'](?:GET|POST|PUT|PATCH|DELETE)["']\s*,[^;]{0,300}?,\s*false\s*\)"""), "makes a synchronous request, which freezes the form"),
    (re.compile(r"""\b(?:window\.)?(?:parent\.)?document\.(?:getElementById|querySelector(?:All)?)\s*\(\s*["'](?:crm|header_|navTab|tab\d)"""), "changes the app's own page elements, which is not supported"),
)
JS_POSTMESSAGE = re.compile(r"""\.postMessage\s*\([^;]{0,300}?,\s*["']\*["']""")
JS_CALLS = re.compile(r"\bfetch\s*\(|XMLHttpRequest|\$\.(?:ajax|get|post|getJSON)\s*\(|sendBeacon\s*\(")
HTTPS_URL = re.compile(r"""["'`]https://([A-Za-z0-9.\-]+)""")
OWN_HOSTS = re.compile(r"(^|\.)(dynamics\.com|microsoft\.com|microsoftonline\.com|office\.com|sharepoint\.com|powerapps\.com|w3\.org)$", re.I)
ENV_URL = re.compile(r"(?i)https://[a-z0-9\-]+\.(?:api\.)?crm\d*\.dynamics\.com")
JQUERY_VERSION = re.compile(r"(?i)jQuery(?:\s+JavaScript\s+Library)?\s+v(\d+)\.(\d+)\.(\d+)")
# The file name must be the library itself (jquery.js, moment-2.29.4.min.js), so that "reactivate.js" or "jquery_claimform.js" are still read.
LIBRARY_NAME = re.compile(r"(?i)(?:^|[/_])(?:jquery|bootstrap|moment|angular|react|react-dom|lodash|knockout)(?:[-._]v?\d+(?:\.\d+)*)?(?:[-._](?:min|slim))*(?:\.js)?$")

FIXES: dict[str, list[str]] = {
    "MD-ROLE-001": ["Remove the 'Act on Behalf of Another User' privilege from the role.",
                    "If an integration must act for users, give that privilege only to a dedicated delegate role held by its application user, never by people."],
    "MD-ROLE-002": ["Remove the administration privileges from roles meant for app users.",
                    "Keep changes to roles, plug-ins, web resources and organisation settings with the platform's administrator and customiser roles."],
    "MD-ROLE-003": ["For each table listed, lower Delete, Write, Assign and Share to User or Business Unit level unless the job needs the whole organisation.",
                    "Where a few people need organisation-wide access, put it in a separate role and assign it to them only."],
    "MD-ROLE-004": ["Remove bulk delete and audit-history deletion from the role.",
                    "Run clean-up with an administrator account that is used only for that."],
    "MD-APP-001": ["In the app designer, share the app with named security roles only.",
                   "Check in the target environment who can open the app after import."],
    "MD-DATA-001": ["Turn on column security for the column and grant read and update through a column security profile to the people who need it.",
                    "If the data is not needed, remove the column or stop collecting it."],
    "MD-DATA-002": ["Do not keep passwords, keys or tokens in a table column. Use a secret-type environment variable backed by a key vault, or the connection's own credential store.",
                    "Treat values already saved in the column as exposed: change them and clear the column."],
    "MD-AUD-001": ["Turn on auditing for the table (and for the columns that matter), and check that auditing is on for the environment."],
    "MD-SEC-001": ["Remove the value. Anything in a web resource can be read by every user of the app, so move the call that needs the secret to a plug-in, custom API or flow.",
                   "Keep secrets in a secret-type environment variable backed by a key vault.",
                   "Treat the exposed value as compromised: change it and remove it from old solution exports and version control history."],
    "MD-NET-001": ["Change the address to https:// and confirm the service supports TLS."],
    "MD-WEB-001": ["Replace eval, new Function and string-based timers with ordinary functions; use JSON.parse for data."],
    "MD-WEB-002": ["Use textContent, or build elements with the DOM API, for anything that comes from data.",
                   "If HTML is really required, clean it with a maintained sanitiser before inserting it."],
    "MD-WEB-003": ["Do not keep tokens or passwords in localStorage or sessionStorage; any script on the page can read them."],
    "MD-WEB-004": ["Use the supported client API: formContext from the execution context instead of Xrm.Page, the Web API through Xrm.WebApi, and asynchronous requests.",
                   "Do not read or change the app's own page elements."],
    "MD-WEB-005": ["Replace '*' with the exact origin that should receive the message, and check event.origin where messages are received."],
    "MD-WEB-006": ["Confirm the service is approved and list exactly what the script sends.",
                   "Move the call to a custom connector, custom API or plug-in so data loss prevention and server-side logging apply."],
    "MD-WEB-007": ["Update jQuery to a supported 3.5 or later release, or remove it and use the platform's client API."],
    "MD-PLG-001": ["Register the assembly in sandbox isolation. Isolation 'None' gives the code full access to the server and is not allowed online."],
    "MD-PLG-002": ["Confirm the step needs to run as that user. Prefer the calling user, or a dedicated application user with only the access the step needs."],
    "MD-PLG-003": ["Review the assembly's source code, keep it in version control, and scan it with a code analysis tool. Falcon Scan does not open compiled assemblies."],
    "MD-CFG-001": ["Keep environment addresses and values out of the solution: use environment variables, remove their current values before export, and set them in each environment."],
    "MD-ALM-001": ["Deploy managed solutions to test and production; keep unmanaged solutions in development."],
}
ALTERNATIVES: dict[str, dict] = {
    "MD-ROLE-001": {"title": "Run the work as the integration's own user", "steps": ["Give the application user the few privileges it needs and record the real requester in a column or log."]},
    "MD-ROLE-002": {"title": "Time-limited elevation", "steps": ["Assign an administrator role only for the length of a change, through your privileged access process."]},
    "MD-ROLE-003": {"title": "Use teams and business units", "steps": ["Give records to owner teams and grant access at team or business unit level."]},
    "MD-ROLE-004": {"title": "Use retention jobs", "steps": ["Have an administrator schedule reviewed retention or bulk-delete jobs."]},
    "MD-APP-001": {"title": "Control access through groups", "steps": ["Map the app's roles to directory security groups and review membership regularly."]},
    "MD-DATA-001": {"title": "Move sensitive data to its own table", "steps": ["Keep it in a related table that only a small role can read."]},
    "MD-DATA-002": {"title": "Store a reference, not the secret", "steps": ["Save the name of a key vault secret in the column and read the value only on the server."]},
    "MD-AUD-001": {"title": "Record changes elsewhere", "steps": ["Send changes to a central monitoring service with a flow or plug-in."]},
    "MD-SEC-001": {"title": "Call a server-side endpoint", "steps": ["Expose a custom API that holds the secret and checks the user's privileges before calling the service."]},
    "MD-NET-001": {"title": "Use a private connection", "steps": ["Reach the service through a gateway or private endpoint that provides TLS."]},
    "MD-WEB-001": {"title": "Use a lookup of allowed actions", "steps": ["Map allowed names to functions instead of building code from text."]},
    "MD-WEB-002": {"title": "Use a component framework control", "steps": ["Render rich content in a Power Apps component framework control that escapes data by default."]},
    "MD-WEB-003": {"title": "Let the platform sign the request", "steps": ["Call through Xrm.WebApi or a custom connector so the script never handles a token."]},
    "MD-WEB-004": {"title": "Use business rules", "steps": ["Replace simple show, hide and require scripts with business rules, which need no code."]},
    "MD-WEB-005": {"title": "Use the platform's messaging", "steps": ["Pass data through the supported client API instead of browser messages."]},
    "MD-WEB-006": {"title": "Go through your API gateway", "steps": ["Send outside calls through a gateway that authenticates, filters and logs them."]},
    "MD-WEB-007": {"title": "Use the built-in browser features", "steps": ["querySelector and fetch cover most of what older jQuery code does."]},
    "MD-PLG-001": {"title": "Move the work outside the platform", "steps": ["Run code that needs full access in an Azure Function and call it from a sandboxed plug-in."]},
    "MD-PLG-002": {"title": "Check the caller in code", "steps": ["Run as the calling user and use elevated access only for the one operation that needs it."]},
    "MD-PLG-003": {"title": "Use low-code logic", "steps": ["Where a business rule or cloud flow can do the job, use it so the logic can be reviewed in the solution."]},
    "MD-CFG-001": {"title": "Set values in the pipeline", "steps": ["Supply environment variable values from a deployment settings file per environment."]},
    "MD-ALM-001": {"title": "Build managed packages in a pipeline", "steps": ["Export from development, build the managed package automatically, and deploy only that."]},
}
EXAMPLES: dict[str, dict] = {
    "MD-WEB-002": {"before": "element.innerHTML = record.description;", "after": "element.textContent = record.description;"},
    "MD-WEB-004": {"before": 'var name = Xrm.Page.getAttribute("name").getValue();',
                   "after": 'var name = executionContext.getFormContext().getAttribute("name").getValue();'},
}
scanner.FIXES.update(FIXES)
scanner.ALTERNATIVES.update(ALTERNATIVES)
scanner.EXAMPLES.update(EXAMPLES)


def kind_of(content) -> str | None:
    return FORMAT if isinstance(content, dict) and content.get("format") == FORMAT else None


def _strip_comments(js: str) -> str:
    """Blank out comments, keeping line numbers. Quoted text is left alone."""
    token = re.compile(r"""(?P<str>"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`)|(?P<com>/\*.*?\*/|(?<![\\:])//[^\n]*)""", re.S)
    return token.sub(lambda m: m.group("str") or "\n" * m.group("com").count("\n"), js)


def _line(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _lines(text: str, positions: list[int]) -> str:
    nums = sorted({_line(text, p) for p in sorted(positions)[:200]})
    return ("line " if len(nums) == 1 else "lines ") + ", ".join(map(str, nums[:5])) + (" and more" if len(nums) > 5 else "")


def _listed(items: list[str], n: int = 6) -> str:
    return ", ".join(items[:n]) + (f" and {len(items) - n} more" if len(items) > n else "")


def _secret_values(text: str) -> list[tuple[int, str]]:
    """(position, secret) for literal credentials in script or configuration text."""
    out = []
    for rx in (JS_SECRET, JS_HEADER, JS_BEARER):
        for m in rx.finditer(text):
            v = m.group("v")
            # skip prose, and column or setting names such as "new_password"
            # also skip constants named like their meaning (FORGOT_PASSWORD) and web paths (api/v2/user/reset-password)
            if " " in v or re.fullmatch(r"[a-z]+(_[a-z]+)+|[A-Za-z]{1,12}|[A-Z][A-Z0-9]*(_[A-Z0-9]+)+|/?[a-z0-9{}:_.\-]+(/[a-z0-9{}:_.\-]+)+/?", v) or not _literal(v):
                continue
            out.append((m.start("v"), v))
    for rx in TOKEN_RES:
        out.extend((m.start(), m.group(0)) for m in rx.finditer(text))
    return out


def _redact_text(text: str, secrets: list[str]) -> str:
    for s in sorted(set(secrets), key=len, reverse=True):
        text = text.replace(s, REDACTED)
    return text


def _compact(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def _column_kind(col: dict) -> str | None:
    """'credential' | 'sensitive' | None, judged by the column's names only."""
    bare = col["name"].split("_", 1)[-1]
    names = [_compact(bare), _compact(col.get("label", ""))]
    words = set(re.split(r"[^a-z0-9]+", f"{bare} {col.get('label', '')}".lower()))
    if col.get("type", "") in TEXT_COLUMNS and any(p in n for n in names for p in CREDENTIAL_PART) \
            and not any(x in n for n in names for x in NOT_A_CREDENTIAL):
        return "credential"
    if words & SENSITIVE_WORD or any(p in n for n in names for p in SENSITIVE_PART):
        return "sensitive"
    return None


def _custom_table(name: str) -> bool:
    return "_" in name and not name.lower().startswith(("msdyn_", "msdynce_", "mspp_", "adx_", "msfp_"))


class _Out:
    def __init__(self):
        self.findings, self.steps = [], []

    def add(self, sev, rule, title, detail, where, jpath):
        self.findings.append({"severity": sev, "ruleId": rule, "title": title, "detail": detail, "location": where,
                              "jsonPath": [str(p) for p in jpath], "fix": scanner.FIXES.get(rule, []),
                              "alternative": scanner.ALTERNATIVES.get(rule), "example": scanner.EXAMPLES.get(rule)})

    def step(self, sid, name, typ, path, shown):
        self.steps.append({"id": sid, "kind": "action", "name": name, "type": typ, "path": path, "depth": 0,
                           "connector": None, "connection": None, "json": shown})


def _check_roles(roles, out: _Out):
    for i, role in enumerate(roles):
        name, sid = role["name"], f"role:{i}:{role['name']}"
        privs = [(p.get("name", ""), p.get("level", "")) for p in role.get("privileges", [])]
        low = {n.lower() for n, _ in privs}
        jp = ["roles", i, "privileges"]
        out.step(sid, name, "Security role", f"roles[{i}] {name}", role)
        if DELEGATE_PRIVILEGE in low:
            out.add("High", "MD-ROLE-001", "Role can act on behalf of another user",
                    f"Role '{name}' holds the privilege to act as other users, so its holder's actions can appear as someone else's.", sid, jp)
        admin = [n for n, _ in privs if n.lower() in ADMIN_PRIVILEGES]
        if admin:
            out.add("High", "MD-ROLE-002", "Role grants administration privileges",
                    f"Role '{name}' can change security, code or organisation settings: {_listed(admin)}.", sid, jp)
        broad: dict[str, list[str]] = {}
        for n, level in privs:
            m = BROAD_VERB.match(n)
            if m and level.lower() == "global" and n.lower() not in ADMIN_PRIVILEGES:
                broad.setdefault(m.group(2), []).append(m.group(1))
        if broad:
            rows = [f"{table} ({', '.join(sorted(v))})" for table, v in sorted(broad.items())]
            out.add("Medium", "MD-ROLE-003", "Role can change records across the whole organisation",
                    f"Role '{name}' has organisation-level change access to {len(broad)} table(s): {_listed(rows)}.", sid, jp)
        destroy = [n for n, _ in privs if n.lower() in DESTRUCTIVE_PRIVILEGES]
        if destroy:
            out.add("Medium", "MD-ROLE-004", "Role can bulk delete records or audit history",
                    f"Role '{name}' holds: {_listed(destroy)}.", sid, jp)


def _check_apps(apps, out: _Out):
    for i, app in enumerate(apps):
        name = app.get("label") or app.get("name") or "(unnamed app)"
        sid = f"app:{i}:{name}"
        out.step(sid, name, "Model-driven app", f"apps[{i}] {name}", app)
        if not app.get("roles"):
            out.add("Low", "MD-APP-001", "App is not limited to named security roles",
                    f"The export lists no security role for app '{name}'. Confirm who it is shared with.", sid, ["apps", i, "roles"])


def _check_tables(tables, out: _Out):
    for i, t in enumerate(tables):
        name = t.get("name") or "(unnamed table)"
        sid = f"table:{i}:{name}"
        out.step(sid, t.get("label") or name, "Table", f"tables[{i}] {name}", t)
        holds_sensitive = False
        for c, col in enumerate(t.get("columns", [])):
            kind = _column_kind(col)
            if not kind:
                continue
            holds_sensitive = True
            where = ["tables", i, "columns", c]
            if kind == "credential":
                out.add("High", "MD-DATA-002", "Column appears to store a password or key",
                        f"Column '{name}.{col['name']}' is named like a credential and is stored as ordinary text" +
                        (" (column security is on)." if col.get("secured") else "."), sid, where)
            elif not col.get("secured"):
                out.add("Medium", "MD-DATA-001", "Sensitive-looking column without column security",
                        f"Column '{name}.{col['name']}' looks like personal or financial data and column security is off, "
                        "so everyone who can read the row can read it. Judged by the column name only.", sid, where)
        if t.get("audit") is False and _custom_table(name):
            out.add("Medium" if holds_sensitive else "Low", "MD-AUD-001", "Auditing is off for a table",
                    f"Table '{name}' has auditing off" + (" although it has sensitive-looking columns." if holds_sensitive else "."),
                    sid, ["tables", i, "audit"])


def _check_text(label: str, text: str, sid: str, jp: list, out: _Out) -> list[str]:
    """Secret, plain-HTTP and environment-address checks shared by scripts, plug-in settings and environment variables."""
    secrets = _secret_values(text)
    if secrets:
        out.add("High", "MD-SEC-001", "Hard-coded secret in the solution",
                f"{label} holds a literal credential ({_lines(text, [p for p, _ in secrets])}). The value is hidden in this report.", sid, jp)
    for host in sorted(set(_http_hits(text))):
        out.add("High", "MD-NET-001", "Unencrypted HTTP address", f"{label} uses http://{host}.", sid, jp)
    if ENV_URL.search(text):
        out.add("Low", "MD-CFG-001", "Environment-specific value in the solution",
                f"{label} has a Dataverse environment address typed in, so it keeps pointing at that environment after deployment.", sid, jp)
    return [s for _, s in secrets]


def _check_web(resources, out: _Out):
    for i, w in enumerate(resources):
        text = w.get("text")
        if not isinstance(text, str):
            continue
        name = w.get("name") or f"web resource {i + 1}"
        sid = f"webresource:{i}:{name}"
        label = f"Web resource '{name}'"
        jp = ["webResources", i, "text"]
        version = JQUERY_VERSION.search(text[:2000])
        if version and tuple(map(int, version.groups())) < (3, 5, 0):
            out.add("Medium", "MD-WEB-007", "Outdated jQuery library",
                    f"{label} is jQuery {'.'.join(version.groups())}; releases before 3.5.0 have known cross-site scripting issues.", sid, jp)
        library = bool(version) or bool(LIBRARY_NAME.search(name))
        code = _strip_comments(text) if w.get("type") == "3" else re.sub(r"<!--.*?-->", lambda m: "\n" * m.group(0).count("\n"), text, flags=re.S)
        secrets: list[str] = []
        secrets = _check_text(label, code, sid, jp, out)          # secrets and addresses are checked in every file
        if not library:                       # third-party library code is otherwise judged by its version, not line by line
            for rx, rule, sev, title, why in (
                    (JS_EVAL, "MD-WEB-001", "Medium", "Script builds code from text", "runs text as code"),
                    (JS_HTML, "MD-WEB-002", "Medium", "Script inserts unescaped HTML", "inserts values as HTML, which allows cross-site scripting if they come from data"),
                    (JS_STORAGE, "MD-WEB-003", "Medium", "Secret kept in browser storage", "saves a token, password or key in browser storage"),
                    (JS_POSTMESSAGE, "MD-WEB-005", "Medium", "Message sent to any website", "posts a browser message to any origin ('*')")):
                hits = [m.start() for m in rx.finditer(code)]
                if hits:
                    out.add(sev, rule, title, f"{label} {why} ({_lines(code, hits)}).", sid, jp)
            for rx, why in JS_UNSUPPORTED:
                hits = [m.start() for m in rx.finditer(code)]
                if hits:
                    out.add("Low", "MD-WEB-004", "Unsupported or deprecated client code", f"{label} {why} ({_lines(code, hits)}).", sid, jp)
            if JS_CALLS.search(code):
                hosts = sorted({h.lower() for h in HTTPS_URL.findall(code) if not OWN_HOSTS.search(h)})
                if hosts:
                    out.add("Medium", "MD-WEB-006", "Script calls an outside service",
                            f"{label} makes web requests and names these outside addresses: {_listed(hosts)}.", sid, jp)
        shown = _redact_text(text, secrets).split("\n")
        out.step(sid, name, TEXT_WEB_TYPES.get(w.get("type", ""), "Web resource"), f"webResources[{i}] {name}",
                 {"name": name, "lines": [ln[:500] for ln in shown[:MAX_SHOWN_LINES]],
                  **({"note": f"first {MAX_SHOWN_LINES} of {len(shown)} lines shown"} if len(shown) > MAX_SHOWN_LINES else {})})


def _check_plugins(assemblies, steps, out: _Out):
    for i, a in enumerate(assemblies):
        sid = f"assembly:{i}:{a['name']}"
        out.step(sid, a["name"], "Plug-in assembly", f"pluginAssemblies[{i}] {a['name']}", a)
        if a.get("isolation") == "1":
            out.add("High", "MD-PLG-001", "Plug-in assembly is not sandboxed",
                    f"Assembly '{a['name']}' is registered with isolation 'None' (full trust).", sid, ["pluginAssemblies", i, "isolation"])
        out.add("Low", "MD-PLG-003", "Custom plug-in code needs its own review",
                f"Assembly '{a['name']}' is compiled code that Falcon Scan does not open.", sid, ["pluginAssemblies", i, "name"])
    for i, s in enumerate(steps):
        sid = f"pluginstep:{i}:{s['name']}"
        config = s.get("configuration") or ""
        if s.get("impersonates") and set(s["impersonates"]) - set("{}0- "):
            out.add("Medium", "MD-PLG-002", "Plug-in step runs as a specific user",
                    f"Step '{s['name']}' runs as a chosen user instead of the person who triggered it.", sid, ["pluginSteps", i, "impersonates"])
        secrets = _check_text(f"Plug-in step '{s['name']}' configuration", config, sid, ["pluginSteps", i, "configuration"], out) if config else []
        out.step(sid, s["name"], "Plug-in step", f"pluginSteps[{i}] {s['name']}", {**s, "configuration": _redact_text(config, secrets)})


def _check_env(variables, out: _Out):
    for i, v in enumerate(variables):
        name, sid = v.get("name") or f"variable {i + 1}", f"envvar:{i}:{v.get('name')}"
        shown = dict(v)
        if v.get("type") != "Secret":       # a Secret-type variable holds a key vault reference, not the secret
            for field in ("default", "value"):
                text = v.get(field) or ""
                if not text:
                    continue
                label = f"Environment variable '{name}' ({'default value' if field == 'default' else 'current value'})"
                jp = ["environmentVariables", i, field]
                named = _column_kind({"name": "x_" + name.split("_", 1)[-1], "label": "", "type": ""}) == "credential"
                if named and " " not in text and _literal(text):
                    out.add("High", "MD-SEC-001", "Hard-coded secret in the solution",
                            f"{label} is named like a credential and holds a typed value. The value is hidden in this report.", sid, jp)
                    shown[field] = REDACTED
                else:
                    shown[field] = _redact_text(text, _check_text(label, text, sid, jp, out))
        if v.get("value"):
            out.add("Low", "MD-CFG-001", "Environment-specific value in the solution",
                    f"Environment variable '{name}' ships with a current value, which is carried into the next environment.", sid,
                    ["environmentVariables", i, "value"])
        out.step(sid, name, "Environment variable", f"environmentVariables[{i}] {name}", shown)


def scan_dataverse(filename: str, content: dict, policy: dict | None = None) -> dict:
    if kind_of(content) is None:
        raise ValueError("Not a Dataverse solution document.")
    base = filename.rsplit(".", 1)[0]
    sol = content.get("solution") or {}
    name = f"{sol.get('uniqueName') or base} (model-driven components)"
    out = _Out()

    def rows(key):
        return [x for x in content.get(key) or [] if isinstance(x, dict)]

    out.step("flow:config", name, "Metadata", "flow", sol)
    _check_apps(rows("apps"), out)
    _check_roles(rows("roles"), out)
    _check_tables(rows("tables"), out)
    _check_web(rows("webResources"), out)
    _check_plugins(rows("pluginAssemblies"), rows("pluginSteps"), out)
    _check_env(rows("environmentVariables"), out)
    out.steps[0]["kind"] = "flow"
    publisher = sol.get("publisher")
    if publisher is not None and (not publisher or re.match(r"(?i)^(default\s*publisher|defaultpublisher)", publisher)):
        out.add("Low", "MD-GOV-001", "Solution belongs to the default publisher",
                "The solution is owned by the environment's default publisher (or has none), so nobody in particular is responsible for it. "
                "Create your own publisher and record the owner and purpose.", "flow", ["solution", "publisher"])
    if sol.get("managed") is False:
        out.add("Low", "MD-ALM-001", "Solution is unmanaged",
                "This is an unmanaged export. That is normal in development; deploy a managed one to test and production.", "flow", ["solution", "managed"])
    scripts = [w for w in rows("webResources") if isinstance(w.get("text"), str)]
    md = {"Solution version": sol.get("version") or None,
          "Package": {True: "Managed", False: "Unmanaged"}.get(sol.get("managed")),
          "Model-driven apps": len(rows("apps")), "Security roles": len(rows("roles")), "Tables": len(rows("tables")),
          "Scripts and pages analysed": len(scripts), "Plug-in assemblies (not opened)": len(rows("pluginAssemblies")),
          "Environment variables": len(rows("environmentVariables")),
          "Canvas apps (not analysed)": len(content.get("canvasApps") or []) or None,
          "Classic workflows and business rules (not analysed)": len(content.get("classicProcesses") or []) or None}
    return _finish(base, name, "Power Platform model-driven", "Dataverse solution", out.steps, md, out.findings, policy)
