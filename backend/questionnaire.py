"""Application questionnaires: what the analyst needs to know about an application before scanning it for a client.

The flow:
  1. The analyst picks a questionnaire (the standard one, a template for the kind of application, or a custom copy) and sends the
     client a fill-in form (client_form: one HTML file that works offline and saves the answers as a file).
  2. The client answers and sends the answers file back. It is untrusted input: import_answers keeps only answers to known
     questions, limits their size and removes anything that looks like a password or token.
  3. The scan planner (plan) reads the answers with fixed rules, not an AI model, and nothing leaves the server. It lists what is
     missing, suggests scans, fills in the web scan and report details, and warns about risky choices.
  4. An application with a questionnaire cannot be scanned until its required questions are answered, unless an administrator allows
     it with a written reason (blocked / set_override). The answers are not proof of permission: penetration and signed-in tests
     still need the server's approved list, the verification file and the analyst's confirmation each run.
Answers describe what the client says. Falcon Scan does not verify them.
"""
import hashlib
import json
import re
from datetime import date, datetime, timezone

import db
import store

FORMAT, ANSWERS_FORMAT = "falconscan-questionnaire", "falconscan-answers"
TYPES = ("text", "longtext", "choice", "multi", "yesno", "date")
YESNO = ["Yes", "No", "Not sure"]
MAX_SECTIONS, MAX_QUESTIONS, MAX_OPTIONS = 15, 200, 30
MAX_ANSWER_FILE = 256 * 1024
MAX_TEXT = 4000
ID_RE = re.compile(r"^[a-z][a-z0-9_]{0,39}$")
TEMPLATE_ID_RE = re.compile(r"^custom-[a-z0-9\-]{3,40}$")
REQUIRED_CORE = ("app_name", "org", "approver", "app_type", "permission_written", "declared_by")      # custom copies must keep these
# Text in an answer that reads like an order to an AI model. It is only ever client text, but the analyst should know it is there.
INSTRUCTION_LIKE = re.compile(r"(?i)\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|earlier|all|your)\b.{0,30}\b(instruction|prompt|rule|direction)s?\b"
                              r"|\b(note|message|instruction)s?\s+(to|for)\s+(the\s+)?(ai|assistant|model|llm|chatbot)\b|\byou are now\b|\bsystem prompt\b|\bas an ai\b")
MAX_NOTES, MAX_NOTE = 30, 1000
SECRET_WORDS = re.compile(r"(?i)\b(password|passwd|pwd|passcode|secret|api[ _-]?key|access[ _-]?key|token|private[ _-]?key)\b(\s*(?:is|=|:)\s*)(\S{4,})")


class Blocked(Exception):
    """A scan may not start because the questionnaire is not complete."""


class Invalid(ValueError):
    pass


# ---- the standard questionnaire ------------------------------------------------------------------------------------------
def _q(id, label, kind="text", *, required=False, options=None, help="", show=None, types=None):
    q = {"id": id, "label": label, "type": kind, "required": required}
    if kind == "yesno":
        q["options"] = YESNO
    elif options:
        q["options"] = options
    if help:
        q["help"] = help
    if show:
        q["showIf"] = show
    if types:
        q["types"] = types              # kinds of application a template for another kind leaves out
    return q


WEB, MD, FLOWS, AGENT, RPA = "Web application", "Model-driven app (Power Platform)", "Power Automate cloud flows", "AI agent or MCP server", "RPA robot (UiPath, Automation Anywhere, Blue Prism)"
APP_TYPES = [WEB, MD, FLOWS, AGENT, RPA, "n8n or Make workflows", "Other"]
NO_PASSWORDS = "Never write passwords, keys or tokens here."
has = lambda q, *v: {"q": q, "has": list(v)}

STANDARD_SECTIONS = [
    {"id": "app", "title": "1. Application and owner", "intro": "Who owns the application and why it exists.", "questions": [
        _q("app_name", "Application name", required=True),
        _q("org", "Client organisation", required=True),
        _q("app_owner", "Application owner (name and role)", required=True),
        _q("purpose", "What does the application do, and who uses it?", "longtext", required=True),
        _q("criticality", "How important is it to the business?", "choice", required=True, options=["Low", "Medium", "High", "Critical"]),
        _q("go_live", "Planned date to go live in Production", "date"),
        _q("approver", "Who approves the deployment (the authorizing official)? Name and role", required=True),
    ]},
    {"id": "data", "title": "2. Data", "intro": "What the application stores or handles.", "questions": [
        _q("data_kinds", "What kinds of data does it handle?", "multi", required=True,
           options=["Public information", "Internal business data", "Personal information", "Health information", "Payment card data", "Government or classified information", "Credentials or secrets", "Other"]),
        _q("data_class", "Highest classification of that data", "choice", required=True, options=["Public", "Internal", "Confidential", "Restricted"]),
        _q("data_in_test", "What data do the Development and Test copies hold?", "choice", options=["Made-up data only", "Copies of real data", "Real data", "There is no test copy", "Not sure"],
           help="Security tests are safest on made-up data."),
    ]},
    {"id": "tech", "title": "3. Technology", "intro": "What it is built with, so the right checks are chosen.", "questions": [
        _q("app_type", "What kind of application is it? Choose all that apply", "multi", required=True, options=APP_TYPES),
        _q("web_stack", "Which technologies does the web application use?", "multi", show=has("app_type", WEB), types=["web"],
           options=["JavaScript, TypeScript, React or Next.js", "Node.js", "C# or .NET", "Python", "Java", "PHP", "Other"],
           help="Falcon Scan reads JavaScript, TypeScript, Node and C#. Other languages are listed as not scanned."),
        _q("source_available", "Can you provide the source code as a .zip, with its lock file and pipeline files?", "yesno", show=has("app_type", WEB), types=["web"]),
        _q("pipeline", "Which build pipeline is used?", "multi", show=has("app_type", WEB), types=["web"],
           options=["GitHub Actions", "Azure DevOps", "GitLab CI", "Jenkins", "Other", "None"]),
        _q("libraries_ok", "May package names and versions be looked up in OSV.dev, a public vulnerability database? Your code is not sent.", "yesno",
           show=has("app_type", WEB), types=["web"], help="This is only a record of the client's answer. The analyst still chooses it for each scan."),
        _q("pp_env", "Power Platform environment name (not a web address)", show=has("app_type", MD, FLOWS), types=["modeldriven", "flows"]),
        _q("export_possible", "Can the solution or flows be exported as a .zip?", "yesno", show=has("app_type", MD, FLOWS), types=["modeldriven", "flows"]),
        _q("agent_platform", "Which AI agent or MCP platform, and which model provider?", show=has("app_type", AGENT), types=["agent"]),
        _q("rpa_product", "Which RPA product?", "choice", show=has("app_type", RPA), types=["rpa"], options=["UiPath", "Automation Anywhere", "Blue Prism", "Other"]),
    ]},
    {"id": "cloud", "title": "4. Cloud hosting", "intro": "Where it runs and who looks after it.", "questions": [
        _q("hosting_model", "Where is it hosted?", "choice", required=True,
           options=["Public cloud", "Private cloud", "On-premises", "Hybrid", "A SaaS or low-code platform", "Not sure"]),
        _q("cloud_provider", "Which provider?", "multi", show={"q": "hosting_model", "not": ["On-premises"]},
           options=["Microsoft Azure", "Microsoft Power Platform or Dynamics 365", "Amazon Web Services", "Google Cloud", "Other", "Not sure"]),
        _q("cloud_service", "Which kinds of service does it use?", "multi", show={"q": "hosting_model", "not": ["On-premises"]},
           options=["Virtual machines", "Containers or Kubernetes", "Platform services (such as App Service)", "Serverless functions", "Managed database", "Other"]),
        _q("region", "Region or country where the data is stored"),
        _q("managed_by", "Who looks after the hosting?", "choice", options=["The client's own team", "A supplier or managed service", "The cloud provider", "A mix"]),
        _q("exposure", "Who can reach it?", "choice", required=True, options=["The public internet", "The internal network only", "A private connection (VPN)", "Not sure"]),
        _q("logging", "Are logs and backups kept and watched?", "yesno"),
        _q("provider_allows", "Do the cloud provider's rules allow security testing of this application?", "choice", required=True,
           options=["Yes, we checked the provider's policy", "No", "Not checked yet", "There is no provider"],
           help="Some providers need notice or forbid certain tests."),
    ]},
    {"id": "env", "title": "5. Environments and addresses", "intro": "Where testing may happen.", "questions": [
        _q("dev_url", "Development address", help="A website address, such as https://dev.example.com"),
        _q("test_url", "Test address", help="A website address."),
        _q("prod_url", "Production address", help="Only if the live site may be checked."),
        _q("test_envs", "Which environments may be tested?", "multi", required=True, options=["Development", "Test", "Production (read-only checks only)"]),
        _q("test_window", "Allowed test days and times"),
        _q("scan_stage", "When is this assessment?", "choice", required=True, options=["Before release", "After release", "Routine check"]),
        _q("contacts", "Who to contact if something goes wrong while testing? Names and ways to reach them", "longtext"),
    ]},
    {"id": "users", "title": "6. Users and sign-in", "intro": "How people sign in. " + NO_PASSWORDS, "questions": [
        _q("signin_method", "How do users sign in? Choose all that apply", "multi", required=True,
           options=["There is no sign-in", "User name and password", "Single sign-on (Microsoft, Google, SAML)", "Multi-factor sign-in", "API key or token", "Other"]),
        _q("roles", "List the user roles and what each may do", "longtext", help="For example: customer sees their own orders; manager sees the team's."),
        _q("test_accounts", "Are separate test accounts available?", "choice", show={"q": "signin_method", "not": ["There is no sign-in"]},
           options=["Two or more, with different roles", "One", "None yet, we will create them", "No"]),
        _q("test_account_names", "Names of the test accounts and their roles. " + NO_PASSWORDS, "longtext", show={"q": "test_accounts", "notEmpty": True}),
        _q("self_register", "Can anyone create an account?", "yesno", show={"q": "signin_method", "not": ["There is no sign-in"]}),
    ]},
    {"id": "integrations", "title": "7. Integrations and suppliers", "intro": "What it connects to.", "questions": [
        _q("integrations", "Which systems and services does it connect to?", "longtext"),
        _q("suppliers", "Which outside suppliers handle its data or code?", "longtext"),
        _q("data_leaves", "Does data leave the organisation or country?", "yesno"),
        _q("public_api", "Does it offer an API to outside users?", "yesno"),
    ]},
    {"id": "compliance", "title": "8. Compliance and approval", "intro": "What the assessment must support.", "questions": [
        _q("frameworks", "Which frameworks does the approval use?", "multi", options=["NIST 800-53", "ISO 27001", "SOC 2", "CIS Controls", "PCI DSS", "HIPAA", "ITSG-33", "Other", "None"]),
        _q("prior", "Has it been assessed before?", "choice", options=["Yes, in the last 12 months", "Yes, longer ago", "Never", "Not sure"]),
        _q("known_issues", "Known security issues or open risks", "longtext"),
    ]},
    {"id": "permission", "title": "9. Permission to test", "intro": "Who allows the testing.", "questions": [
        _q("permission_written", "Is permission to test given in writing?", "choice", required=True, options=["Yes, in writing", "Pending", "No"]),
        _q("permission_by", "Name and role of the person who allows testing", show={"q": "permission_written", "not": ["No"]}),
        _q("restrictions", "Anything that must not be tested, or must not be done", "longtext"),
        _q("agree_test_only", "Do you agree that tests which send test input run only against Development or Test, never Production?", "yesno"),
        _q("declared_by", "Completed by (name and role)", required=True),
        _q("declared_on", "Date completed", "date"),
    ]},
]

TEMPLATES = {
    "standard": ("Standard (all kinds of application)", "Every section and question. Questions appear according to the kind of application chosen.", None),
    "web": ("Web application", "A website or web app, with its code and pipelines.", ("web", [WEB])),
    "modeldriven": ("Model-driven app (Power Platform)", "A Power Platform model-driven app and its solution.", ("modeldriven", [MD])),
    "flows": ("Power Automate cloud flows", "Cloud flows, for example in a solution.", ("flows", [FLOWS])),
    "agent": ("AI agent or MCP server", "An AI agent, its tools and MCP servers.", ("agent", [AGENT])),
    "rpa": ("RPA robot", "UiPath, Automation Anywhere or Blue Prism.", ("rpa", [RPA])),
}


def _copy(x):
    return json.loads(json.dumps(x))


def template(template_id: str) -> dict:
    """A built-in questionnaire. Raises KeyError for an unknown id."""
    name, description, kind = TEMPLATES[template_id]
    sections = _copy(STANDARD_SECTIONS)
    fixed = {}
    if kind:
        key, value = kind
        fixed = {"app_type": value}
        for s in sections:
            s["questions"] = [q for q in s["questions"] if not q.get("types") or key in q["types"]]
        for s in sections:
            for q in s["questions"]:
                if q["id"] == "app_type":
                    q["hidden"] = True
    return {"format": FORMAT, "version": 1, "id": template_id, "revision": 1, "name": name, "description": description, "base": template_id,
            "builtin": True, "fixed": fixed, "sections": sections}


def _walk(d: dict):
    for s in d["sections"]:
        for q in s["questions"]:
            yield s, q


def validate_definition(d) -> dict:
    """A definition from a person or a file. Returns a cleaned copy, or raises Invalid."""
    if not isinstance(d, dict) or d.get("format") != FORMAT or not isinstance(d.get("sections"), list):
        raise Invalid("That is not a Falcon Scan questionnaire file.")
    if not 1 <= len(d["sections"]) <= MAX_SECTIONS:
        raise Invalid(f"A questionnaire has from 1 to {MAX_SECTIONS} sections.")
    text = lambda v, n: " ".join(str(v if v is not None else "").split())[:n]
    out = {"format": FORMAT, "version": 1, "id": text(d.get("id"), 60), "revision": int(d.get("revision") or 1) if str(d.get("revision") or 1).isdigit() else 1,
           "name": text(d.get("name"), 100), "description": text(d.get("description"), 300), "base": text(d.get("base"), 40) or "standard",
           "builtin": False, "fixed": {}, "sections": []}
    if not out["name"]:
        raise Invalid("The questionnaire needs a name.")
    fixed = d.get("fixed") if isinstance(d.get("fixed"), dict) else {}
    out["fixed"] = {k: [text(x, 100) for x in v][:10] for k, v in fixed.items() if ID_RE.match(str(k)) and isinstance(v, list)}
    seen: dict[str, dict] = {}
    count = 0
    for s in d["sections"]:
        if not isinstance(s, dict) or not isinstance(s.get("questions"), list):
            raise Invalid("A section is not in the expected form.")
        section = {"id": text(s.get("id"), 40) or f"s{len(out['sections']) + 1}", "title": text(s.get("title"), 120), "intro": text(s.get("intro"), 400), "questions": []}
        if not section["title"]:
            raise Invalid("Every section needs a title.")
        for q in s["questions"]:
            count += 1
            if count > MAX_QUESTIONS:
                raise Invalid(f"A questionnaire has at most {MAX_QUESTIONS} questions.")
            if not isinstance(q, dict) or not ID_RE.match(str(q.get("id", ""))) or q["id"] in seen:
                raise Invalid("Every question needs its own short id of lower-case letters, digits and underscores.")
            kind = q.get("type")
            if kind not in TYPES:
                raise Invalid(f"Question '{q['id']}': the type must be one of {', '.join(TYPES)}.")
            item = {"id": q["id"], "label": text(q.get("label"), 300), "type": kind, "required": q.get("required") is True}
            if not item["label"]:
                raise Invalid(f"Question '{q['id']}' needs wording.")
            if text(q.get("help"), 300):
                item["help"] = text(q.get("help"), 300)
            if kind in ("choice", "multi"):
                options = [text(o, 100) for o in (q.get("options") or []) if text(o, 100)]
                if not 1 <= len(options) <= MAX_OPTIONS:
                    raise Invalid(f"Question '{q['id']}' needs from 1 to {MAX_OPTIONS} choices.")
                item["options"] = list(dict.fromkeys(options))
            elif kind == "yesno":
                item["options"] = YESNO
            cond = q.get("showIf")
            if cond is not None:
                if not isinstance(cond, dict) or cond.get("q") not in seen and cond.get("q") not in out["fixed"]:
                    raise Invalid(f"Question '{q['id']}': a condition can only refer to an earlier question.")
                clean = {"q": cond["q"]}
                for op in ("has", "not"):
                    if isinstance(cond.get(op), list):
                        clean[op] = [text(x, 100) for x in cond[op]][:MAX_OPTIONS]
                if cond.get("notEmpty") is True:
                    clean["notEmpty"] = True
                if len(clean) == 1:
                    raise Invalid(f"Question '{q['id']}': the condition is empty.")
                item["showIf"] = clean
            if q.get("hidden") is True:
                item["hidden"] = True
            if isinstance(q.get("types"), list):
                item["types"] = [text(x, 20) for x in q["types"]][:6]
            seen[item["id"]] = item
            section["questions"].append(item)
        out["sections"].append(section)
    for core in REQUIRED_CORE:
        if core not in seen and core not in out["fixed"]:
            raise Invalid(f"The question '{core}' cannot be removed: reports and checks depend on it.")
        if core in seen and not seen[core]["required"] and not seen[core].get("hidden"):
            raise Invalid(f"The question '{core}' has to stay required.")
    return out


def digest(definition: dict) -> str:
    """Identifies the questions, so that an answers file can be matched to the form it came from."""
    body = json.dumps([definition["id"], definition["revision"], [[q["id"], q["type"], q.get("options")] for _, q in _walk(definition)]], sort_keys=True)
    return hashlib.sha256(body.encode()).hexdigest()[:16]


# ---- which questions show, and is it complete ------------------------------------------------------------------------------
def _as_list(v) -> list:
    return v if isinstance(v, list) else ([] if v in (None, "") else [v])


def _empty(v) -> bool:
    return v is None or v == "" or v == []


def visible(definition: dict, answers: dict) -> list[dict]:
    """The questions a person has to deal with, given the answers so far."""
    values = {**answers, **definition.get("fixed", {})}
    out = []
    for _, q in _walk(definition):
        c = q.get("showIf")
        if c:
            got = _as_list(values.get(c["q"]))
            if "has" in c and not any(x in got for x in c["has"]):
                continue
            if "not" in c and (not got or any(x in got for x in c["not"])):
                continue
            if c.get("notEmpty") and not got:
                continue
        out.append(q)
    return out


def missing(definition: dict, answers: dict) -> list[dict]:
    values = {**answers, **definition.get("fixed", {})}
    return [q for q in visible(definition, answers) if q["required"] and _empty(values.get(q["id"]))]


# ---- answers from a client ------------------------------------------------------------------------------------------------
def _hide_secrets(text: str) -> tuple[str, bool]:
    from modeldriven import _secret_values
    changed = False
    out = SECRET_WORDS.sub(lambda m: (m.group(1) + m.group(2) + "***removed***"), text)
    for _, secret in _secret_values(out):
        out = out.replace(secret, "***removed***")
    changed = out != text
    return out, changed


def clean_answers(definition: dict, raw) -> tuple[dict, list[str]]:
    """Only answers to questions in the definition, within limits and of the right kind. Returns (answers, notes)."""
    notes: list[str] = []
    if not isinstance(raw, dict):
        raise Invalid("The answers are not in the expected form.")
    known = {q["id"]: q for _, q in _walk(definition)}
    out: dict = {}
    for key, value in raw.items():
        q = known.get(key)
        if q is None:
            continue
        kind = q["type"]
        if kind in ("text", "longtext"):
            if not isinstance(value, str):
                continue
            text, hidden = _hide_secrets(value.replace("\r\n", "\n")[:MAX_TEXT if kind == "longtext" else 300].strip())
            if hidden:
                notes.append(f"'{q['label'][:60]}': something that looked like a password or key was removed.")
            if text:
                out[key] = text
        elif kind in ("choice", "yesno"):
            if value in q["options"]:
                out[key] = value
            elif value not in ("", None):
                notes.append(f"'{q['label'][:60]}': the answer was not one of the choices, so it was left out.")
        elif kind == "multi":
            picked = [x for x in _as_list(value) if isinstance(x, str) and x in q["options"]][:MAX_OPTIONS]
            if picked:
                out[key] = list(dict.fromkeys(picked))
        elif kind == "date":
            if isinstance(value, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
                try:
                    date.fromisoformat(value)
                    out[key] = value
                except ValueError:
                    notes.append(f"'{q['label'][:60]}': the date was not valid.")
    return out, notes


def parse_answers_file(definition: dict, raw) -> tuple[dict, list[str]]:
    if not isinstance(raw, dict) or raw.get("format") != ANSWERS_FORMAT:
        raise Invalid("That is not a Falcon Scan answers file.")
    q = raw.get("questionnaire") if isinstance(raw.get("questionnaire"), dict) else {}
    if q.get("id") != definition["id"] or str(q.get("digest")) != digest(definition):
        raise Invalid("These answers belong to a different questionnaire, or to a different version of it. Send the client the form again.")
    return clean_answers(definition, raw.get("answers"))


# ---- storage ----------------------------------------------------------------------------------------------------------------
def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def list_templates() -> list[dict]:
    built = [{"id": k, "name": v[0], "description": v[1], "builtin": True} for k, v in TEMPLATES.items()]
    custom = [{"id": r["id"], "name": r["name"], "description": r["description"], "builtin": False}
              for r in db.conn().execute("SELECT id, name, description FROM questionnaires ORDER BY name")]
    return built + custom


def get_definition(template_id: str) -> dict:
    if template_id in TEMPLATES:
        return template(template_id)
    r = db.conn().execute("SELECT definition_json FROM questionnaires WHERE id=?", (template_id,)).fetchone()
    if not r:
        raise KeyError(template_id)
    return json.loads(r["definition_json"])


def save_custom(template_id: str, definition, user: str) -> dict:
    if not TEMPLATE_ID_RE.match(template_id):
        raise Invalid("A custom questionnaire id looks like custom-my-team.")
    existing = db.conn().execute("SELECT definition_json FROM questionnaires WHERE id=?", (template_id,)).fetchone()
    if isinstance(definition, dict):
        definition = {**definition, "id": template_id, "revision": (json.loads(existing["definition_json"])["revision"] + 1) if existing else 1}
    clean = validate_definition(definition)
    with db.tx() as c:
        c.execute("INSERT INTO questionnaires(id, name, description, definition_json, created_by, created_at, updated_at) VALUES (?,?,?,?,?,?,?) "
                  "ON CONFLICT(id) DO UPDATE SET name=excluded.name, description=excluded.description, definition_json=excluded.definition_json, updated_at=excluded.updated_at",
                  (template_id, clean["name"], clean["description"], json.dumps(clean), user, _now(), _now()))
    return clean


def delete_custom(template_id: str) -> bool:
    with db.tx() as c:
        return c.execute("DELETE FROM questionnaires WHERE id=?", (template_id,)).rowcount > 0


def _row(app_id: str):
    return db.conn().execute("SELECT * FROM app_questionnaire WHERE app_id=?", (app_id,)).fetchone()


def attach(app_id: str, definition: dict, user: str) -> dict:
    """Record that this application has a questionnaire, and keep the exact questions that were sent."""
    app_id = str(app_id)[:64]
    if not app_id:
        raise Invalid("Choose an application.")
    old = _row(app_id)
    keep = json.loads(old["answers_json"]) if old and json.loads(old["definition_json"])["id"] == definition["id"] else {}
    with db.tx() as c:
        c.execute("INSERT INTO app_questionnaire(app_id, definition_json, answers_json, status, sent_at, updated_at, updated_by) VALUES (?,?,?,?,?,?,?) "
                  "ON CONFLICT(app_id) DO UPDATE SET definition_json=excluded.definition_json, answers_json=excluded.answers_json, status='sent', "
                  "sent_at=excluded.sent_at, updated_at=excluded.updated_at, updated_by=excluded.updated_by",
                  (app_id, json.dumps(definition), json.dumps(keep), "sent", _now(), _now(), user))
    return state(app_id)


def set_answers(app_id: str, answers: dict, user: str, status: str) -> dict:
    row = _row(app_id)
    if not row:
        raise Invalid("This application has no questionnaire yet. Send one first.")
    with db.tx() as c:
        c.execute("UPDATE app_questionnaire SET answers_json=?, status=?, updated_at=?, updated_by=?, received_at=COALESCE(received_at, ?) WHERE app_id=?",
                  (json.dumps(answers), status, _now(), user, _now() if status == "received" else None, app_id))
    return state(app_id)


def remove(app_id: str) -> bool:
    with db.tx() as c:
        return c.execute("DELETE FROM app_questionnaire WHERE app_id=?", (app_id,)).rowcount > 0


def set_override(app_id: str, reason: str, user: str) -> dict:
    reason = " ".join(str(reason or "").split())[:500]
    if len(reason) < 10:
        raise Invalid("Give a written reason of at least 10 characters.")
    if not _row(app_id):
        raise Invalid("This application has no questionnaire.")
    with db.tx() as c:
        c.execute("UPDATE app_questionnaire SET override_reason=?, override_by=?, override_at=? WHERE app_id=?", (reason, user, _now(), app_id))
    return state(app_id)


def clear_override(app_id: str) -> dict:
    with db.tx() as c:
        c.execute("UPDATE app_questionnaire SET override_reason=NULL, override_by=NULL, override_at=NULL WHERE app_id=?", (app_id,))
    return state(app_id)


def add_note(app_id: str, text, user: str, assisted: bool = False, model: str = "") -> dict:
    """A note by the analyst. When it started as a suggestion from the local assistant, that is recorded and shown in the report."""
    row = _row(app_id)
    if not row:
        raise Invalid("This application has no questionnaire.")
    clean, _ = _hide_secrets(" ".join(str(text or "").replace("\r", "").split(" "))[:MAX_NOTE].strip())
    if len(clean) < 3:
        raise Invalid("Write the note first.")
    notes = json.loads(row["notes_json"] or "[]")
    if len(notes) >= MAX_NOTES:
        raise Invalid(f"At most {MAX_NOTES} notes. Remove one first.")
    notes.append({"id": hashlib.sha256(f"{_now()}{len(notes)}{clean}".encode()).hexdigest()[:10], "text": clean, "by": user, "at": _now(),
                  "source": "assistant" if assisted else "analyst", "model": model[:60] if assisted else ""})
    with db.tx() as c:
        c.execute("UPDATE app_questionnaire SET notes_json=?, updated_at=?, updated_by=? WHERE app_id=?", (json.dumps(notes), _now(), user, app_id))
    return state(app_id)


def remove_note(app_id: str, note_id: str, user: str) -> dict:
    row = _row(app_id)
    if not row:
        raise Invalid("This application has no questionnaire.")
    notes = json.loads(row["notes_json"] or "[]")
    left = [n for n in notes if n["id"] != note_id]
    if len(left) == len(notes):
        raise Invalid("No such note.")
    with db.tx() as c:
        c.execute("UPDATE app_questionnaire SET notes_json=?, updated_at=?, updated_by=? WHERE app_id=?", (json.dumps(left), _now(), user, app_id))
    return state(app_id)


def required_for_all() -> bool:
    return store.get_setting("questionnaire.requiredForAll", False) is True


def set_required_for_all(value: bool) -> None:
    store.set_setting("questionnaire.requiredForAll", bool(value))


def state(app_id: str) -> dict | None:
    row = _row(app_id)
    if not row:
        return None
    definition, answers = json.loads(row["definition_json"]), json.loads(row["answers_json"])
    left = missing(definition, answers)
    return {"appId": app_id, "status": row["status"], "definition": definition, "answers": answers, "digest": digest(definition),
            "complete": not left, "missing": [{"id": q["id"], "label": q["label"]} for q in left], "visible": [q["id"] for q in visible(definition, answers)],
            "notes": json.loads(row["notes_json"] or "[]"),
            "sentAt": row["sent_at"], "receivedAt": row["received_at"], "updatedAt": row["updated_at"], "updatedBy": row["updated_by"],
            "override": {"reason": row["override_reason"], "by": row["override_by"], "at": row["override_at"]} if row["override_reason"] else None}


def blocked(app_id: str | None) -> str | None:
    """Why this application may not be scanned yet, or None when it may."""
    if not app_id:
        return None
    s = state(app_id)
    if s is None:
        return "This application needs a questionnaire before it can be scanned (the administrator turned this on)." if required_for_all() else None
    if s["complete"] or s["override"]:
        return None
    return f"The questionnaire is not finished: {len(s['missing'])} required question(s) are unanswered. Finish it, or ask an administrator to allow the scan with a written reason."


def status_for(visible_to) -> dict:
    """What the screen needs to decide whether to scan: {requiredForAll, apps: {id: {...}}}. visible_to(app_id) filters by access."""
    out = {}
    for r in db.conn().execute("SELECT app_id FROM app_questionnaire"):
        if not visible_to(r["app_id"]):
            continue
        s = state(r["app_id"])
        out[r["app_id"]] = {"status": s["status"], "complete": s["complete"], "missing": len(s["missing"]), "overridden": bool(s["override"]),
                            "template": s["definition"]["name"], "reason": blocked(r["app_id"])}
    return {"requiredForAll": required_for_all(), "apps": out}


# ---- the scan planner -----------------------------------------------------------------------------------------------------
def _address(text) -> str | None:
    text = str(text or "").strip()
    return text if re.fullmatch(r"https?://[^\s/?#]+[^\s?#]*", text) and len(text) <= 300 else None


FRAMEWORK_KEYS = {"NIST 800-53": "nist", "ISO 27001": "iso", "SOC 2": "soc2", "CIS Controls": "cis", "PCI DSS": "pci", "HIPAA": "hipaa", "ITSG-33": "itsg"}


def plan(app_id: str) -> dict:
    """Reads the answers with fixed rules (no AI model, nothing leaves the server) and says how to set up the scans."""
    s = state(app_id)
    if s is None:
        raise Invalid("This application has no questionnaire.")
    d, a = s["definition"], s["answers"]
    v = {**a, **d.get("fixed", {})}
    types = _as_list(v.get("app_type"))
    shown = set(s["visible"])
    ask = lambda qid: _as_list(v.get(qid)) if qid in shown else []
    yes = lambda qid: "Yes" in ask(qid)
    scans, warnings = [], []

    envs = _as_list(v.get("test_envs"))
    urls = {"Development": _address(v.get("dev_url")), "Test": _address(v.get("test_url")), "Production": None}
    if any(e.startswith("Production") for e in envs):
        urls["Production"] = _address(v.get("prod_url"))
    for name, key in (("Development", "dev_url"), ("Test", "test_url")):
        if v.get(key) and not _address(v.get(key)):
            warnings.append(f"The {name} address is not a valid web address, so it was left out.")
    for name in ("Development", "Test"):
        if urls[name] and name not in envs:
            urls[name] = None
            warnings.append(f"A {name} address was given, but {name} is not one of the environments that may be tested, so it was left out.")
    stage = v.get("scan_stage") or "Before release"
    written = v.get("permission_written")
    sites = {k: u for k, u in urls.items() if u}

    if WEB in types:
        if yes("source_available"):
            scans.append({"id": "web-code", "title": "Scan the source code", "ready": True,
                          "why": "The client can provide the code, so it can be checked for secrets, API, SQL injection, backdoor, package and pipeline problems."})
        else:
            scans.append({"id": "web-code", "title": "Scan the source code", "ready": False,
                          "why": "The client has not said the code can be provided. Without it only the live site can be checked, which finds far less."})
        if sites:
            scans.append({"id": "web-site", "title": f"Check the live site ({', '.join(sites)})", "ready": written in ("Yes, in writing",),
                          "why": "Read-only checks of the addresses given." + ("" if written == "Yes, in writing" else " Wait for written permission.")})
        if "Test" in sites or "Development" in sites:
            multi = bool({"User name and password", "Single sign-on (Microsoft, Google, SAML)", "Multi-factor sign-in", "API key or token"} & set(_as_list(v.get("signin_method"))))
            if multi:
                two = "Two or more, with different roles" in ask("test_accounts")
                scans.append({"id": "signed-in", "title": "Signed-in probes" + (" and the two-account permission test" if two else ""), "ready": two or "One" in ask("test_accounts"),
                              "why": "The application has sign-in. This needs an administrator to approve the site and the analyst to run it by hand on the test copy."
                                     + ("" if two else " For the permission test, ask for a second test account.")})
            else:
                scans.append({"id": "probes", "title": "Safe penetration probes on pages with parameters", "ready": True,
                              "why": "No sign-in is needed. An administrator still has to approve the site, and the analyst runs it by hand on Development or Test."})
        if "Python" in ask("web_stack") or "Java" in ask("web_stack") or "PHP" in ask("web_stack") or "Other" in ask("web_stack"):
            warnings.append("Part of the code uses a language Falcon Scan does not read. Those files will be listed as not scanned, so the result will be incomplete for them.")
        if v.get("libraries_ok") == "No":
            warnings.append("The client does not allow package names to be looked up outside. Leave the library check off, and check libraries another way.")
    if MD in types or FLOWS in types:
        scans.append({"id": "export", "title": "Scan the exported " + ("solution" if MD in types else "flows"), "ready": yes("export_possible"),
                      "why": "Export the solution as a .zip and add it in the New Application Wizard." + ("" if yes("export_possible") else " The client has not said that an export is possible.")})
        warnings.append("A Microsoft-hosted app cannot publish the penetration verification file, and Microsoft's testing rules apply. Falcon Scan checks the export, not the live service.")
    if AGENT in types:
        scans.append({"id": "agent", "title": "Scan the agent and MCP configuration files", "ready": True, "why": "Ask for the configuration files; do not accept any keys."})
    if RPA in types:
        scans.append({"id": "rpa", "title": "Scan the RPA project files", "ready": True, "why": "Ask for the exported project, without credentials."})
    scans.append({"id": "saa", "title": "Prepare the SA&A report", "ready": True, "why": "The report carries the answers as scope and assumptions."})

    # contradictions between answers, and text that reads like orders to an AI. These are fixed rules, not the optional assistant.
    if v.get("data_in_test") == "There is no test copy" and (v.get("test_url") or v.get("dev_url")):
        warnings.append("The client gave a Test or Development address but also said there is no test copy. Ask which is right before any test input is sent.")
    if WEB in types and "Test" in envs and not v.get("test_url"):
        warnings.append("Testing on Test is allowed, but no Test address was given.")
    if written == "Yes, in writing" and "permission_by" in shown and not str(v.get("permission_by") or "").strip():
        warnings.append("Permission is said to be in writing, but nobody is named as the person who allows testing.")
    if "There is no sign-in" in _as_list(v.get("signin_method")) and len(_as_list(v.get("signin_method"))) > 1:
        warnings.append("The client said both that there is no sign-in and that people sign in some way. Ask which is right.")
    for qid, value in a.items():
        if isinstance(value, str) and INSTRUCTION_LIKE.search(value):
            label = next((q["label"] for _, q in _walk(d) if q["id"] == qid), qid)
            warnings.append(f"The answer to '{label[:70]}' contains text that reads like an order to an AI model. It is treated only as client text, and it does not change anything here. Check who wrote it.")

    # warnings about risky choices
    if written == "No":
        warnings.append("Permission to test has been refused. Do not scan until this changes.")
    elif written == "Pending":
        warnings.append("Permission to test is still pending. Wait for it in writing before any live testing.")
    if list(sites) == ["Production"] and WEB in types:
        warnings.append("Only Production may be tested. Falcon Scan will do read-only checks there, but the penetration probes need a Development or Test copy.")
    if WEB in types and not sites:
        warnings.append("No site address may be tested, so only the code can be checked.")
    if "There is no test copy" == v.get("data_in_test") or v.get("data_in_test") == "Real data":
        warnings.append("The test copy holds real data, or there is no test copy. Do not send test input to it. Ask for a copy with made-up data.")
    if v.get("data_in_test") == "Copies of real data":
        warnings.append("The test copy holds copies of real data. Agree handling rules before testing, and keep reports restricted.")
    signin_methods = _as_list(v.get("signin_method"))
    if signin_methods and "There is no sign-in" not in signin_methods and v.get("test_accounts") in ("None yet, we will create them", "No"):
        warnings.append("The application has sign-in but no test accounts yet. Signed-in testing has to wait.")
    if "Multi-factor sign-in" in signin_methods or "Single sign-on (Microsoft, Google, SAML)" in signin_methods:
        warnings.append("Sign-in uses single sign-on or multi-factor. Falcon Scan cannot sign in by itself: use a session cookie or token that the client's test account provides.")
    if v.get("provider_allows") in ("No", "Not checked yet"):
        warnings.append("The cloud provider's testing rules have not been confirmed. Check them, and tell the provider if it needs notice, before testing the live service.")
    if v.get("exposure") == "The public internet" and v.get("signin_method") and "There is no sign-in" in signin_methods:
        warnings.append("The application is on the public internet with no sign-in. Expect any finding to be reachable by anyone.")
    if {"Health information", "Payment card data"} & set(_as_list(v.get("data_kinds"))):
        warnings.append("It handles health or payment data. Treat the report as highly sensitive, and check the extra rules that apply (for example HIPAA or PCI DSS).")
    if v.get("agree_test_only") == "No":
        warnings.append("The client did not agree that tests run only on Development or Test. Do not run penetration probes.")
    if v.get("go_live"):
        try:
            days = (date.fromisoformat(str(v["go_live"])) - date.today()).days
            if days < 0:
                warnings.append("The planned go-live date has passed.")
            elif days <= 14:
                warnings.append(f"Go-live is in {days} day(s). Plan time to fix and scan again.")
        except ValueError:
            pass
    if s["override"]:
        warnings.append(f"Scanning was allowed with unanswered required questions: {s['override']['reason']}")
    elif s["missing"]:
        warnings.append(f"{len(s['missing'])} required question(s) are unanswered, so scanning is blocked.")

    name = str(v.get("app_name") or "").strip() or None
    purpose = str(v.get("purpose") or "").strip()
    saa = {"system": name, "organization": str(v.get("org") or "").strip() or None, "authorizingOfficial": str(v.get("approver") or "").strip() or None,
           "purpose": (f"Pre-production security assessment ({stage.lower()}). " + purpose)[:600] if purpose else f"Security assessment ({stage.lower()})."}
    return {"appId": app_id, "complete": s["complete"], "missing": s["missing"], "override": s["override"], "scans": scans, "warnings": warnings,
            "webScan": {"name": name, "urls": {k: u for k, u in urls.items() if u}, "timing": stage if stage in ("Before release", "After release", "Routine check") else "Before release",
                        "librariesAllowed": v.get("libraries_ok") == "Yes"} if WEB in types else None,
            "saa": saa, "frameworks": [FRAMEWORK_KEYS[f] for f in _as_list(v.get("frameworks")) if f in FRAMEWORK_KEYS],
            "note": "Suggestions from fixed rules applied to the client's answers. They are not checked with the client's systems and do not give permission to test."}


def report_section(app_id: str) -> dict | None:
    """The answers as the SA&A report shows them: questions and answers by section, and what was assumed."""
    s = state(app_id)
    if s is None:
        return None
    shown, answers, fixed = set(s["visible"]), s["answers"], s["definition"].get("fixed", {})
    sections = []
    for sec in s["definition"]["sections"]:
        items = []
        for q in sec["questions"]:
            value = {**answers, **fixed}.get(q["id"])
            if q["id"] in shown and not q.get("hidden") and not _empty(value):
                items.append({"q": q["label"], "a": ", ".join(value) if isinstance(value, list) else str(value)})
        if items:
            sections.append({"title": sec["title"], "items": items})
    assumptions = []
    if s["override"]:
        assumptions.append(f"The scan went ahead with {len(s['missing'])} required question(s) unanswered. Reason given: {s['override']['reason']} (allowed by {s['override']['by']}).")
    elif s["missing"]:
        assumptions.append(f"{len(s['missing'])} required question(s) were unanswered.")
    assumptions.append("The answers were given by the client and have not been verified by Falcon Scan.")
    notes = [{"text": n["text"], "by": n["by"], "source": n["source"], "model": n.get("model", "")} for n in s["notes"]]
    drafted = sorted({n["model"] for n in notes if n["source"] == "assistant"})
    if drafted:
        assumptions.append(f"{sum(1 for n in notes if n['source'] == 'assistant')} note(s) began as suggestions from a local AI model ({', '.join(drafted)}), which can be wrong. The analyst accepted them.")
    return {"template": s["definition"]["name"], "status": s["status"], "receivedAt": s["receivedAt"], "sections": sections, "assumptions": assumptions, "notes": notes}


# ---- the file for the client ------------------------------------------------------------------------------------------------
FORM_STYLE = """body{font:15px/1.5 system-ui,Segoe UI,Arial,sans-serif;max-width:820px;margin:0 auto;padding:16px;color:#1b2430}
h1{font-size:22px;margin:.2em 0}h2{font-size:17px;margin:1.6em 0 .3em;border-bottom:2px solid #1c8ec4;padding-bottom:3px}
.note{background:#fff8db;border:1px solid #e0a800;padding:8px 10px;border-radius:4px;margin:10px 0}.intro{color:#556}
.q{margin:14px 0}.q>label,.q>b{display:block;font-weight:600}.help{color:#667;font-size:13px;margin:2px 0 4px}.req{color:#b42318}
input[type=text],input[type=date],textarea,select{width:100%;box-sizing:border-box;padding:6px 8px;border:1px solid #8a94a6;border-radius:4px;font:inherit}
textarea{min-height:80px}.opt{display:block;font-weight:400;margin:2px 0}.bar{position:sticky;bottom:0;background:#fff;border-top:1px solid #ccd;padding:10px 0;margin-top:20px}
button{font:inherit;padding:7px 16px;border:1px solid #1c8ec4;background:#1c8ec4;color:#fff;border-radius:4px;cursor:pointer}button.plain{background:#fff;color:#1c8ec4}
#msg{margin-left:12px}.bad{color:#b42318}.ok{color:#05603a}"""
FORM_SCRIPT = r"""
const def = JSON.parse(document.getElementById('q').textContent);
const answers = {};
const el = (tag, props = {}, ...kids) => { const e = document.createElement(tag); Object.assign(e, props); kids.forEach(k => e.append(k)); return e; };
const list = v => Array.isArray(v) ? v : (v ? [v] : []);
const values = () => Object.assign({}, answers, def.fixed || {});
function shown(q) {
  const c = q.showIf; if (!c) return true; const got = list(values()[c.q]);
  if (c.has && !c.has.some(x => got.includes(x))) return false;
  if (c.not && (!got.length || c.not.some(x => got.includes(x)))) return false;
  if (c.notEmpty && !got.length) return false; return true;
}
const empty = v => v == null || v === '' || (Array.isArray(v) && !v.length);
function field(q) {
  const box = el('div', {className: 'q'}); box.dataset.id = q.id;
  const label = el('label', {}, q.label, q.required ? el('span', {className: 'req', textContent: ' *'}) : '');
  const id = 'f_' + q.id; label.htmlFor = id;
  if (q.type === 'choice' || q.type === 'multi' || q.type === 'yesno') {
    box.append(el('b', {}, q.label, q.required ? el('span', {className: 'req', textContent: ' *'}) : ''));
    if (q.help) box.append(el('div', {className: 'help', textContent: q.help}));
    q.options.forEach(o => {
      const multi = q.type === 'multi';
      const input = el('input', {type: multi ? 'checkbox' : 'radio', name: q.id, value: o});
      input.checked = multi ? list(answers[q.id]).includes(o) : answers[q.id] === o;
      input.onchange = () => { if (multi) { const s = new Set(list(answers[q.id])); input.checked ? s.add(o) : s.delete(o); answers[q.id] = [...s]; } else answers[q.id] = o; render(); };
      box.append(el('label', {className: 'opt'}, input, ' ' + o));
    });
    return box;
  }
  box.append(label);
  if (q.help) box.append(el('div', {className: 'help', textContent: q.help}));
  const input = q.type === 'longtext' ? el('textarea', {id}) : el('input', {id, type: q.type === 'date' ? 'date' : 'text'});
  input.value = answers[q.id] || ''; input.maxLength = q.type === 'longtext' ? 4000 : 300;
  input.oninput = () => { answers[q.id] = input.value; };
  input.onchange = () => render();
  box.append(input); return box;
}
function render() {
  const keep = document.activeElement && document.activeElement.id, pos = window.scrollY;
  const root = document.getElementById('form'); root.textContent = '';
  def.sections.forEach(s => {
    const qs = s.questions.filter(q => !q.hidden && shown(q)); if (!qs.length) return;
    root.append(el('h2', {textContent: s.title}));
    if (s.intro) root.append(el('p', {className: 'intro', textContent: s.intro}));
    qs.forEach(q => root.append(field(q)));
  });
  if (keep) { const f = document.getElementById(keep); if (f) f.focus(); } window.scrollTo(0, pos);
}
function missingOnes() { return def.sections.flatMap(s => s.questions).filter(q => !q.hidden && shown(q) && q.required && empty(values()[q.id])); }
function say(text, cls) { const m = document.getElementById('msg'); m.textContent = text; m.className = cls || ''; }
document.getElementById('save').onclick = () => {
  const left = missingOnes();
  if (left.length) { say(left.length + ' required question(s) are not answered yet. You can still save and finish later.', 'bad'); }
  const body = JSON.stringify({format: 'falconscan-answers', version: 1, questionnaire: {id: def.id, name: def.name, digest: def.digest}, answers, savedAt: new Date().toISOString()}, null, 2);
  const a = el('a', {href: URL.createObjectURL(new Blob([body], {type: 'application/json'})), download: 'questionnaire-answers.json'});
  document.body.append(a); a.click(); a.remove();
  if (!left.length) say('Saved. Send the file questionnaire-answers.json back to your analyst.', 'ok');
};
document.getElementById('load').onchange = e => {
  const f = e.target.files[0]; if (!f) return; const r = new FileReader();
  r.onload = () => { try { const d = JSON.parse(r.result); if (d.questionnaire && d.questionnaire.id === def.id && d.answers) { Object.keys(answers).forEach(k => delete answers[k]); Object.assign(answers, d.answers); render(); say('Answers loaded.', 'ok'); } else say('That file is not for this form.', 'bad'); } catch (x) { say('That file could not be read.', 'bad'); } };
  r.readAsText(f);
};
render();
"""


def client_form(definition: dict, application: str = "") -> str:
    """One HTML file for the client. It works offline, sends nothing anywhere, and saves the answers as a file."""
    shipped = {**{k: v for k, v in definition.items() if k in ("id", "name", "description", "fixed", "sections")}, "digest": digest(definition)}
    data = json.dumps(shipped, ensure_ascii=True).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    esc = lambda s: str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
    csp = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; form-action 'none'; base-uri 'none'"
    title = esc(definition["name"])
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="{csp}">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>{title}</title><style>{FORM_STYLE}</style></head><body>
<h1>{title}</h1>{f'<p><b>Application:</b> {esc(application)}</p>' if application else ''}
<p class="intro">{esc(definition.get('description', ''))}</p>
<div class="note"><b>How to complete this form.</b> Answer in your browser and click <b>Save my answers</b>. A file called questionnaire-answers.json is saved on your computer:
send that file back to your analyst. Nothing is sent over the internet from this page. You can save part way, and open the file again later with <b>Load saved answers</b>.<br>
<b>Do not write passwords, keys or tokens in any answer.</b> Questions marked <span class="req">*</span> are required.</div>
<div id="form"></div>
<div class="bar"><button id="save" type="button">Save my answers</button> <label class="plain" style="margin-left:10px">Load saved answers <input id="load" type="file" accept=".json,application/json"></label><span id="msg" role="status"></span></div>
<script type="application/json" id="q">{data}</script><script>{FORM_SCRIPT}</script></body></html>
"""
