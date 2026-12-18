"""HTTP layer for sign-in, roles, shared data, the audit log, schedules and tickets.

Install with enterprise.install(app). Sign-in is on unless FALCON_AUTH=off. When it is on:
  * every request except /account/state, /account/login, /account/setup and the GitHub sign-in redirects needs a valid session cookie;
  * every request that changes something must also send the header X-Falcon-CSRF: 1 (the cookie is SameSite=Strict as well);
  * each route needs a minimum role (see needed_role) and a refused request is written to the audit log.
"""
import hmac
import os
from contextlib import asynccontextmanager

from fastapi import APIRouter, Body, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from starlette.concurrency import run_in_threadpool

import access
import accounts
import mfa
import assistant
import audit
import db
import dbcrypt
import directory
import githublogin
import questionnaire
import scheduler
import store
import tickets
import webfetch

COOKIE = "falcon_session"
CSRF_HEADER = "x-falcon-csrf"
SAFE = {"GET", "HEAD", "OPTIONS"}
LOCAL_USER = {"id": 0, "username": "local", "displayName": "Local user", "role": "admin", "active": True,
              "createdAt": None, "lastLogin": None, "locked": False}
PUBLIC = {("GET", "/license"), ("GET", "/plans"), ("POST", "/orders"), ("GET", "/account/state"), ("POST", "/account/login"), ("POST", "/account/setup"),
          ("GET", "/account/github/start"), ("GET", "/account/github/callback")}
AUDITED = {("POST", "/scan/upload"): "scan.run", ("POST", "/scan"): "scan.run.live", ("POST", "/gate"): "gate.run",
           ("POST", "/fix"): "fix.generate", ("POST", "/report/pdf"): "report.pdf", ("POST", "/solution/extract"): "solution.import",
           ("POST", "/web/extract"): "web.code.import",
           ("PUT", "/admin/license"): "license.activate"}


def auth_enabled() -> bool:
    return os.environ.get("FALCON_AUTH", "on").strip().lower() not in ("off", "0", "false", "no")


def client_ip(request: Request) -> str:
    return request.client.host if request.client else ""


def needed_role(method: str, path: str) -> str:
    if path.startswith("/admin/"):
        return "admin"
    if method == "DELETE" and path == "/data/assessments":
        return "admin"
    if path.startswith(("/auth/", "/environments")):
        return "assessor"                       # Power Platform sign-in and tenant listing
    if path.startswith("/account/") or (method, path) in (("POST", "/report/pdf"), ("POST", "/sbom")):
        return "viewer"
    if (method, path) == ("POST", "/data/report-events"):
        return "viewer"                         # viewers may export reports, and that is recorded
    return "viewer" if method in SAFE else "assessor"


async def gate_middleware(request: Request, call_next):
    method, path = request.method, request.url.path
    root = request.scope.get("root_path") or ""        # the API may be mounted under /api by server.py; the rules below use the path inside it
    if root and path.startswith(root + "/"):
        path = path[len(root):]
    if not auth_enabled():
        request.state.user, request.state.token = LOCAL_USER, None
        return await call_next(request)
    if method == "OPTIONS":
        return await call_next(request)
    token = request.cookies.get(COOKIE)
    user = await run_in_threadpool(accounts.session_user, token)
    request.state.user, request.state.token = user, token
    if method not in SAFE and request.headers.get(CSRF_HEADER) != "1":
        return JSONResponse({"detail": "Missing request header."}, status_code=403)
    if (method, path) not in PUBLIC and not (method == "GET" and path.startswith("/download/")):
        if user is None:
            return JSONResponse({"detail": "Sign in required."}, status_code=401)
        if user.get("mfaSetupRequired") and not path.startswith("/account/"):
            return JSONResponse({"detail": "Set up two-step sign-in first."}, status_code=403)
        need = needed_role(method, path)
        if accounts.ROLES[user["role"]] < accounts.ROLES[need]:
            await run_in_threadpool(audit.log, user["username"], "access.denied", f"{method} {path}"[:200], {"needed": need}, client_ip(request), user["role"])
            return JSONResponse({"detail": f"This needs the {need} role. You are signed in as {user['role']}."}, status_code=403)
    response = await call_next(request)
    act = AUDITED.get((method, path))
    if act and user and response.status_code < 400:
        await run_in_threadpool(audit.log, user["username"], act, path, {}, client_ip(request), user["role"])
    return response


def me(request: Request) -> dict:
    return request.state.user


def log_site_check(request: Request, url: str, environment: str, actor: str | None = None) -> None:
    """An audit entry for each website the server is asked to visit. The query part of the address is left out."""
    user = getattr(request.state, "user", None) or LOCAL_USER
    audit.log(actor or user["username"], "web.site.check", webfetch.shown(url)[:200], {"environment": environment[:20]}, client_ip(request), user["role"])


def log_library_lookup(request: Request, name: str, packages: int) -> None:
    """An audit entry each time package names and versions are sent to the outside vulnerability database."""
    user = getattr(request.state, "user", None) or LOCAL_USER
    audit.log(user["username"], "web.library.lookup", name[:200], {"packages": packages, "sentTo": "api.osv.dev"}, client_ip(request), user["role"])


def log_pentest(request: Request, action: str, site: str, detail: dict) -> None:
    """Every penetration run is recorded when it starts and when it ends or is refused. Page values are never written."""
    user = getattr(request.state, "user", None) or LOCAL_USER
    audit.log(user["username"], action, site, detail, client_ip(request), user["role"])


def bad(e: Exception, code: int = 400) -> HTTPException:
    return HTTPException(code, str(e))


def _set_cookie(response: Response, request: Request, token: str) -> None:
    secure = request.url.scheme == "https" or os.environ.get("FALCON_COOKIE_SECURE") == "1"
    response.set_cookie(COOKIE, token, httponly=True, samesite="strict", secure=secure, max_age=accounts.SESSION_ABSOLUTE, path="/")


# ---- accounts ----------------------------------------------------------------------------------------------
account = APIRouter(tags=["account"])


class Creds(BaseModel):
    username: str
    password: str


class Login(Creds):
    code: str = ""


class MfaCode(BaseModel):
    code: str


class MfaOff(BaseModel):
    password: str
    code: str


class Setup(Creds):
    displayName: str = ""
    setupToken: str = ""


class PasswordChange(BaseModel):
    current: str
    new: str


@account.get("/account/state")
def account_state(request: Request):
    if not auth_enabled():
        return {"authEnabled": False, "setupRequired": False, "github": False, "directory": False, "user": LOCAL_USER}
    gh = githublogin.configured()
    # With GitHub sign-in configured the allow-list decides who gets in, so the first-administrator form is not offered.
    setup = accounts.count_users() == 0 and not gh
    hint = githublogin.diagnosis() if setup else None            # names of missing settings, only while nobody can have signed in yet
    return {"authEnabled": True, "setupRequired": setup, "github": gh, "directory": directory.configured(), "user": request.state.user,
            **({"githubHint": hint} if hint else {})}


@account.post("/account/setup")
def account_setup(body: Setup, request: Request, response: Response):
    ip = client_ip(request)
    token = os.environ.get("FALCON_SETUP_TOKEN") or ""
    # With a token configured it is always required: behind a proxy the visitor's address comes from a header that can be faked,
    # so "is this the server itself" cannot be trusted there. Without a token only the server itself may set up.
    allowed = hmac.compare_digest(token, body.setupToken) if token else ip in ("127.0.0.1", "::1", "localhost")
    if not allowed:
        raise HTTPException(403, "The first administrator can only be created with the setup token (FALCON_SETUP_TOKEN), or on the server itself when no token is set.")
    try:
        user = accounts.create_user(body.username, body.password, "admin", body.displayName, only_if_empty=True)
    except ValueError as e:
        raise bad(e, 409 if "already" in str(e) else 400)
    _set_cookie(response, request, accounts.create_session(user["id"], ip, request.headers.get("user-agent", "")))
    audit.log(user["username"], "setup.admin_created", user["username"], {}, ip, "admin")
    return {"user": user}


@account.post("/account/login")
def account_login(body: Login, request: Request, response: Response):
    ip = client_ip(request)
    try:
        user = accounts.authenticate(body.username, body.password, body.code)
    except accounts.AuthError as e:
        who = body.username.strip().lower()[:64] or "?"
        if e.reason == "mfa_required":
            return {"mfaRequired": True}                # password right; no session until the code is given too
        audit.log(who, "login.blocked" if e.reason == "locked" else "login.fail", "", {"reason": e.reason}, ip)
        if e.reason == "locked_now":
            audit.log(who, "account.locked", who, {}, ip)
        raise HTTPException(401, str(e))
    method = user.pop("mfaMethod", "")
    _set_cookie(response, request, accounts.create_session(user["id"], ip, request.headers.get("user-agent", "")))
    audit.log(user["username"], "login.success", "", {"twoStep": method} if method else {}, ip, user["role"])
    if method == "recovery":
        audit.log(user["username"], "mfa.recovery_code_used", user["username"], {"left": mfa.recovery_left(user["id"])}, ip, user["role"])
    return {"user": user}


@account.post("/account/logout")
def account_logout(request: Request, response: Response):
    u = me(request)
    accounts.end_session(request.state.token)
    response.delete_cookie(COOKIE, path="/")
    audit.log(u["username"], "logout", "", {}, client_ip(request), u["role"])
    return {"status": "signed_out"}


@account.post("/account/password")
def account_password(body: PasswordChange, request: Request):
    u = me(request)
    try:
        accounts.change_own_password(u["id"], body.current, body.new, request.state.token)
    except ValueError as e:
        raise bad(e)
    audit.log(u["username"], "password.change", u["username"], {}, client_ip(request), u["role"])
    return {"status": "changed"}


@account.post("/account/mfa/start")
def account_mfa_start(request: Request):
    u = me(request)
    if u.get("source", "local") != "local":
        raise HTTPException(400, "Two-step sign-in for this account is set up with its own sign-in provider.")
    try:
        return mfa.start(u["id"])
    except mfa.MfaError as e:
        raise bad(e)


@account.post("/account/mfa/confirm")
def account_mfa_confirm(body: MfaCode, request: Request):
    u = me(request)
    try:
        codes = mfa.confirm(u["id"], body.code)
    except mfa.MfaError as e:
        raise bad(e)
    audit.log(u["username"], "mfa.on", u["username"], {}, client_ip(request), u["role"])
    return {"recoveryCodes": codes, "user": accounts.public(accounts.get_user(u["id"]))}


@account.post("/account/mfa/off")
def account_mfa_off(body: MfaOff, request: Request):
    u = me(request)
    if mfa.required_for(u):
        raise HTTPException(403, "Two-step sign-in is required for your account on this server, so it cannot be turned off.")
    row = accounts.get_user(u["id"])
    if not accounts.verify_password(body.password, row["password_hash"]) or not mfa.check(u["id"], body.code):
        raise HTTPException(400, "The password or the code is not right.")
    mfa.turn_off(u["id"])
    audit.log(u["username"], "mfa.off", u["username"], {}, client_ip(request), u["role"])
    return {"user": accounts.public(accounts.get_user(u["id"]))}


# ---- administration ----------------------------------------------------------------------------------------
admin = APIRouter(tags=["admin"])


class NewUser(BaseModel):
    username: str
    password: str
    role: str = "viewer"
    displayName: str = ""


class UserPatch(BaseModel):
    role: str | None = None
    active: bool | None = None
    password: str | None = None
    displayName: str | None = None
    unlock: bool = False


@admin.get("/admin/users")
def admin_users():
    return accounts.list_users()


@admin.post("/admin/users")
def admin_create_user(body: NewUser, request: Request):
    try:
        u = accounts.create_user(body.username, body.password, body.role, body.displayName)
    except ValueError as e:
        raise bad(e)
    a = me(request)
    audit.log(a["username"], "user.create", u["username"], {"role": u["role"]}, client_ip(request), a["role"])
    return u


@admin.post("/admin/users/{uid}/mfa/reset")
def admin_reset_mfa(uid: int, request: Request):
    """For a lost phone: the person sets two-step sign-in up again at the next sign-in (when it is required) or from the menu."""
    a = me(request)
    target = accounts.get_user(uid)
    if not target:
        raise HTTPException(404, "Unknown account.")
    mfa.turn_off(uid)
    accounts.end_all_sessions(uid)
    audit.log(a["username"], "mfa.reset", target["username"], {}, client_ip(request), a["role"])
    return accounts.public(accounts.get_user(uid))


@admin.patch("/admin/users/{uid}")
def admin_update_user(uid: int, body: UserPatch, request: Request):
    a = me(request)
    try:
        target = accounts.get_user(uid)
        u = accounts.update_user(uid, body.role, body.active, body.password, body.displayName, body.unlock)
    except ValueError as e:
        raise bad(e)
    changed = {k: v for k, v in {"role": body.role, "active": body.active, "displayName": body.displayName}.items() if v is not None}
    if body.password:
        changed["passwordReset"] = True
    if body.unlock:
        changed["unlocked"] = True
    audit.log(a["username"], "user.update", target["username"] if target else str(uid), changed, client_ip(request), a["role"])
    return u


@admin.get("/admin/audit")
def admin_audit(limit: int = 200, before: int | None = None, actor: str = "", action: str = ""):
    return {"entries": audit.entries(limit, before, actor, action), "verify": audit.verify()}


@admin.get("/admin/audit/verify")
def admin_audit_verify():
    return audit.verify()


@admin.get("/admin/audit.csv")
def admin_audit_csv(request: Request):
    a = me(request)
    audit.log(a["username"], "audit.export", "", {}, client_ip(request), a["role"])
    return Response(audit.to_csv(), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": 'attachment; filename="falconscan-audit.csv"'})


@admin.get("/admin/directory")
def admin_directory():
    try:
        return {"directories": directory.describe(), "problem": None, "syncMinutes": scheduler.directory_minutes()}
    except directory.DirectoryError as e:
        return {"directories": [], "problem": str(e), "syncMinutes": scheduler.directory_minutes()}


@admin.post("/admin/directory/sync")
def admin_directory_sync(request: Request):
    result = accounts.sync_directories()
    _log(request, "directory.sync", "", {k: (v if k != "errors" else len(v)) for k, v in result.items()})
    return result


@admin.post("/admin/directory/{name}/test")
def admin_directory_test(name: str, request: Request):
    try:
        message = directory.test_connection(name)
    except directory.DirectoryError as e:
        _log(request, "directory.test", name, {"ok": False})
        raise bad(e)
    _log(request, "directory.test", name, {"ok": True})
    return {"message": message}


@admin.get("/admin/access/{app_id}")
def admin_access(app_id: str):
    return {"principals": access.get(app_id)}


@admin.put("/admin/access/{app_id}")
def admin_set_access(app_id: str, request: Request, body: dict = Body(...)):
    entries = body.get("principals")
    if not isinstance(entries, list):
        raise HTTPException(400, "principals must be a list.")
    before = access.get(app_id)
    try:
        after = access.set_list(app_id, entries)
    except ValueError as e:
        raise bad(e)
    _log(request, "access.change", app_id, {"added": ", ".join(sorted(set(after) - set(before))) or None,
                                            "removed": ", ".join(sorted(set(before) - set(after))) or None, "entries": len(after)})
    return {"principals": after}


# ---- questionnaires ----------------------------------------------------------------------------------------
qa = APIRouter(tags=["questionnaire"])


def _template(template_id: str) -> dict:
    try:
        return questionnaire.get_definition(template_id)
    except KeyError:
        raise HTTPException(404, "No such questionnaire.")


def _qlog(request: Request, action: str, target: str, detail: dict | None = None) -> None:
    u = me(request)
    audit.log(u["username"], action, target[:200], detail, client_ip(request), u["role"])      # counts and names only, never answers


@qa.get("/questionnaire/templates")
def questionnaire_templates():
    return questionnaire.list_templates()


@qa.get("/questionnaire/templates/{template_id}")
def questionnaire_definition(template_id: str):
    return _template(template_id)


@qa.put("/questionnaire/custom/{template_id}")
def questionnaire_save(template_id: str, request: Request, body: dict = Body(...)):
    try:
        saved = questionnaire.save_custom(template_id, body, me(request)["username"])
    except questionnaire.Invalid as e:
        raise bad(e)
    _qlog(request, "questionnaire.template_save", template_id, {"name": saved["name"], "questions": sum(len(s["questions"]) for s in saved["sections"])})
    return saved


@qa.post("/questionnaire/custom-import")
def questionnaire_import_file(request: Request, body: dict = Body(...)):
    """A questionnaire file from another analyst. It never carries answers; anything of that kind is ignored."""
    import secrets as _s
    new_id = "custom-" + _s.token_hex(4)
    try:
        saved = questionnaire.save_custom(new_id, {**body, "builtin": False}, me(request)["username"])
    except questionnaire.Invalid as e:
        raise bad(e)
    _qlog(request, "questionnaire.template_import", new_id, {"name": saved["name"]})
    return saved


@qa.delete("/questionnaire/custom/{template_id}")
def questionnaire_delete(template_id: str, request: Request):
    if not questionnaire.delete_custom(template_id):
        raise HTTPException(404, "No such custom questionnaire.")
    _qlog(request, "questionnaire.template_delete", template_id)
    return {"status": "deleted"}


@qa.post("/questionnaire/client-form")
def questionnaire_client_form(request: Request, body: dict = Body(...)):
    """The fill-in file for the client. It does not attach anything to an application."""
    d = _template(str(body.get("templateId") or ""))
    name = "".join(c for c in str(body.get("application") or "")[:80] if c.isalnum() or c in " ._-()").strip()
    html = questionnaire.client_form(d, name)
    _qlog(request, "questionnaire.form_made", d["id"], {"name": d["name"]})
    return Response(html, media_type="text/html; charset=utf-8", headers={"Content-Disposition": 'attachment; filename="falcon-scan-questionnaire.html"'})


@qa.get("/questionnaire/status")
def questionnaire_status(request: Request):
    return questionnaire.status_for(lambda app_id: access.can_see(me(request), app_id))


@qa.get("/questionnaire/app/{app_id}")
def questionnaire_app(app_id: str, request: Request):
    _allow(request, app_id)
    return {"questionnaire": questionnaire.state(app_id), "blocked": questionnaire.blocked(app_id)}


@qa.put("/questionnaire/app/{app_id}")
def questionnaire_send(app_id: str, request: Request, body: dict = Body(...)):
    """Record that this application's client was sent this questionnaire. The exact questions are kept with the application."""
    _allow(request, app_id)
    d = _template(str(body.get("templateId") or ""))
    try:
        s = questionnaire.attach(app_id, d, me(request)["username"])
    except questionnaire.Invalid as e:
        raise bad(e)
    _qlog(request, "questionnaire.send", app_id, {"template": d["name"]})
    return s


@qa.post("/questionnaire/app/{app_id}/answers")
def questionnaire_receive(app_id: str, request: Request, body: dict = Body(...)):
    """The answers file the client sent back. It is untrusted: only answers to known questions are kept."""
    _allow(request, app_id)
    s = questionnaire.state(app_id)
    if s is None:
        raise HTTPException(404, "This application has no questionnaire. Send one first.")
    if len(str(body)) > questionnaire.MAX_ANSWER_FILE:
        raise HTTPException(413, "The answers file is too large.")
    try:
        answers, notes = questionnaire.parse_answers_file(s["definition"], body)
        out = questionnaire.set_answers(app_id, answers, me(request)["username"], "received")
    except questionnaire.Invalid as e:
        _qlog(request, "questionnaire.import_refused", app_id, {"why": str(e)[:200]})
        raise bad(e)
    _qlog(request, "questionnaire.import", app_id, {"answers": len(answers), "notes": len(notes), "missing": len(out["missing"])})
    return {"questionnaire": out, "notes": notes}


@qa.patch("/questionnaire/app/{app_id}/answers")
def questionnaire_edit(app_id: str, request: Request, body: dict = Body(...)):
    """The analyst types or corrects answers (for example from a call with the client)."""
    _allow(request, app_id)
    s = questionnaire.state(app_id)
    if s is None:
        raise HTTPException(404, "This application has no questionnaire. Send one first.")
    try:
        new, notes = questionnaire.clean_answers(s["definition"], body.get("answers"))
        merged = {**{k: v for k, v in s["answers"].items() if k not in (body.get("answers") or {})}, **new}
        out = questionnaire.set_answers(app_id, merged, me(request)["username"], "received" if s["status"] == "received" else "answered")
    except questionnaire.Invalid as e:
        raise bad(e)
    _qlog(request, "questionnaire.edit", app_id, {"answers": len(merged), "missing": len(out["missing"])})
    return {"questionnaire": out, "notes": notes}


@qa.get("/questionnaire/app/{app_id}/plan")
def questionnaire_plan(app_id: str, request: Request):
    _allow(request, app_id)
    try:
        return questionnaire.plan(app_id)
    except questionnaire.Invalid as e:
        raise HTTPException(404, str(e))


@qa.get("/questionnaire/app/{app_id}/report")
def questionnaire_report(app_id: str, request: Request):
    _allow(request, app_id)
    return questionnaire.report_section(app_id) or {}


@qa.get("/questionnaire/assistant")
def questionnaire_assistant_status():
    return assistant.status()


@qa.post("/questionnaire/app/{app_id}/assist")
def questionnaire_assist(app_id: str, request: Request):
    """Ask the optional local model to read the free-text answers. Suggestions only: nothing is changed or stored."""
    _allow(request, app_id)
    s = questionnaire.state(app_id)
    if s is None:
        raise HTTPException(404, "This application has no questionnaire.")
    try:
        out = assistant.suggest(s["definition"], s["answers"])
    except assistant.Unavailable as e:
        _qlog(request, "questionnaire.assist_failed", app_id, {"why": str(e)[:160]})
        raise HTTPException(503, str(e))
    _qlog(request, "questionnaire.assist", app_id, {"model": out["model"], "read": out["read"], "kept": len(out["observations"]), "dropped": out["dropped"], "seconds": out["seconds"]})
    return out


@qa.post("/questionnaire/app/{app_id}/notes")
def questionnaire_note(app_id: str, request: Request, body: dict = Body(...)):
    _allow(request, app_id)
    assisted = body.get("assisted") is True
    try:
        s = questionnaire.add_note(app_id, body.get("text"), me(request)["username"], assisted, assistant.config()["model"] if assisted else "")
    except questionnaire.Invalid as e:
        raise bad(e)
    _qlog(request, "questionnaire.note_add", app_id, {"assisted": assisted, "notes": len(s["notes"])})
    return s


@qa.delete("/questionnaire/app/{app_id}/notes/{note_id}")
def questionnaire_note_remove(app_id: str, note_id: str, request: Request):
    _allow(request, app_id)
    try:
        s = questionnaire.remove_note(app_id, note_id, me(request)["username"])
    except questionnaire.Invalid as e:
        raise HTTPException(404, str(e))
    _qlog(request, "questionnaire.note_remove", app_id, {"notes": len(s["notes"])})
    return s


@admin.put("/admin/questionnaire/override/{app_id}")
def questionnaire_override(app_id: str, request: Request, body: dict = Body(...)):
    try:
        s = questionnaire.set_override(app_id, str(body.get("reason") or ""), me(request)["username"])
    except questionnaire.Invalid as e:
        raise bad(e)
    _qlog(request, "questionnaire.override", app_id, {"reason": s["override"]["reason"], "missing": len(s["missing"])})
    return s


@admin.delete("/admin/questionnaire/override/{app_id}")
def questionnaire_override_clear(app_id: str, request: Request):
    s = questionnaire.clear_override(app_id)
    _qlog(request, "questionnaire.override_removed", app_id)
    return s


@admin.put("/admin/questionnaire/policy")
def questionnaire_policy(request: Request, body: dict = Body(...)):
    questionnaire.set_required_for_all(body.get("requiredForAll") is True)
    _qlog(request, "questionnaire.policy", "", {"requiredForAll": questionnaire.required_for_all()})
    return {"requiredForAll": questionnaire.required_for_all()}


@admin.delete("/admin/questionnaire/app/{app_id}")
def questionnaire_remove(app_id: str, request: Request):
    if not questionnaire.remove(app_id):
        raise HTTPException(404, "That application has no questionnaire.")
    _qlog(request, "questionnaire.removed", app_id)
    return {"status": "removed"}


# ---- shared data -------------------------------------------------------------------------------------------
data = APIRouter(tags=["data"])


def _log(request: Request, action: str, target: str = "", detail: dict | None = None) -> None:
    u = me(request)
    audit.log(u["username"], action, target[:200], detail, client_ip(request), u["role"])


def _allow(request: Request, app_id: str | None) -> None:
    """Refuse an application this person may not see, in the same words as one that does not exist, and record the attempt."""
    if not access.can_see(me(request), app_id):
        _log(request, "access.denied", f"application {app_id}", {"reason": "not on the access list"})
        raise HTTPException(404, "No such application.")


@data.get("/data/bootstrap")
def data_bootstrap(request: Request):
    return access.filter_bootstrap(store.bootstrap(), me(request))


REPORTS = ("html", "print", "csv", "sarif", "poam", "saa", "executive", "json", "sbom")


@data.post("/data/report-events")
def data_report_event(request: Request, body: dict = Body(...)):
    """The screen builds reports itself and reports each export here, for the audit log."""
    kind, app_id = str(body.get("report", "")), str(body.get("appId") or "")[:64]
    if kind not in REPORTS:
        raise HTTPException(400, "Unknown report type.")
    _allow(request, app_id)
    _log(request, "report.export", app_id or "(no application)", {"report": kind, "assessment": str(body.get("assessmentId") or "")[:64]})
    return {"status": "recorded"}


@data.post("/data/applications")
def data_save_application(request: Request, body: dict = Body(...)):
    _allow(request, str(body.get("id") or "")[:64])
    try:
        app = store.save_application(body, me(request)["username"])
    except ValueError as e:
        raise bad(e)
    _log(request, "app.save", app["name"], {"id": app["id"], "files": len(app["flows"])})
    return app


@data.put("/data/applications/{app_id}")
def data_put_application(app_id: str, request: Request, body: dict = Body(...)):
    return data_save_application(request, {**body, "id": app_id})


@data.delete("/data/applications/{app_id}")
def data_delete_application(app_id: str, request: Request):
    _allow(request, app_id)
    if not store.delete_application(app_id):
        raise HTTPException(404, "No such application.")
    _log(request, "app.delete", app_id)
    return {"status": "deleted"}


@data.post("/data/assessments")
def data_add_assessment(request: Request, body: dict = Body(...)):
    _allow(request, str(body.get("appId") or "")[:64])
    _allow(request, access.record_app(str(body.get("id") or "")[:64]))        # an existing record must not be overwritten either
    try:
        rec = store.add_assessment(body, me(request)["username"])
    except ValueError as e:
        raise bad(e)
    _log(request, "assessment.add", rec.get("appName", "") or rec["id"], {"id": rec["id"], "flows": len(rec["response"].get("results", []))})
    return rec


@data.patch("/data/assessments/{rec_id}")
def data_complete_assessment(rec_id: str, request: Request):
    _allow(request, access.record_app(rec_id))
    if not store.set_completed(rec_id):
        raise HTTPException(404, "No such assessment.")
    return {"status": "completed"}


@data.delete("/data/assessments/{rec_id}")
def data_delete_assessment(rec_id: str, request: Request):
    _allow(request, access.record_app(rec_id))
    if not store.delete_assessment(rec_id):
        raise HTTPException(404, "No such assessment.")
    _log(request, "assessment.delete", rec_id)
    return {"status": "deleted"}


@data.delete("/data/assessments")
def data_delete_all_assessments(request: Request):
    n = store.delete_all_assessments()
    _log(request, "assessment.clear_all", "", {"count": n})
    return {"deleted": n}


@data.put("/data/issues")
def data_set_issue(request: Request, body: dict = Body(...)):
    _allow(request, access.app_of_key(str(body.get("key", ""))[:600]))
    try:
        out = store.set_issue(str(body.get("key", "")), me(request)["username"], body.get("status"), body.get("comment"))
    except ValueError as e:
        raise bad(e)
    _log(request, "issue.update", str(body.get("key", ""))[:120], {"status": out["status"]})
    return out


@data.put("/data/policy")
def data_set_policy(request: Request, body: dict = Body(...)):
    pol = store.set_policy(body)
    _log(request, "policy.update", pol["name"], {"disabledRules": len(pol["disabled"]), "overrides": len(pol["severity"]), "approved": len(pol["approved"])})
    return pol


@data.post("/data/import")
def data_import(request: Request, body: dict = Body(...)):
    for item in list(body.get("applications") or []):
        if isinstance(item, dict):
            _allow(request, str(item.get("id") or "")[:64])
    for item in list(body.get("assessments") or []):
        if isinstance(item, dict):
            _allow(request, str(item.get("appId") or "")[:64])
    for key in list(body.get("issues") or {}):
        _allow(request, access.app_of_key(str(key)[:600]))
    counts = store.import_bundle(body, me(request)["username"])
    _log(request, "data.import", "", counts)
    return counts


# ---- schedules ---------------------------------------------------------------------------------------------
sched = APIRouter(tags=["schedules"])


class ScheduleIn(BaseModel):
    name: str
    sourceType: str
    sourceRef: str
    intervalMinutes: int
    failOn: str = "High"


class SchedulePatch(BaseModel):
    name: str | None = None
    intervalMinutes: int | None = None
    failOn: str | None = None
    enabled: bool | None = None


@sched.get("/schedules")
def schedules_list(request: Request):
    root = scheduler.scan_root()
    visible = [s for s in scheduler.list_schedules() if access.can_see(me(request), access.schedule_app(s))]
    return {"schedules": visible, "folderSchedules": root is not None, "scanRootName": root.name if root else None,
            "minIntervalMinutes": scheduler.MIN_INTERVAL}


def _allow_schedule(request: Request, sid: int) -> None:
    row = next((s for s in scheduler.list_schedules() if s["id"] == sid), None)
    if row:
        _allow(request, access.schedule_app(row))


@sched.post("/schedules")
def schedules_create(body: ScheduleIn, request: Request):
    if body.sourceType == "application":
        _allow(request, body.sourceRef)
    try:
        s = scheduler.create(body.name, body.sourceType, body.sourceRef, body.intervalMinutes, body.failOn, me(request)["username"])
    except ValueError as e:
        raise bad(e)
    _log(request, "schedule.create", s["name"], {"source": s["sourceType"], "everyMinutes": s["intervalMinutes"], "failOn": s["failOn"]})
    return s


@sched.patch("/schedules/{sid}")
def schedules_update(sid: int, body: SchedulePatch, request: Request):
    _allow_schedule(request, sid)
    try:
        s = scheduler.update(sid, name=body.name, intervalMinutes=body.intervalMinutes, failOn=body.failOn, enabled=body.enabled)
    except ValueError as e:
        raise bad(e)
    _log(request, "schedule.update", s["name"], {k: v for k, v in body.model_dump().items() if v is not None})
    return s


@sched.delete("/schedules/{sid}")
def schedules_delete(sid: int, request: Request):
    _allow_schedule(request, sid)
    if not scheduler.delete(sid):
        raise HTTPException(404, "No such schedule.")
    _log(request, "schedule.delete", str(sid))
    return {"status": "deleted"}


@sched.post("/schedules/{sid}/run")
def schedules_run(sid: int, request: Request):
    _allow_schedule(request, sid)
    try:
        return scheduler.run(sid, actor=me(request)["username"])
    except ValueError as e:
        raise bad(e)


# ---- tickets -----------------------------------------------------------------------------------------------
tix = APIRouter(tags=["tickets"])


@tix.get("/tickets/config")
def tickets_config():
    return tickets.config()


@tix.post("/tickets")
def tickets_create(request: Request, body: dict = Body(...)):
    _allow(request, access.app_of_key(str(body.get("issueKey") or "")[:600]))
    try:
        t = tickets.create(body, me(request)["username"])
    except tickets.TicketError as e:
        raise bad(e, 409 if "already has" in str(e) else 502 if "refused" in str(e) or "reach" in str(e) else 400)
    _log(request, "ticket.create", f"{t['system']}:{t['id']}", {"rule": t.get("ruleId", ""), "url": t["url"]})
    return t


def install(app) -> None:
    app.middleware("http")(gate_middleware)
    for r in (account, githublogin.router, admin, qa, data, sched, tix):
        app.include_router(r)
    inner = app.router.lifespan_context

    @asynccontextmanager
    async def lifespan(a):
        db.conn()                         # create (or encrypt) the database on start-up so the first request does not pay for it
        if db.path() in dbcrypt.migrated:
            audit.log("system", "data.encrypted", "", {"how": "SQLCipher AES-256, plain copy overwritten"})
        masked = store.mask_saved_secrets()
        if masked:
            audit.log("system", "data.secrets.masked", "", {"rows": masked})
        scheduler.anchor_now("start-up")
        scheduler.start()
        try:
            async with inner(a) as state:
                yield state
        finally:
            scheduler.stop()
            scheduler.anchor_now("shut-down")
    app.router.lifespan_context = lifespan
