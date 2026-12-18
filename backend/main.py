import base64
import binascii
import httpx
from fastapi import Body, Depends, FastAPI, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import auth
import billing
import pp_client
import activetest
import agentscan  # noqa: F401  (registers the AI rule guidance)
import customrules
import dispatch
import enterprise
import fixer
import rpascan  # noqa: F401  (registers the RPA rule guidance)
import sbom
import gate
import licensing
import pdf
import scanner
import webfetch
import webscan
from flowio import extract_solution, normalize as _normalize
from platforms import PLATFORMS
from rules import RULES

app = FastAPI(title="Falcon Scan - Automation & AI Security Analyzer")
app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5173"],
                   allow_methods=["*"], allow_headers=["*"])
enterprise.install(app)    # sign-in, roles, shared data, audit log, schedules and tickets
app.include_router(billing.router)   # Premium orders and the desktop download


def _guard(fn, *a, **kw):
    try:
        return fn(*a, **kw)
    except PermissionError as e:
        raise HTTPException(401, str(e))
    except RuntimeError as e:
        raise HTTPException(500, str(e))
    except httpx.HTTPStatusError as e:
        raise HTTPException(e.response.status_code, str(e))


@app.get("/license")
def license_status():
    return licensing.status()


@app.put("/admin/license")                  # paths under /admin/ need the admin role when sign-in is on
def license_activate(body: dict = Body(...)):
    try:
        return licensing.activate(str(body.get("key", ""))[:4000])
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/auth/login")
def login():
    return _guard(auth.start_device_login)


@app.get("/auth/status")
def auth_status():
    return auth.status()


@app.post("/auth/logout")
def logout():
    auth.logout()
    return {"status": "signed_out"}


@app.get("/environments")
def environments():
    return _guard(pp_client.list_environments)


@app.get("/environments/{env_id}/flows")
def flows(env_id: str, admin: bool = False):
    return _guard(pp_client.list_flows, env_id, admin)


class Policy(BaseModel):
    disabled: list[str] = []
    severity: dict[str, str] = {}
    custom: list[dict] = []   # custom text rules, see customrules.py
    dlp: dict | None = None   # optional DLP connector policy: {business, nonBusiness, blocked, defaultGroup}
    approved: list[str] = []  # desktop applications: outside addresses, libraries and services that are allowed


@app.get("/platforms")
def platforms():
    """Supported and planned automation platforms. Only status "active" can be scanned."""
    return PLATFORMS


@app.get("/rules")
def rules():
    """Rule catalog with default severities and CWE/OWASP references."""
    return RULES


class ScanRequest(BaseModel):
    policy: Policy | None = None
    environmentId: str
    flowIds: list[str]
    admin: bool = False


def _scan_live(flow: dict, policy: dict | None) -> dict:
    return customrules.apply(scanner.scan_flow(flow, policy), flow, (policy or {}).get("custom"))


@app.post("/scan", dependencies=[Depends(licensing.require)])
def scan(req: ScanRequest):
    results = []
    for fid in req.flowIds:
        try:
            results.append(_scan_live(_guard(pp_client.get_flow, req.environmentId, fid, req.admin), req.policy.model_dump() if req.policy else None))
        except HTTPException as e:
            results.append({"flowId": fid, "name": fid, "error": e.detail, "findings": [],
                            "connectors": [], "risk": "Unknown", "score": 0})
    return {"environmentId": req.environmentId, "results": results}


class UploadedFile(BaseModel):
    filename: str
    content: dict


class UploadRequest(BaseModel):
    files: list[UploadedFile]
    policy: Policy | None = None


class SolutionRequest(BaseModel):
    filename: str
    contentBase64: str


@app.post("/web/extract")
def web_extract(req: SolutionRequest):
    """Read a web application's source .zip. Typed secrets are removed from the result before it is returned."""
    try:
        return webscan.read_project_zip(req.filename, base64.b64decode(req.contentBase64, validate=True))
    except (ValueError, binascii.Error) as e:
        raise HTTPException(400, str(e))


@app.post("/solution/extract")
def solution_extract(req: SolutionRequest):
    """Read cloud flows out of a Power Platform solution .zip. The flows come back as ordinary uploads."""
    try:
        return extract_solution(base64.b64decode(req.contentBase64, validate=True))
    except (ValueError, binascii.Error) as e:
        raise HTTPException(400, str(e))


class FixRequest(BaseModel):
    filename: str
    content: dict
    policy: Policy | None = None


@app.post("/fix", dependencies=[Depends(licensing.require)])
def fix(req: FixRequest):
    """A corrected copy of the flow for the findings with a safe automatic fix, plus what was and was not changed."""
    try:
        return fixer.fix_flow(req.filename, req.content, req.policy.model_dump() if req.policy else None)
    except ValueError as e:
        raise HTTPException(400, str(e))


class PdfRequest(BaseModel):
    html: str


@app.post("/report/pdf")
def report_pdf(req: PdfRequest):
    """Print a finished report (HTML) to PDF using the Edge or Chrome already installed on this machine."""
    try:
        return Response(pdf.html_to_pdf(req.html), media_type="application/pdf",
                        headers={"Content-Disposition": 'attachment; filename="report.pdf"'})
    except ValueError as e:
        raise HTTPException(413, str(e))
    except RuntimeError as e:
        raise HTTPException(501, str(e))


class SbomRequest(BaseModel):
    name: str = ""
    documents: list[dict]


@app.post("/sbom")
def software_parts_list(req: SbomRequest):
    """A CycloneDX list of the libraries in an application's uploaded code. Nothing is sent outside."""
    try:
        return sbom.build(req.name, req.documents)
    except ValueError as e:
        raise HTTPException(400, str(e))


def _log_site_checks(request: Request, files: list[UploadedFile]) -> None:
    """Record who had the server visit which website, or send package names to the vulnerability database."""
    for f in files:
        if webscan.wants_library_lookup(f.content):
            enterprise.log_library_lookup(request, str(f.content.get("name") or f.filename), len(f.content.get("packages") or []))
        if webscan.kind_of(f.content) == webscan.SITE_FORMAT:
            enterprise.log_site_check(request, str(f.content.get("url", "")), str(f.content.get("environment", "")))


class PentestRequest(BaseModel):
    url: str
    pages: list[str]
    environment: str
    confirmed: bool = False
    kind: str = "probes"                     # "probes", or "access" for the two-account permission test
    signIn: dict | None = None               # used for this run only: never saved, logged or returned
    secondSignIn: dict | None = None


@app.get("/pentest/config")
def pentest_config():
    """Whether safe penetration checks are on, and which sites the administrator approved."""
    return {"enabled": activetest.enabled(), "targets": activetest.approved_targets() if activetest.enabled() else [], "proofPath": activetest.PROOF_PATH}


@app.get("/pentest/token")
def pentest_token(url: str):
    """The line an approved site has to publish to show that its owner agrees to the checks."""
    try:
        return {"token": activetest.token_for(url), "address": activetest.origin(url) + activetest.PROOF_PATH}
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/pentest/run", dependencies=[Depends(licensing.require)])
def pentest_run(req: PentestRequest, request: Request):
    """Run the safe probes, or the two-account permission test, on listed pages of an approved Development or Test site.
    See activetest for the rules and signin for how sign-in details are handled."""
    shown = webfetch.shown(req.url)[:200]
    how = lambda s: str((s or {}).get("type") or "none")[:10]      # only the way of signing in is written to the log
    enterprise.log_pentest(request, "pentest.start", shown, {"environment": req.environment[:20], "pages": len(req.pages), "confirmed": req.confirmed,
                                                            "kind": req.kind[:10], "signedInBy": how(req.signIn)})
    try:
        if req.kind == "access":
            result = activetest.run_access(req.url, req.pages, req.environment, req.confirmed, req.signIn or {}, req.secondSignIn or {})
        elif req.kind == "probes":
            result = activetest.run(req.url, req.pages, req.environment, req.confirmed, req.signIn)
        else:
            raise activetest.Refused("Unknown kind of run.")
    except ValueError as e:
        enterprise.log_pentest(request, "pentest.refused", shown, {"why": str(e)[:300]})
        raise HTTPException(400, str(e))
    enterprise.log_pentest(request, "pentest.finish", shown, {"findings": len(result["findings"]), "tested": result["testedParameters"]})
    return {"result": result}


class Waiver(BaseModel):
    ruleId: str
    reason: str = ""
    expires: str = ""
    flow: str | None = None
    location: str | None = None
    owner: str | None = None


class GateRequest(BaseModel):
    files: list[UploadedFile]
    failOn: str = "High"
    disabled: list[str] = []
    severity: dict[str, str] = {}
    dlp: dict | None = None
    waivers: list[Waiver] = []


@app.post("/gate", dependencies=[Depends(licensing.require)])
def release_gate(req: GateRequest, request: Request):
    """Scan the files and decide whether they may go to production under the given policy."""
    _log_site_checks(request, req.files)
    policy = req.model_dump(exclude={"files"})
    try:
        results = gate.scan_items([{"file": f.filename, "content": f.content} for f in req.files], policy)
        return {"gate": gate.evaluate(results, policy), "results": results}
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/scan/upload", dependencies=[Depends(licensing.require)])
def scan_upload(req: UploadRequest, request: Request):
    """Scan flow JSON files supplied by the user. No Microsoft sign-in needed."""
    _log_site_checks(request, req.files)
    results = []
    for f in req.files:
        try:
            results.append(dispatch.scan_any(f.filename, f.content, req.policy.model_dump() if req.policy else None))
        except Exception as e:
            results.append(gate.failed_result(f.filename, f.content, str(e)))
    return {"environmentId": "uploaded", "results": results}


@app.get("/environments/{env_id}/flows/{flow_id}")
def flow(env_id: str, flow_id: str, admin: bool = False):
    return _guard(pp_client.get_flow, env_id, flow_id, admin)
