"""Web applications: the project's code (HTML, CSS, JavaScript, TypeScript, React, Next.js, Node, C#/.NET) and the running website.

Two documents are scanned:
  * "web-source": the text files of a project, made by read_project from a .zip or a folder. Typed secrets are removed when the
    document is made, so they are never stored; the line each one was on is kept so that it can still be reported. Nothing is
    installed, built or run.
  * "web-site": just the address to check, the environment and the person's confirmation that they may test it. Every scan visits
    the site again with a few read-only requests (see webfetch). It does not log in, submit forms, follow links around the site,
    or send attack input. What it reads is judged immediately and the page contents and cookie values are not stored.

The checks are patterns and settings checks (API, SQL injection and backdoor checks are in codesec). They do not trace data through the program, they do not check libraries for known
vulnerabilities, and having no findings does not show that an application is secure. Results use the same shape as the other
scanners, so triage, the release gate, schedules and reports work unchanged.
"""
import io
import pathlib
import re
import zipfile
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit

import codesec
import scanner
import supplychain
import apispec
import cloudconf
import vulnlib
import containerconf
import desktopscan
import pycode
import javacode
import phpcode
import gocode
import jscs
import weakdesign
import webfetch
import secretmask
from modeldriven import (JS_EVAL, JS_HTML, JS_POSTMESSAGE, JS_STORAGE, _lines, _listed, _secret_values, _strip_comments)
from rpascan import _finish, _http_hits

CODE_FORMAT, SITE_FORMAT = "web-source", "web-site"
ENVIRONMENTS = ("Development", "Test", "Production")
PHASES = ("Before release", "After release", "Routine check")
HIDDEN = "***redacted***"

TEXT_FILES = re.compile(r"(?i)(\.(js|jsx|ts|tsx|mjs|cjs|html|htm|css|scss|less|vue|svelte|cs|cshtml|sql|tf|tfvars|bicep|bicepparam|py|java|php|phtml|go)|(^|/)\.env(\.[\w.\-]+)?|(^|/)(next|vite)\.config\.\w+|(^|/)(package|vercel|netlify)\.json|(^|/)appsettings(\.[\w\-]+)?\.json|(^|/)(web|app)(\.\w+)?\.config|(^|/)netlify\.toml)$")
# Build pipelines and package settings, read for the supply chain checks.
SUPPLY_FILES = (supplychain.PIPELINE, supplychain.PACKAGE_SETTINGS, supplychain.PROJECT_FILE)
# A secret typed into a pipeline or package settings file, which is not quoted the way program code is.
PIPELINE_SECRET = re.compile(r"""(?im)^[ \t]*(?:-[ \t]+)?(?:ENV[ \t]+|ARG[ \t]+|export[ \t]+)?[\w.\-]{0,60}(?:password|passwd|secret|api_?key|access_?key|token|connection_?string)[\w.\-]{0,40}[ \t]*[:=][ \t]*["']?([^\s"'$<{#*|>&\[][^\s"']{7,300})""")
NPM_TOKEN = re.compile(r"""(?i)(?:_authToken|_auth|_password|npmAuthToken)\s*[=:]\s*["']?([^\s"'$<{*]{8,300})""")
NUGET_PASSWORD = re.compile(r"""(?i)key\s*=\s*"(?:ClearTextPassword|Password|apikey)"\s+value\s*=\s*"([^"%$]{4,300})\"""")
# Program code in other languages is reported as not checked, so that it is never mistaken for code that passed.
OTHER_CODE = re.compile(r"(?i)\.(kt|rb|rs|vb|fs|aspx|ascx|ashx|asmx|jsp|cfm|pl|swift)$")
SKIP_DIRS = {"obj", "node_modules", ".next", ".git", "dist", "build", "out", "coverage", "vendor", ".vercel", ".cache", ".turbo", ".terraform", "__macosx", ".venv", "venv", "site-packages", "__pycache__", ".gradle"}
TEST_FILE = re.compile(r"(?i)(^|/)(__tests__|__mocks__|tests?|e2e|cypress)/|\.(test|spec|stories)\.\w+$|\.tests?/|(?-i:Tests?)\.cs$|(^|/)(test_[^/]+|[^/]+_test|conftest)\.py$|(^|/)src/test/|(?-i:Tests?|IT)\.java$|(?-i:Test)\.php$|_test\.go$")
BUILD_DIR = re.compile(r"(?i)^(dist|build)[-_]")          # such as dist-site or build_prod
# Words joined by dashes, such as autocomplete="current-password" or a class name, are labels rather than credentials.
LABEL = re.compile(r"^[a-z]+(-[a-z]+)+$")
MAX_FILES = 1500
MAX_FILE_BYTES = 600 * 1024
MAX_DESCRIPTION_BYTES = 2 * 1024 * 1024     # API descriptions are often large
MAX_TOTAL_BYTES = 6 * 1024 * 1024
MAX_ENTRIES = 40000
MAX_ZIP_BYTES = 300 * 1024 * 1024
NOTHING_READ = "No web application source was found, so nothing was scanned. This does not mean it is safe. Zip the project's source folder (build output and node_modules are skipped)."
# A password inside a connection string, and a secret-named setting in a .NET .config file.
CONNECTION_PASSWORD = re.compile(r"""(?i)\b(?:password|pwd|accountkey|sharedaccesskey)\s*=\s*([^;"'\n{}$<%]{4,}?)(?=\s*(?:;|["']|$))""")
CONNECTION_LINE = re.compile(r"(?i)\b(?:server|data source|host|user id|uid|accountname|endpoint|initial catalog|database)\s*=")
CONFIG_SETTING = re.compile(r"""(?i)\bkey\s*=\s*"[^"]*(?:password|secret|api_?key|token)[^"]*"\s+value\s*=\s*"([^"]{6,})\"""")
SETTINGS_FILE = (".cs", ".cshtml", ".config", ".json", ".sql")

# ---- code rules ---------------------------------------------------------------------------------------------------------
REACT_HTML = re.compile(r"dangerouslySetInnerHTML\s*[=:]\s*\{")
SANITISED = re.compile(r"(?i)sanitize|sanitise|DOMPurify")
JS_URL = re.compile(r"""(?i)\b(?:href|src|action|formAction)\s*=\s*\{?\s*["'`]\s*javascript:(?!\s*(?:void\s*\(\s*0\s*\))?\s*;?\s*["'`])""")
TLS_OFF = re.compile(r"""\brejectUnauthorized\s*:\s*false\b|NODE_TLS_REJECT_UNAUTHORIZED["'\]]?\s*[:=]\s*["']?0\b""")
CORS_ANY = re.compile(r"""(?i)access-control-allow-origin["'`]?\s*[,:]\s*(?:value\s*:\s*)?["'`]\*["'`]|key\s*:\s*["']Access-Control-Allow-Origin["']\s*,\s*value\s*:\s*["']\*["']|\bcors\s*\(\s*\)""")
PUBLIC_VAR = re.compile(r"\b((?:NEXT_PUBLIC|VITE|REACT_APP|NUXT_PUBLIC|PUBLIC)_[A-Z0-9_]+)")
PUBLIC_SECRET = re.compile(r"SECRET|PASSWORD|PASSWD|PRIVATE_KEY|SERVICE_ROLE|ACCESS_TOKEN|REFRESH_TOKEN|ADMIN")
PUBLIC_MAYBE = re.compile(r"API_?KEY|_TOKEN|_KEY$")
PUBLIC_BY_DESIGN = re.compile(r"PUBLISHABLE|ANON|SITE_KEY|SITEKEY|PUBLIC_KEY|MAPS|MEASUREMENT|ANALYTICS|FIREBASE|RECAPTCHA")
ENV_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$")
ENV_SECRET_NAME = re.compile(r"(?i)secret|password|passwd|pwd|api_?key|token|private_?key|credential|connection_?string|database_url")
URL_PASSWORD = re.compile(r"\b[a-z][a-z0-9+.\-]*://[^\s/:@\"'`]+:([^\s/@\"'`]{3,})@")
ROUTE_FILE = re.compile(r"(?i)(^|/)(pages/api/.+\.(js|ts)x?|app/(.*/)?route\.(js|ts))$")
WRITES = re.compile(r"export\s+(?:async\s+)?(?:function|const)\s+(?:POST|PUT|PATCH|DELETE)\b|req(?:uest)?\.method\s*[!=]==?\s*[\"'](?:POST|PUT|PATCH|DELETE)")
USE_SERVER = re.compile(r"""^\s*["']use server["']""", re.M)
AUTH_WORDS = re.compile(r"(?i)\bauth\w*\s*\(|getServerSession|getSession|getToken|currentUser|requireUser|requireAuth|verifyToken|jwt\.verify|jwtVerify|withAuth|isAuthenticated|authorization|getUser\s*\(|clerk|verifySignature|webhooks\.constructEvent|timingSafeEqual")
NEXT_SETTINGS = (
    (re.compile(r"productionBrowserSourceMaps\s*:\s*true"), "Low", "publishes source maps, so anyone can read the original code"),
    (re.compile(r"dangerouslyAllowSVG\s*:\s*true"), "Medium", "lets the image service serve SVG files, which can carry scripts"),
    (re.compile(r"""hostname\s*:\s*["']\*\*["']"""), "Medium", "lets the image service load pictures from any website"),
    (re.compile(r"ignoreBuildErrors\s*:\s*true"), "Low", "builds even when type checking fails"),
)
SCRIPT_TAG = re.compile(r"<script\b[^>]*>", re.I | re.S)
ATTR = re.compile(r"""\b([a-zA-Z\-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.S)
URL_IN_TEXT = re.compile(r"""\bhttp://[^\s"'<>\]\)]+""", re.I)
OUTSIDE_HOST = re.compile(r"""\b(?:https?|wss?)://([A-Za-z0-9][A-Za-z0-9\-]{0,62}(?:\.[A-Za-z0-9\-]{1,63}){1,8})""")
# Addresses that only name a format or a licence; they are never fetched.
NAME_ONLY_HOSTS = ("w3.org", "schemas.microsoft.com", "schemas.xmlsoap.org", "schemas.openxmlformats.org", "json-schema.org", "purl.org",
                   "apache.org", "example.com", "example.org", "reactjs.org", "xmlns.com", "ns.adobe.com", "sitemaps.org", "ogp.me")

# ---- site rules ---------------------------------------------------------------------------------------------------------
SESSION_COOKIE = re.compile(r"(?i)sess|auth|token|jwt|sid\b|login|remember")
DEV_SERVER = re.compile(r"/_next/webpack-hmr|/@vite/client|/@react-refresh|react-refresh/runtime|webpack-dev-server|sockjs-node")
SOURCE_MAP = re.compile(r"//[#@]\s*sourceMappingURL=([^\s'\"]+)\s*$", re.M)
PASSWORD_FORM = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.I | re.S)
INSECURE_LOAD = re.compile(r"""<(?:script|iframe|img|link|audio|video|source|embed|object)\b[^>]*?\b(?:src|href|data)\s*=\s*["'](http://[^"']+)["']""", re.I)
MAX_SCRIPTS = 10


def _hosts(text: str) -> list[str]:
    return sorted({h for h in _http_hits(text) if not any(h == x or h.endswith("." + x) for x in NAME_ONLY_HOSTS) and "." in h})


def _tag_attrs(tag: str) -> dict:
    return {m.group(1).lower(): next((g for g in m.groups()[1:] if g is not None), "") for m in ATTR.finditer(tag)}


def kind_of(content) -> str | None:
    f = content.get("format") if isinstance(content, dict) else None
    return f if f in (CODE_FORMAT, SITE_FORMAT) else None


def wants_library_lookup(content) -> bool:
    """True when scanning this document would send package names and versions to the vulnerability database."""
    return bool(kind_of(content) == CODE_FORMAT and content.get("libraryLookup") is True and content.get("packages") and vulnlib.allowed_by_server())


# ---- reading a project ----------------------------------------------------------------------------------------------------
def _find_secrets(path: str, text: str) -> list[str]:
    """The literal credentials in one file."""
    found = [s for _, s in _secret_values(text)] + [m.group(1) for m in URL_PASSWORD.finditer(text) if not re.search(r"[$<{]|^\*+$", m.group(1))]
    found = [s for s in found if not LABEL.match(s)]
    found += [s for s in cloudconf.secrets(path, text) if s != HIDDEN]
    base = path.rsplit("/", 1)[-1].lower()
    if supplychain.PIPELINE.search(path) or containerconf.is_dockerfile(path) or containerconf.is_compose(path, text) or javacode.SPRING_CONFIG.search(path):
        found += [m.group(1) for m in PIPELINE_SECRET.finditer(text) if not re.match(r"(?i)(changeme|your[-_ ]|x{3,}|example|placeholder|todo|true|false|/run/secrets)", m.group(1))]
    if supplychain.PACKAGE_SETTINGS.search(path):
        found += [m.group(1) for rx in (NPM_TOKEN, NUGET_PASSWORD) for m in rx.finditer(text)]
    if base.endswith(SETTINGS_FILE):
        for line in text.split("\n"):
            if CONNECTION_LINE.search(line):
                found += [m.group(1) for m in CONNECTION_PASSWORD.finditer(line) if not re.match(r"\*+$", m.group(1))]
        if base.endswith(".config"):
            found += [m.group(1) for m in CONFIG_SETTING.finditer(text) if not re.search(r"^(\$|\{|<|#|changeme|your[-_ ])", m.group(1), re.I)]
    if base.startswith(".env"):
        for line in text.split("\n"):
            m = ENV_LINE.match(line)
            if not m or line.lstrip().startswith("#"):
                continue
            name, value = m.group(1), m.group(2).strip().strip("\"'")
            if ENV_SECRET_NAME.search(name) and len(value) >= 6 and not re.search(r"\$\{|<|^(changeme|your[-_ ]|x{3,}|\*+|example|placeholder|todo)", value, re.I) \
                    and not (PUBLIC_VAR.match(name) and PUBLIC_BY_DESIGN.search(name)) and not (name.endswith(("_URL", "_URI")) and "@" not in value):
                found.append(value)
    return found


def _hide_sign_in_passwords(text: str) -> tuple[str, list[int]]:
    """Passwords written into a comparison, such as a hidden sign-in. Each is replaced where it stands, so that even a short
    one is not stored, without blanking the same letters elsewhere in the file."""
    spans = sorted({m.span("v") for rx in (codesec.FIXED_LOGIN, codesec.FIXED_LOGIN_REVERSED) for m in rx.finditer(text)
                    if m.group("v") != HIDDEN and m.group("v").lower() not in codesec.NOT_A_PASSWORD and not LABEL.match(m.group("v"))})
    lines = {text.count("\n", 0, start) + 1 for start, _ in spans}
    for start, end in reversed(spans):
        text = text[:start] + HIDDEN + text[end:]
    return text, sorted(lines)


def _hide(text: str, secrets: list[str]) -> tuple[str, list[int]]:
    lines: set[int] = set()
    for s in sorted(set(secrets), key=len, reverse=True):
        start = text.find(s)
        while start >= 0:
            lines.add(text.count("\n", 0, start) + 1)
            text = text[:start] + HIDDEN + text[start + len(s):]
            start = text.find(s, start + len(HIDDEN))
    return text, sorted(lines)


def _skipped(folder: str) -> bool:
    return folder.lower() in SKIP_DIRS or bool(BUILD_DIR.match(folder))


def _net_output(parts: list[str]) -> str | None:
    """.NET build output (bin/Debug, bin/Release). A plain "bin" folder can hold source, so it is still read."""
    return next((f"bin/{b}" for a, b in zip(parts, parts[1:]) if a.lower() == "bin" and b.lower() in ("debug", "release")), None)


def _build(name: str, entries) -> dict:
    """entries: [(path, size, read)] -> {"flows", "skipped", "warning"?} in the shape of a solution .zip read."""
    files, unread, skipped_dirs, total = [], [], set(), 0
    binaries: list[str] = []
    entries = list(entries)
    locks = sorted({path.rsplit("/", 1)[0] + "/" if "/" in path else "" for path, _, _ in entries
                    if path.rsplit("/", 1)[-1].lower() in supplychain.LOCK_FILES and not any(_skipped(p) for p in path.split("/")[:-1])})
    collector = vulnlib.Collector()                   # exact package versions; nothing is sent anywhere at this stage
    for path, size, read in sorted(entries, key=lambda e: e[0]):
        parts = path.split("/")
        left_out = next((p for p in parts[:-1] if _skipped(p)), None) or _net_output(parts[:-1])
        if left_out:
            skipped_dirs.add(left_out)
            continue
        base, described = parts[-1].lower(), False
        if cloudconf.STATE_FILE.search(path):
            files.append({"path": path, "text": "", "stateFile": True})       # never read: it often holds secrets
            continue
        if base in vulnlib.UNSUPPORTED_LOCKS:
            collector.problems.append(f"{path} is a lock file type that is not read")
        if vulnlib.reads(path):
            try:
                if size > vulnlib.MAX_LOCK_BYTES:
                    raise OSError
                collector.lock_file(path, read().decode("utf-8-sig").replace("\r\n", "\n"))
            except (UnicodeDecodeError, OSError, RuntimeError, zipfile.BadZipFile):
                collector.problems.append(f"{path} could not be read or is too large")
            continue
        if re.search(r"(?i)\.(zip|7z|rar|war|ear|msi|nupkg|tar|tgz|gz)$", path):
            unread.append({"path": path, "reason": "an archive or installer inside the project is not opened"})
            continue
        if desktopscan.BINARY.search(path):
            binaries.append(path)
            continue
        if not TEXT_FILES.search(path) and not any(rx.search(path) for rx in (*SUPPLY_FILES, containerconf.DOCKERFILE, javacode.SPRING_CONFIG,
                                                                            desktopscan.SOURCE, desktopscan.PROJECT)):
            if OTHER_CODE.search(path):
                unread.append({"path": path, "reason": "this programming language is not checked"})
                continue
            # Other .json and .yaml files are kept only when they describe an API or are Kubernetes files.
            if not (apispec.SPEC_FILE.search(path) and base not in supplychain.LOCK_FILES):
                continue
            if size > MAX_DESCRIPTION_BYTES:
                if re.search(r"(?i)openapi|swagger", base):
                    unread.append({"path": path, "reason": "API description larger than the limit"})
                continue
            try:
                head = read().decode("utf-8-sig")
            except (UnicodeDecodeError, OSError, RuntimeError, zipfile.BadZipFile):
                continue
            described = apispec.is_description(path, head)
            if not described and not cloudconf.is_manifest(path, head) and not containerconf.is_compose(path, head):
                continue
        if path.rsplit("/", 1)[-1].lower() in supplychain.LOCK_FILES:
            continue
        if size > (MAX_DESCRIPTION_BYTES if described else MAX_FILE_BYTES):
            unread.append({"path": path, "reason": "file is larger than the limit"})
            continue
        try:
            text = read().decode("utf-8-sig").replace("\r\n", "\n")
        except (UnicodeDecodeError, OSError, RuntimeError, zipfile.BadZipFile):
            unread.append({"path": path, "reason": "not readable as text"})
            continue
        if supplychain.PROJECT_FILE.search(path):
            collector.project_file(path, text)
        if base == ".npmrc":
            collector.npm_settings(text)
        total += size
        if len(files) >= MAX_FILES or total > MAX_TOTAL_BYTES:
            raise ValueError(f"The project has too much source to scan in one go (limit {MAX_FILES} files, {MAX_TOTAL_BYTES // (1024 * 1024)} MB). "
                             "Nothing was scanned. Zip one application or folder at a time.")
        clean, manifest_lines = cloudconf.hide_manifest_secrets(path, text)
        clean, secret_lines = _hide(clean, _find_secrets(path, clean))
        clean = secretmask.mask_text(clean)           # keys in addresses and connection strings, kept in shape for later scans
        clean, sign_in_lines = _hide_sign_in_passwords(clean)
        secret_lines = sorted(set(secret_lines) | set(sign_in_lines) | set(manifest_lines))
        files.append({"path": path, "text": clean, **({"secretLines": secret_lines} if secret_lines else {})})
    notes = [{"file": u["path"], "reason": u["reason"]} for u in unread]
    notes += [{"file": f"{d}/", "reason": "libraries or build output, not scanned"} for d in sorted(skipped_dirs)]
    code = [f for f in files if not f["path"].lower().endswith((".json", ".config", ".npmrc", ".yarnrc", ".props", ".csproj", ".fsproj", ".vbproj"))
            or apispec.is_description(f["path"], f["text"]) or f.get("stateFile")]
    if not code:
        return {"flows": [], "skipped": notes, "warning": NOTHING_READ}
    safe = re.sub(r"[^\w .()\-]+", "_", name).strip(" .")[:80] or "web app"
    doc = {"format": CODE_FORMAT, "name": safe, "files": files, "unread": unread, "skippedFolders": sorted(skipped_dirs), "lockFolders": locks, "binaries": binaries, **collector.result()}
    return {"flows": [{"filename": f"{safe} - web code.json", "content": doc}], "skipped": notes}


def read_project_zip(filename: str, data: bytes) -> dict:
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise ValueError("This is not a valid .zip file.")
    infos = [i for i in zf.infolist() if not i.is_dir()]
    if len(infos) > MAX_ENTRIES or sum(i.file_size for i in infos) > MAX_ZIP_BYTES:
        raise ValueError("The archive is too large. Leave node_modules and build output out of the .zip.")
    if any(i.flag_bits & 1 for i in infos):
        raise ValueError("This .zip is password protected, so its files cannot be read and nothing was scanned. Zip the source folder again without a password.")
    return _build(re.sub(r"(?i)\.zip$", "", filename),
                  [(i.filename.replace("\\", "/"), i.file_size, lambda i=i: zf.read(i)) for i in infos])


def read_project_folder(folder: pathlib.Path) -> dict:
    entries = []
    for p in folder.rglob("*"):
        rel = p.relative_to(folder)
        if any(_skipped(part) for part in rel.parts[:-1]):
            if len(rel.parts) == 2:                              # remember the folder name without listing its thousands of files
                entries.append((rel.as_posix(), 0, lambda: b""))
            continue
        if p.is_file() and not p.is_symlink():
            entries.append((rel.as_posix(), p.stat().st_size, p.read_bytes))
        if len(entries) > MAX_ENTRIES:
            raise ValueError("The folder has too many files.")
    return _build(folder.resolve().name, entries)


# ---- scanning code ----------------------------------------------------------------------------------------------------------
def _add_to(findings: list):
    def add(sev, rule, title, detail, where, jpath):
        findings.append({"severity": sev, "ruleId": rule, "title": title, "detail": detail, "location": where,
                         "jsonPath": [str(p) for p in jpath], "fix": scanner.FIXES.get(rule, []),
                         "alternative": scanner.ALTERNATIVES.get(rule), "example": scanner.EXAMPLES.get(rule)})
    return add


def _step(sid: str, name: str, typ: str, shown: dict) -> dict:
    return {"id": sid, "kind": "action", "name": name, "type": typ, "path": name, "depth": 0, "connector": None, "connection": None, "json": shown}


def _scan_file(path: str, f: dict, add, sid: str, jp: list, locks: list | None = None) -> None:
    low = path.lower()
    base = low.rsplit("/", 1)[-1]
    text = f.get("text") or ""
    label = f"'{path}'"
    if f.get("stateFile"):
        cloudconf.state_file(label, add, sid, jp)
        return
    if f.get("secretLines"):
        nums = f["secretLines"]
        add("High", "WEB-SEC-001", "Hard-coded secret in application code",
            f"{label} holds a literal credential (line{'s' if len(nums) > 1 else ''} {', '.join(map(str, nums[:5]))}). The value was removed before the file was saved.", sid, jp)
    if TEST_FILE.search(path) or re.search(r"\.min\.(js|css)$", low):
        return                          # tests and bundled library code are checked for secrets only
    if javacode.SPRING_CONFIG.search(path):
        javacode.check_config(label, text, add, sid, jp)
        return
    if apispec.is_description(path, text):
        apispec.check(label, path, text, add, sid, jp)
        return
    if containerconf.is_compose(path, text):
        containerconf.check(label, path, text, add, sid, jp)
        return
    if containerconf.is_dockerfile(path):
        commented = "\n".join("" if ln.lstrip().startswith("#") else ln for ln in text.split("\n"))
        supplychain.check_pipeline(label, commented, add, sid, jp)        # downloaded scripts run directly, outside code that can change
        containerconf.check(label, path, text, add, sid, jp)                # CIS Docker Benchmark section 4
        return
    if cloudconf.handles(path, text) and not supplychain.PIPELINE.search(path):
        cloudconf.check(label, path, text, add, sid, jp)
        return
    if base == "package.json":
        codesec.check_package(label, text, add, sid, jp)
        folder = path[:len(path) - len(base)]
        # Documents saved before lock files were recorded say nothing about them, so nothing is claimed.
        supplychain.check_package_json(label, text, locks is None or any(folder.startswith(d) for d in locks), add, sid, jp)
        return
    if supplychain.PIPELINE.search(path):
        commented = "\n".join("" if ln.lstrip().startswith("#") else ln for ln in text.split("\n"))
        supplychain.check_pipeline(label, commented, add, sid, jp)
        return
    if supplychain.PACKAGE_SETTINGS.search(path):
        supplychain.check_package_settings(label, "\n".join("" if ln.lstrip().startswith(("#", ";")) else ln for ln in text.split("\n")), add, sid, jp)
        return
    if supplychain.PROJECT_FILE.search(path):
        supplychain.check_project_file(label, re.sub(r"<!--.*?-->", lambda m: "\n" * m.group(0).count("\n"), text, flags=re.S), add, sid, jp)
        return
    if low.endswith((".html", ".htm", ".vue", ".svelte")):
        code = re.sub(r"<!--.*?-->", lambda m: "\n" * m.group(0).count("\n"), text, flags=re.S)
    elif base.startswith(".env") or base.endswith((".toml", ".py")):
        code = "\n".join("" if ln.lstrip().startswith("#") else ln for ln in text.split("\n"))
    else:
        code = _strip_comments(text)

    for name in sorted({m.group(1) for m in PUBLIC_VAR.finditer(code)}):
        if PUBLIC_BY_DESIGN.search(name):
            continue
        sev = "High" if PUBLIC_SECRET.search(name) else "Medium" if PUBLIC_MAYBE.search(name) else None
        if sev:
            add(sev, "WEB-ENV-001", "Secret-looking value exposed to the browser",
                f"{label} uses {name}. Values with this prefix are built into the code every visitor downloads. Judged by the name only.", sid, [*jp, name])
    hosts = _hosts(code)
    if hosts:
        add("Medium", "WEB-NET-001", "Unencrypted HTTP address", f"{label} uses http:// for: {_listed(hosts)}.", sid, jp)
    if base.startswith(".env"):
        debug = [m.start() for m in re.finditer(r"(?im)^[ \t]*(?:APP_DEBUG|DEBUG|FLASK_DEBUG|DJANGO_DEBUG)\s*=\s*[\"']?(?:true|1|on|yes)[\"']?\s*$", code)]
        if debug and not re.search(r"(?i)\.(example|sample|dist|template|local|dev|development|test|testing)$", base):
            add("Medium", "WEB-CODE-004", "Debug mode or unsafe framework setting",
                f"{label} turns debug mode on ({_lines(code, debug)}). Debug pages show code, settings and sometimes secrets.", sid, [*jp, "env-debug"])
        return
    if desktopscan.NATIVE.search(path) or low.endswith(".xaml") or desktopscan.PROJECT.search(path):
        return                          # read by the desktop check across the whole project
    if low.endswith(".sql"):
        codesec.check_sql_file(label, text, add, sid, jp)
        return
    weakdesign.check(label, path, code, add, sid, jp)                       # cookies, token expiry, errors, mass assignment, uploads
    if low.endswith(codesec.CSHARP):
        codesec.check(path, code, text, add, sid, jp)
        return
    if low.endswith(".py"):
        pycode.check(label, path, text, add, sid, jp)                      # Python syntax tree, with data followed inside each function
        return
    if phpcode.BLADE_FILE.search(path):
        phpcode.check_blade(label, text, add, sid, jp)
        return
    if phpcode.PHP_FILE.search(path):
        phpcode.check(label, path, text, add, sid, jp)                     # PHP: functions and top-level code, request data followed in each
        return
    if gocode.GO_FILE.search(path):
        gocode.check(label, path, _strip_comments(text), add, sid, jp)      # Go: functions split by braces, request data followed in each
        return
    if javacode.JAVA_FILE.search(path):
        javacode.check(label, path, _strip_comments(text), add, sid, jp)    # Java: methods split by braces, request data followed inside each
        return
    if low.endswith(".config") or (low.endswith(".json") and base.startswith("appsettings")):
        jscs.check_config(label, text, add, sid, jp)
        trusted = [m.start() for m in codesec.NET_TRUST_CERT.finditer(text)]
        if trusted:
            add("Medium", "WEB-NET-002", "TLS certificate checking disabled",
                f"{label} accepts any certificate from the database server ({_lines(text, trusted)}).", sid, jp)
        return
    if not low.endswith((".css", ".scss", ".less", ".json", ".toml")):
        codesec.check(path, code, text, add, sid, jp)

    checks = [(TLS_OFF, "WEB-NET-002", "High", "TLS certificate checking disabled", "turns off certificate checking")]
    if not low.endswith((".css", ".scss", ".less", ".json", ".toml")):
        checks += [(JS_EVAL, "WEB-JS-001", "Medium", "Code built from text", "runs text as code"),
                   (JS_HTML, "WEB-JS-002", "Medium", "Unescaped HTML inserted into the page", "inserts values as HTML, which allows cross-site scripting if they come from users or data"),
                   (JS_STORAGE, "WEB-JS-003", "Medium", "Secret kept in browser storage", "saves a token, password or key in browser storage"),
                   (JS_POSTMESSAGE, "WEB-JS-004", "Medium", "Message sent to any website", "posts a browser message to any origin ('*')"),
                   (JS_URL, "WEB-REACT-002", "Medium", "Link that runs script", "uses a javascript: address")]
    checks.append((CORS_ANY, "WEB-CORS-001", "Medium", "Any website allowed to call the server", "allows requests from every origin"))
    for rx, rule, sev, title, why in checks:
        hits = [m.start() for m in rx.finditer(code)]
        if hits:
            add(sev, rule, title, f"{label} {why} ({_lines(code, hits)}).", sid, jp)

    raw = [m.start() for m in REACT_HTML.finditer(code) if not SANITISED.search(code[m.start():m.start() + 200])]
    if raw:
        add("Medium", "WEB-REACT-001", "React renders raw HTML",
            f"{label} uses dangerouslySetInnerHTML with no sanitiser visible beside it ({_lines(code, raw)}).", sid, jp)
    server = USE_SERVER.search(code)
    if (ROUTE_FILE.search(path) and WRITES.search(code) or server) and not AUTH_WORDS.search(code):
        add("Medium", "WEB-NEXT-001", "Server code that may not check who is calling",
            f"{label} is {'a server action' if server else 'an API route that changes data'} with no sign-in or permission check visible in the file. "
            "The check may be elsewhere, such as in middleware; confirm it.", sid, jp)
    if re.match(r"next\.config\.", base):
        for rx, sev, why in NEXT_SETTINGS:
            hits = [m.start() for m in rx.finditer(code)]
            if hits:
                add(sev, "WEB-NEXT-002", "Next.js setting weakens protection", f"{label} {why} ({_lines(code, hits)}).", sid, [*jp, why])
    if low.endswith((".html", ".htm")):
        outside = []
        for tag in SCRIPT_TAG.findall(code):
            a = _tag_attrs(tag)
            if a.get("src", "").lower().startswith(("http://", "https://", "//")) and "integrity" not in a:
                outside.append(urlsplit(a["src"]).netloc or a["src"][:60])
        if outside:
            add("Low", "WEB-HTML-001", "Outside script without an integrity check",
                f"{label} loads scripts from {_listed(sorted(set(outside)))} without an integrity value.", sid, jp)


def _scan_code(filename: str, content: dict, add, approved: list | None = None) -> tuple[str, str, str, list, dict]:
    files = [f for f in content.get("files") or [] if isinstance(f, dict) and isinstance(f.get("text"), str)]
    if not files:
        raise ValueError("This web code document holds no files.")
    name = f"{content.get('name') or filename} ({'desktop' if desktopscan.is_desktop(files) else 'web'} code)"
    steps = [_step("flow:config", name, "Metadata", {"files": len(files)})]
    names = {str(f.get("path", "")).rsplit("/", 1)[-1].lower() for f in files}
    for i, f in enumerate(files):
        path = str(f.get("path", f"file {i + 1}"))
        sid = f"file:{path}"
        lines = f["text"].split("\n")
        steps.append(_step(sid, path, "Source file", {"path": path, "lines": [ln[:400] for ln in lines[:300]],
                                                      **({"note": f"first 300 of {len(lines)} lines shown"} if len(lines) > 300 else {})}))
        _scan_file(path, f, add, sid, ["files", path], content.get("lockFolders"))
    templates = [str(f.get("path", "")) for f in files if cloudconf.is_template(str(f.get("path", "")), f["text"])]
    if templates:
        add("Medium", "WEB-COV-001", "Part of the application was not scanned",
            f"{len(templates)} Helm template file(s) were not checked: {_listed(templates, 4)}. Helm fills these in before use, so their settings cannot be judged here. "
            "Run 'helm template' and scan the result.", "flow", ["templates"])
    cloudconf.project_checks(files, add)                 # network policies across every Kubernetes file
    weakdesign.project(files, add)                       # a sign-in route but no limit on attempts anywhere
    unread = [u for u in content.get("unread") or [] if isinstance(u, dict)]
    if unread:
        add("Medium", "WEB-COV-001", "Part of the application was not scanned",
            f"{len(unread)} file(s) were not read: {_listed([str(u.get('path')) for u in unread])}.", "flow", ["unread"])
    libraries = _check_libraries(content, add, steps)
    desktop = desktopscan.is_desktop(files)
    built = [str(b) for b in content.get("binaries") or []]
    talks = desktopscan.check(files, built, add, _strip_comments, approved) if desktop else {}
    framework = "Next.js" if any(n.startswith("next.config.") for n in names) else None
    if any(n.endswith(codesec.CSHARP) for n in names):
        framework = f"{framework} and .NET" if framework else ".NET"
    for f in files:
        if str(f.get("path", "")).lower().endswith("package.json"):
            if re.search(r'"next"\s*:', f["text"]):
                framework = "Next.js"
            elif re.search(r'"react"\s*:', f["text"]) and not framework:
                framework = "React"
    services = sorted({h for f in files if not TEST_FILE.search(str(f.get("path", ""))) for h in OUTSIDE_HOST.findall(f["text"])
                       if not any(h.lower() == x or h.lower().endswith("." + x) for x in NAME_ONLY_HOSTS)})
    md = {"Outside addresses named in the files": _listed(services, 20) or None, "Files scanned": len(files), "Files not read": len(unread) or None, "Framework seen": framework,
          "Folders left out": ", ".join(content.get("skippedFolders") or []) or None, "Library vulnerabilities": libraries, **talks}
    return name, "Web application", "Desktop application source" if desktop else "Source code", steps, md


def _check_libraries(content: dict, add, steps: list) -> str:
    """Looks the project's packages up only when the person chose it for this application. Returns the line for the scan details."""
    scripts = [str(x) for x in content.get("installScripts") or []]
    if scripts:
        add("Low", "WEB-DEP-005", "Packages run their own scripts when installed",
            f"{len(scripts)} npm package(s) run install scripts: {_listed(scripts, 6)}. A taken-over package can use that step to run code on the "
            "build machine.", "flow", ["libraries", "install-scripts"])
    if content.get("libraryLookup") is not True:
        return "Not checked (no online lookup)"
    packages = content.get("packages") if isinstance(content.get("packages"), list) else []
    problems = [str(x) for x in content.get("packageProblems") or []]

    def incomplete(why: str, severity: str = "High") -> None:
        add(severity, "WEB-LIB-002", "Libraries were not fully checked", why, "flow", ["libraries", why[:40] if severity == "Medium" else "failed"])

    if not packages:
        incomplete("The library check was chosen, but no exact versions of public packages were found. Include the lock file "
                   "(such as package-lock.json, poetry.lock, go.mod, pom.xml or Gemfile.lock) or the .NET project file, and add the code again."
                   + (f" {_listed(problems)}." if problems else ""))
        return "Not checked: no exact package versions found"
    try:
        got = vulnlib.lookup(packages)
    except vulnlib.LookupError_ as e:
        incomplete(f"The library check was chosen but did not finish: {e}. Do not treat the libraries as passed.")
        return "Not checked: the lookup did not finish"
    if not got["sent"]:
        incomplete("The library check was chosen, but every package was held back as private, so nothing was looked up.")
        return "Not checked: every package was held back as private"
    patches = {k: sum(1 for f in got["findings"] if f["patch"]["status"] == k) for k in ("available", "partial", "none", "remove")}
    steps.append(_step("libraries", "Libraries", "Libraries", {"lookedUp": got["sent"], "withKnownIssues": len(got["findings"]),
                                                               "patchAvailable": patches["available"],
                                                               "noPatchYet": patches["partial"] + patches["none"]}))
    for f in got["findings"]:
        shown = []
        for i in f["issues"][:4]:
            shown.append(i["id"] + (f" ({i['summary']})" if i["summary"] else "") + (f", fixed in {_listed(i['fixed'], 3)}" if i["fixed"] else ""))
        more = f" and {len(f['issues']) - 4} more" if len(f["issues"]) > 4 else ""
        note = (" OSV.dev reports this package as malicious: treat it as a possible incident." if f["malicious"] else "")
        note += f" {f['unrated']} of these have no severity rating here." if f["unrated"] else ""
        first = (f"FIX FIRST: attackers are already using {_listed(f['exploited'], 4)} (CISA Known Exploited Vulnerabilities list). "
                 if f["exploited"] else "")
        if f.get("epss") is not None:
            note += f" EPSS: {f['epss'] * 100:.0f}% chance of exploitation in the next 30 days (FIRST)."
        add(f["severity"], "WEB-LIB-001", "Library flaw that attackers are already using" if first else "Library with a known vulnerability",
            f"{first}{f['name']} {f['version']} ({f['system']}): {'; '.join(shown)}{more}.{note} {_patch_text(f)}", "libraries",
            ["libraries", f["system"], f["name"], f["version"]])
    titles = {"WEB-LIB-003": ("Library deprecated or no longer maintained", "Replace these, or plan who will fix them, because no fixes may come"),
              "WEB-LIB-004": ("Old library version", "Newer versions exist; old versions miss fixes that were never given a CVE"),
              "WEB-LIB-005": ("Library licence to review", "Check that each licence allows your use; strong copyleft can require you to publish your code"),
              "WEB-LIB-006": ("Immature or low-quality library", "Weak security practices or an unfinished version make hidden flaws more likely"),
              "WEB-LIB-007": ("Possible name confusion", "Check the name: a typo or a look-alike can install an attacker's package, and a private "
                                                          "name that is free in the public registry can be taken (dependency confusion)")}
    for rule, by_severity in sorted((got.get("health") or {}).items()):
        for severity in ("High", "Medium", "Low"):
            names = by_severity.get(severity) or []
            if names:
                add(severity, rule, titles[rule][0], f"{len(names)} package(s): {_listed(names, 8)}. {titles[rule][1]}.", "libraries",
                    ["libraries", rule, severity.lower()])
    for why in got.get("healthProblems") or []:
        incomplete(f"Licences, maintenance and exploit likelihood were not fully checked ({why}). Known vulnerabilities were still checked.", "Medium")
    private = (content.get("privatePackages") or 0) + got["heldBack"]
    if problems:
        incomplete(f"Some package information was not read: {_listed(problems)}.", "Medium")
    used = sum(1 for f in got["findings"] if f["exploited"])
    listed = ""
    if got["findings"]:
        if got["exploitedList"] == "checked":
            listed = f"; {used} with a flaw on CISA's known-exploited list"
            if got["unmatched"]:
                listed += f" ({got['unmatched']} problem(s) had no details, so could not be compared)"
        elif got["exploitedList"] == "off":
            listed = "; CISA's known-exploited list is turned off on this server"
        else:
            listed = "; CISA's known-exploited list was NOT checked"
            incomplete(f"The problems found could not be compared with CISA's known-exploited list: {got['exploitedList']}. "
                       "A finding with no 'attackers are already using' mark may still be one.", "Medium")
    return (f"{got['sent']} package version(s) looked up in OSV.dev on {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}; "
            f"{len(got['findings'])} with known issues{listed}"
            + (f"; patch available for {patches['available']}, no full patch yet for {patches['partial'] + patches['none']}" if got["findings"] else "")
            + (f"; {patches['remove']} to remove as malicious" if patches["remove"] else "")
            + (f"; {private} private package(s) not sent" if private else ""))


def _patch_text(f: dict) -> str:
    """Patch-available advice for one library: the single version that fixes every listed flaw."""
    p = f["patch"]
    if p["status"] == "remove":
        return "NO PATCH: remove this package; a malicious package is not fixed by updating."
    if p["status"] == "none":
        return "NO PATCH YET: no fixed version is listed. Limit or replace the package, and check again later."
    size = ("a small update within the same major version, usually safe" if p["kind"] == "update"
            else "a major upgrade, which may change how the library behaves: test before release")
    if p["status"] == "partial":
        return (f"PARTIAL PATCH: updating to {p['upgradeTo']} ({size}) fixes the others, but {_listed(p['unfixed'], 3)} "
                "has no fix yet.")
    return f"PATCH AVAILABLE: update to {p['upgradeTo']} or later ({size}). That one version fixes every flaw listed here."


# ---- checking a running site ------------------------------------------------------------------------------------------------
def check_target(content: dict) -> tuple[str, str, str]:
    """(address, environment, phase) of a web-site document, or ValueError."""
    url = str(content.get("url") or "")
    webfetch.parse(url)
    env, phase = content.get("environment") or "Production", content.get("phase") or "Routine check"
    if env not in ENVIRONMENTS or phase not in PHASES:
        raise ValueError(f"The environment must be one of {', '.join(ENVIRONMENTS)} and the timing one of {', '.join(PHASES)}.")
    if content.get("authorized") is not True:
        raise ValueError("Confirm that you own this site or have permission to test it before it can be scanned.")
    return url, env, phase


def _cookie(raw: str) -> tuple[str, set[str]]:
    first, *rest = raw.split(";")
    return first.split("=", 1)[0].strip(), {p.split("=", 1)[0].strip().lower() for p in rest}


def _scan_site(content: dict, add) -> tuple[str, str, str, list, dict]:
    url, env, phase = check_target(content)
    dev = env == "Development"
    session = webfetch.Session()
    page, visited, offsite = session.follow(url)
    final = page["url"]
    address = webfetch.shown(final)
    host = urlsplit(final).netloc
    secure = final.lower().startswith("https://")
    name = f"{urlsplit(url).netloc} ({env} site)"
    config = {"address": webfetch.shown(url), "environment": env, "timing": phase}
    steps = [_step("flow:config", name, "Metadata", config)]
    headers = {k: webfetch.header(page, k) for k in (
        "content-type", "strict-transport-security", "content-security-policy", "content-security-policy-report-only", "x-frame-options",
        "x-content-type-options", "referrer-policy", "permissions-policy", "server", "x-powered-by", "access-control-allow-origin")}
    steps.append(_step("site:page", "Main page", "Page", {"address": address, "status": page["status"], "redirects": len(visited) - 1,
                                                         "securityHeaders": {k: v[:300] for k, v in headers.items() if v},
                                                         **({"redirectsOffSite": offsite} if offsite else {})}))
    gaps: list[str] = []
    if page["status"] >= 400:
        raise ValueError(f"The site answered with error {page['status']}, so it could not be checked.")
    if offsite:
        raise ValueError(f"The address redirects to a different site ({offsite}). Scan that address if you may test it.")

    def at(sev, rule, title, detail, sid="site:page", key=""):
        add(sev, rule, title, detail, sid, ["site", key or rule])

    # transport
    if not secure:
        at("Low" if dev and page["private"] else "High", "WEB-SITE-001", "Site is served without encryption", f"{address} is served over http://.")
    elif urlsplit(final).port in (None, 443):
        try:
            plain = session.get(f"http://{urlsplit(final).hostname}/")
            location = webfetch.header(plain, "location")
            if not (plain["status"] in (301, 302, 303, 307, 308) and location.lower().startswith("https://")) and plain["status"] < 400:
                at("Medium", "WEB-SITE-002", "HTTP is not redirected to HTTPS", f"http://{urlsplit(final).hostname}/ answers without sending visitors to https://.")
        except webfetch.FetchError:
            pass                                       # nothing is listening on port 80, which is fine
    if session.certificate_problem:
        at("High", "WEB-SITE-003", "TLS certificate is not trusted", f"The certificate for {host} failed checking: {session.certificate_problem}.")
    elif session.certificate and session.certificate.get("notAfter"):
        import ssl
        days = int((ssl.cert_time_to_seconds(session.certificate["notAfter"]) - datetime.now(timezone.utc).timestamp()) // 86400)
        config["certificateDaysLeft"] = days
        if days < 21:          # automatic renewal usually happens around 30 days before the end
            at("Medium", "WEB-SITE-004", "TLS certificate expires soon", f"The certificate for {host} expires in {days} day(s).")

    # security headers
    if secure and not headers["strict-transport-security"]:
        at("Low" if dev else "Medium", "WEB-SITE-005", "HSTS is not set", "The Strict-Transport-Security header is missing.")
    csp = headers["content-security-policy"]
    if not csp:
        at("Medium", "WEB-SITE-006", "No Content Security Policy",
           "The Content-Security-Policy header is missing" + (" (a report-only policy does not block anything)." if headers["content-security-policy-report-only"] else "."))
    else:
        directives = {p.split()[0].lower(): p.split()[1:] for p in csp.split(";") if p.split()}
        script = directives.get("script-src", directives.get("default-src"))
        weak = [] if script is None else [x for x in ("'unsafe-inline'", "'unsafe-eval'", "*") if x in script]
        if "'unsafe-inline'" in weak and any(s.startswith(("'nonce-", "'sha")) for s in script):
            weak.remove("'unsafe-inline'")
        if script is None or weak:
            at("Low", "WEB-SITE-007", "Content Security Policy allows risky scripts",
               "The policy does not restrict scripts." if script is None else f"The script rule includes {', '.join(weak)}.")
    if not headers["x-frame-options"] and "frame-ancestors" not in csp:
        at("Medium", "WEB-SITE-008", "Other sites can put this page in a frame", "Neither frame-ancestors nor X-Frame-Options is set.")
    if "nosniff" not in headers["x-content-type-options"].lower():
        at("Low", "WEB-SITE-009", "Content type sniffing is not blocked", "X-Content-Type-Options: nosniff is missing.")
    if not headers["referrer-policy"]:
        at("Low", "WEB-SITE-010", "No referrer policy", "The Referrer-Policy header is missing.")
    versioned = [f"{k}: {headers[k]}"[:100] for k in ("server", "x-powered-by") if headers[k] and (k == "x-powered-by" or re.search(r"\d", headers[k]))]
    if versioned:
        at("Low", "WEB-SITE-011", "Server software is disclosed", "; ".join(versioned) + ".")

    # cookies: names and settings only, never values
    cookies = [_cookie(v) for k, v in page["headers"] if k == "set-cookie"]
    for cname, flags in cookies:
        sensitive = bool(SESSION_COOKIE.search(cname))
        missing = [label for flag, label in (("secure", "Secure"), ("httponly", "HttpOnly"), ("samesite", "SameSite"))
                   if flag not in flags and not (flag == "secure" and not secure) and not (flag == "httponly" and not sensitive)]
        if missing:
            at("Medium" if sensitive else "Low", "WEB-SITE-012", "Cookie is missing protection settings",
               f"Cookie '{cname}' is missing: {', '.join(missing)}.", "site:cookies", cname)
    if cookies:
        steps.append(_step("site:cookies", "Cookies", "Cookies", {"cookies": [{"name": n, "settings": sorted(f)} for n, f in cookies]}))

    # cross-origin access: a harmless request that says it comes from another website
    probe = "https://falconscan-origin-check.invalid"
    try:
        r = session.get(final, {"Origin": probe})
        allow, creds = webfetch.header(r, "access-control-allow-origin"), webfetch.header(r, "access-control-allow-credentials").lower()
        if allow == probe and creds == "true":
            at("High", "WEB-SITE-013", "Any website can read signed-in responses", "The server accepts any origin and also allows credentials.")
        elif allow in (probe, "*"):
            at("Low", "WEB-SITE-013", "Any website can read responses", "The server allows requests from any origin. Confirm the content is meant to be public.")
    except webfetch.FetchError as e:
        gaps.append(f"cross-origin check ({e})")

    # the page and its own scripts
    html = page["body"]
    if secure:
        insecure = sorted({urlsplit(u).netloc for u in INSECURE_LOAD.findall(html)} - {""})
        insecure = [h for h in insecure if not any(h == x or h.endswith("." + x) for x in NAME_ONLY_HOSTS)]
        if insecure:
            at("Medium", "WEB-SITE-014", "Page loads content without encryption", f"The page loads content over http:// from: {_listed(insecure)}.")
    for attrs, inner in PASSWORD_FORM.findall(html):
        if re.search(r"""type\s*=\s*["']?password""", inner, re.I):
            a = _tag_attrs(f"<form{attrs}>")
            action = urljoin(final, a.get("action") or "")
            if action.lower().startswith("http://") or a.get("method", "get").lower() == "get" and a.get("method"):
                at("High", "WEB-SITE-015", "Password form sends data unsafely",
                   "A form with a password field " + ("posts to an http:// address." if action.lower().startswith("http://") else "sends it in the address (GET)."))
    own, outside = [], []
    for tag in SCRIPT_TAG.findall(html):
        a = _tag_attrs(tag)
        if not a.get("src"):
            continue
        full = urljoin(final, a["src"])
        if webfetch.same_site(final, full):
            own.append(full)
        elif "integrity" not in a:
            outside.append(urlsplit(full).netloc)
    if outside:
        at("Low", "WEB-HTML-001", "Outside script without an integrity check",
           f"The page loads scripts from {_listed(sorted(set(filter(None, outside))))} without an integrity value.")
    if not dev and DEV_SERVER.search(html):
        at("Medium", "WEB-SITE-016", "Development build is being served", f"The page uses development server tools in the {env} environment.")

    def secrets_in(text: str) -> bool:
        return bool(_find_secrets("page.js", text))

    if secrets_in(html):
        at("High", "WEB-SITE-017", "Secret sent to the browser", "The main page contains what looks like a literal credential. The value is not stored.")
    own = list(dict.fromkeys(own))
    if len(own) > MAX_SCRIPTS:
        gaps.append(f"{len(own) - MAX_SCRIPTS} of {len(own)} scripts")
    for n, src in enumerate(own[:MAX_SCRIPTS]):
        sid, path = f"site:script:{n}", urlsplit(src).path
        try:
            js = session.get(src)
        except webfetch.FetchError as e:
            gaps.append(f"script {path} ({e})")
            continue
        if js["status"] != 200:
            continue
        steps.append(_step(sid, path[-90:], "Script", {"path": path, "bytes": len(js["body"]), **({"note": "only the first part was read"} if js["truncated"] else {})}))
        if js["truncated"]:
            gaps.append(f"part of {path}")
        if secrets_in(js["body"]):
            at("High", "WEB-SITE-017", "Secret sent to the browser", f"The script {path} contains what looks like a literal credential. The value is not stored.", sid, path)
        found = SOURCE_MAP.search(js["body"][-2000:])
        reference = found.group(1) if found else webfetch.header(js, "sourcemap")
        if reference and not reference.startswith("data:"):
            target = urljoin(src, reference)
            if webfetch.same_site(src, target):
                try:
                    m = session.get(target)
                    if m["status"] == 200 and re.search(r'"sources"\s*:', m["body"]) and re.search(r'"mappings"|"version"', m["body"]):
                        at("Low" if dev else "Medium", "WEB-SITE-018", "Source maps are public", f"The source map for {path} can be downloaded, showing the original code.", sid, path)
                except webfetch.FetchError:
                    pass

    # two files that should never be public. Only their shape is checked; nothing from them is kept.
    for path, looks, what in (("/.env", lambda b: bool(re.search(r"(?m)^\s*(export\s+)?[A-Z][A-Z0-9_]{2,}\s*=", b)) and "<" not in b[:200], "environment file with settings and possibly secrets"),
                              ("/.git/HEAD", lambda b: b.startswith("ref: refs/"), "Git folder, which can expose the source code and its history")):
        try:
            r = session.get(urljoin(final, path))
            if r["status"] == 200 and "text/html" not in webfetch.header(r, "content-type") and looks(r["body"]):
                at("High", "WEB-SITE-019", "Private file is public", f"{path} can be downloaded: it is an {what}.", key=path)
        except webfetch.FetchError as e:
            gaps.append(f"{path} ({e})")

    if gaps:
        add("Medium", "WEB-COV-001", "Part of the application was not scanned", f"Not checked: {_listed(gaps)}.", "flow", ["gaps"])
    md = {"Address": webfetch.shown(url), "Environment": env, "Scan timing": phase,
          "Checked at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"), "Requests made": session.count,
          "How it was checked": "Read-only: no sign-in, no forms, no attack input"}
    return name, "Web application", f"Live site ({env})", steps, md


def scan_web(filename: str, content: dict, policy: dict | None = None) -> dict:
    kind = kind_of(content)
    if kind is None:
        raise ValueError("Not a web application document.")
    base = filename.rsplit(".", 1)[0]
    findings: list[dict] = []
    add = _add_to(findings)
    if kind == CODE_FORMAT:
        name, platform, typ, steps, md = _scan_code(base, content, add, (policy or {}).get("approved"))
    else:
        name, platform, typ, steps, md = _scan_site(content, add)
    steps[0]["kind"] = "flow"
    # Every finding needs a step to show beside; any without one is shown with the whole document.
    ids = {s["id"] for s in steps}
    for f in findings:
        if f["location"] != "flow" and f["location"] not in ids:
            f["location"] = "flow"
    return _finish(base, name, platform, typ, steps, md, findings, policy)


# ---- guidance ---------------------------------------------------------------------------------------------------------------
_HEADERS_FIX = ["Add the header on the web server, CDN or framework (in Next.js: headers() in next.config; in Vite hosting: the host's header settings)."]
FIXES = {
    "WEB-SEC-001": ["Remove the value from the code and read it on the server from a secret store or a server-only environment variable.",
                    "Treat the value as exposed: change it, and remove it from version control history and old builds."],
    "WEB-ENV-001": ["Rename the variable without the public prefix and use it only in server code.",
                    "If the browser really needs a key, use one made for public use, restricted by site address and permissions.",
                    "If a secret has already been built and published, change it."],
    "WEB-NET-001": ["Change the address to https:// and confirm the service supports it."],
    "WEB-NET-002": ["Remove the setting. Fix the certificate, or add your own certificate authority, instead of turning checking off."],
    "WEB-JS-001": ["Replace eval, new Function and string timers with ordinary functions; use JSON.parse for data."],
    "WEB-JS-002": ["Use textContent or the framework's normal rendering for anything from users or data.",
                   "If HTML is required, clean it with a maintained sanitiser such as DOMPurify first."],
    "WEB-JS-003": ["Keep sign-in tokens in Secure, HttpOnly, SameSite cookies set by the server, not in browser storage."],
    "WEB-JS-004": ["Name the exact origin that should receive the message, and check event.origin where messages are received."],
    "WEB-REACT-001": ["Render the content as text or components.", "If HTML is required, sanitise it with a maintained library directly where it is rendered."],
    "WEB-REACT-002": ["Use an event handler for actions, and allow only http, https and mailto in links built from data."],
    "WEB-NEXT-001": ["Check the signed-in user and their permission inside the route or action, or confirm that middleware covers it.",
                     "For webhooks, verify the sender's signature."],
    "WEB-NEXT-002": ["Remove the setting, or narrow it to exactly what is needed (for images, list the hosts you trust)."],
    "WEB-LIB-001": ["Follow the PATCH AVAILABLE line: update to that one version, then test the application. A major upgrade needs more testing.",
                    "If there is no fixed version, read the advisory, decide whether your use is affected, and consider replacing the package.",
                    "For a malicious package: remove it, find out how it arrived, and change any secrets it could reach."],
    "WEB-LIB-002": ["Fix the reason given and scan again. Until then, check the libraries with another tool."],
    "WEB-LIB-003": ["Move to the replacement the owner names, or to a maintained alternative.", "If you must keep it, record who will patch it."],
    "WEB-LIB-004": ["Update to a supported version and test. Plan regular updates, for example with an automated update service."],
    "WEB-LIB-005": ["Check each licence with your legal or open source office. Replace packages whose licence does not fit your use.",
                    "For packages with no recognised licence, find the licence in the source repository before relying on them."],
    "WEB-LIB-006": ["Prefer well-maintained alternatives, and avoid pre-release versions in production."],
    "WEB-LIB-007": ["Check the spelling against the package you meant. For private packages, use a scope or prefix your registry owns, "
                    "and configure the registry so private names never fall back to the public one."],
    "WEB-DEP-005": ["Install with scripts off (npm ci --ignore-scripts) and allow scripts only for packages that need them."],
    "WEB-CORS-001": ["List the exact websites that may call the server, and never combine a wildcard with credentials."],
    "WEB-HTML-001": ["Host the script yourself, or add integrity and crossorigin attributes for a fixed version."],
    "WEB-COV-001": ["Check the listed parts another way, or reduce their size and scan again. Do not treat them as passed."],
    "WEB-SITE-001": ["Serve the site only over HTTPS with a valid certificate."],
    "WEB-SITE-002": ["Redirect every http:// request to https://."],
    "WEB-SITE-003": ["Install a certificate from a trusted authority that matches the site's name, with its full chain."],
    "WEB-SITE-004": ["Renew the certificate and set up automatic renewal."],
    "WEB-SITE-005": ["Send Strict-Transport-Security, for example max-age=31536000, once every part of the site works over HTTPS."] + _HEADERS_FIX,
    "WEB-SITE-006": ["Add a Content Security Policy. Try it in report-only mode first, then enforce it."] + _HEADERS_FIX,
    "WEB-SITE-007": ["Replace 'unsafe-inline' and 'unsafe-eval' with nonces or hashes, and list the script sources instead of *."],
    "WEB-SITE-008": ["Set frame-ancestors 'none' (or your own sites) in the Content Security Policy."] + _HEADERS_FIX,
    "WEB-SITE-009": ["Send X-Content-Type-Options: nosniff."] + _HEADERS_FIX,
    "WEB-SITE-010": ["Send Referrer-Policy: strict-origin-when-cross-origin or stricter."] + _HEADERS_FIX,
    "WEB-SITE-011": ["Remove the version from the Server header and turn off X-Powered-By (in Next.js: poweredByHeader: false)."],
    "WEB-SITE-012": ["Set Secure, HttpOnly and SameSite on sign-in cookies."],
    "WEB-SITE-013": ["Allow only the exact origins you trust. Never echo the caller's origin together with credentials."],
    "WEB-SITE-014": ["Load every script, style, frame and image over https://."],
    "WEB-SITE-015": ["Send the form with POST to an https:// address."],
    "WEB-SITE-016": ["Deploy a production build and make sure the development server is not used."],
    "WEB-SITE-017": ["Remove the secret from anything sent to the browser and do the call on the server.", "Change the exposed value."],
    "WEB-SITE-018": ["Turn off public source maps in the production build, or upload them only to your error monitoring service."],
    "WEB-SITE-019": ["Block access to the file or folder now and remove it from the published site.", "Change any secret it held."],
}
FIXES.update(codesec.FIXES)
FIXES.update(supplychain.FIXES)
FIXES.update(apispec.FIXES)
FIXES.update(containerconf.FIXES)
FIXES.update(weakdesign.FIXES)
FIXES.update(desktopscan.FIXES)
FIXES.update({
    "WEB-CODE-001": ["Never load pickle, marshal or full YAML from data you did not create. Use JSON, or yaml.safe_load."],
    "WEB-CODE-003": ["Take only a file name (secure_filename or basename), join it to a fixed folder, and check the result stays inside it.",
                     "In Flask use send_from_directory."],
    "WEB-CODE-004": ["Turn debug off in production (DEBUG = False, app.run without debug), list the real host names, and set secure cookies."],
    "WEB-CODE-005": ["Store passwords with a password hash: bcrypt, scrypt, Argon2 or PBKDF2 (for example werkzeug's generate_password_hash).",
                     "Use AES-GCM or ChaCha20-Poly1305 instead of DES, RC4 or ECB mode."],
    "WEB-CODE-006": ["Use the secrets module (secrets.token_urlsafe, secrets.choice) for tokens, codes and passwords."],
    "WEB-CODE-007": ["Redirect only to your own paths, or check the address against a list of allowed hosts first."],
    "WEB-CODE-008": ["Remove the secret from the log message, or log only that it was present."],
    "WEB-CODE-009": ["Keep CSRF protection on. For a webhook, check the sender's signature instead of turning CSRF off for the whole view."],
    "WEB-CODE-010": ["Parse XML with defusedxml, or turn off external entities and network access in the parser."],
    "WEB-CODE-011": ["Pass the command as a list without shell=True, and check each value against what is allowed."],
})
FIXES.update(cloudconf.FIXES)
scanner.FIXES.update(FIXES)
scanner.EXAMPLES.update(apispec.EXAMPLES)
scanner.EXAMPLES.update(containerconf.EXAMPLES)
scanner.EXAMPLES.update(cloudconf.EXAMPLES)
scanner.ALTERNATIVES.update({k: {"title": t, "steps": [s]} for k, (t, s) in {**apispec.ALTERNATIVES, **cloudconf.ALTERNATIVES, **containerconf.ALTERNATIVES}.items()})
scanner.ALTERNATIVES.update({k: {"title": t, "steps": [s]} for k, (t, s) in {
    "WEB-CODE-001": ("Signed data only", "If objects must be stored, sign them and check the signature before loading."),
    "WEB-CODE-003": ("Object storage IDs", "Store files under generated IDs and look the ID up, so callers never name a path."),
    "WEB-CODE-004": ("Settings per environment", "Load settings from the environment so production can never start in debug mode."),
    "WEB-CODE-005": ("Managed identity service", "Let an identity provider store and check passwords."),
    "WEB-CODE-006": ("Framework tokens", "Use the framework's own token and session features."),
    "WEB-CODE-007": ("Named destinations", "Accept a name for the destination and map it to a fixed address."),
    "WEB-CODE-008": ("Log filter", "Add a logging filter that masks known secret fields everywhere."),
    "WEB-CODE-009": ("SameSite cookies", "Use SameSite=Lax or Strict session cookies as an extra layer."),
    "WEB-CODE-010": ("Use JSON", "Accept JSON instead of XML where you can."),
    "WEB-CODE-011": ("Library instead of a command", "Use a Python library for the task instead of calling a program."),
    **weakdesign.ALTERNATIVES,
}.items()})
scanner.EXAMPLES.update(codesec.EXAMPLES)
scanner.EXAMPLES.update(supplychain.EXAMPLES)
scanner.EXAMPLES.update({
    "WEB-REACT-001": {"before": "<div dangerouslySetInnerHTML={{ __html: comment }} />", "after": "<div>{comment}</div>"},
    "WEB-ENV-001": {"before": "NEXT_PUBLIC_API_SECRET=...", "after": "API_SECRET=...   # read only in server code"},
    "WEB-JS-002": {"before": "element.innerHTML = userText;", "after": "element.textContent = userText;"},
})
_ALT = {
    "WEB-SEC-001": ("Let the server make the call", "Add a server route that holds the credential, checks the user and calls the service."),
    "WEB-ENV-001": ("Proxy the request", "Call your own server route, which adds the secret before calling the outside service."),
    "WEB-NET-001": ("Use a private connection", "Reach the service through a gateway or private endpoint that provides TLS."),
    "WEB-NET-002": ("Trust your own certificate authority", "Supply the authority's certificate to the client, for example with NODE_EXTRA_CA_CERTS."),
    "WEB-JS-001": ("Look up allowed actions", "Map allowed names to functions instead of building code from text."),
    "WEB-JS-002": ("Build elements one by one", "Create elements with the DOM API and set their text."),
    "WEB-JS-003": ("Keep the token on the server", "Hold the token in a server session and give the browser only a session cookie."),
    "WEB-JS-004": ("Use a direct channel", "Use a MessageChannel handed to the one frame that needs it."),
    "WEB-REACT-001": ("Render a limited format", "Render Markdown or your own structure with components that never take raw HTML."),
    "WEB-REACT-002": ("Use a button", "Replace the link with a button and an onClick handler."),
    "WEB-NEXT-001": ("Check in one place", "Protect the whole path in middleware and test that it covers every route."),
    "WEB-NEXT-002": ("Handle it another way", "Meet the need without the setting, such as converting uploaded SVG files to PNG."),
    "WEB-LIB-001": ("Remove the need", "Replace the package with built-in features or a maintained alternative."),
    "WEB-LIB-002": ("Check in the pipeline", "Run your package manager's audit command or a dependency scanner in the build."),
    "WEB-LIB-003": ("Fork and own it", "If no replacement exists, fork the package and take on its maintenance."),
    "WEB-LIB-004": ("Automated updates", "Let a bot open update pull requests each week, with tests to catch breakage."),
    "WEB-LIB-005": ("Licence policy in the pipeline", "Block disallowed licences automatically in the build."),
    "WEB-LIB-006": ("Approved package list", "Keep a list of reviewed packages that teams may use."),
    "WEB-LIB-007": ("Private registry proxy", "Install everything through one registry that serves private names first and blocks look-alikes."),
    "WEB-DEP-005": ("Approved scripts list", "Use a package manager setting that runs install scripts only for listed packages."),
    "WEB-CORS-001": ("Avoid cross-origin calls", "Serve the page and its API from one origin."),
    "WEB-HTML-001": ("Bundle the library", "Install it as a project dependency and ship it with your own files."),
    "WEB-COV-001": ("Scan it separately", "Zip the missed part on its own and scan it."),
    "WEB-SITE-001": ("Use a managed front end", "Put the site behind a hosting service or proxy that provides HTTPS."),
    "WEB-SITE-002": ("Close port 80", "Stop answering unencrypted requests, and rely on HSTS for returning visitors."),
    "WEB-SITE-003": ("Use automatic certificates", "Let the host or an ACME client issue and renew the certificate."),
    "WEB-SITE-004": ("Monitor expiry", "Alert the owner well before the date."),
    "WEB-SITE-005": ("Set it at the edge", "Turn HSTS on at the CDN or load balancer."),
    "WEB-SITE-006": ("Start with a narrow policy", "Begin with object-src 'none'; base-uri 'self'; frame-ancestors 'none' and tighten scripts next."),
    "WEB-SITE-007": ("Use strict-dynamic", "Allow scripts by nonce and let those load what they need."),
    "WEB-SITE-008": ("Set it at the edge", "Add the header at the CDN or load balancer."),
    "WEB-SITE-009": ("Set it at the edge", "Add the header at the CDN or load balancer."),
    "WEB-SITE-010": ("Set it in the page", "Use a referrer meta tag where headers cannot be changed."),
    "WEB-SITE-011": ("Rewrite headers at the proxy", "Remove them at the reverse proxy."),
    "WEB-SITE-012": ("Use host-only cookie names", "Name sign-in cookies with the __Host- prefix, which requires safe settings."),
    "WEB-SITE-013": ("Serve one origin", "Put the API behind the same origin as the page."),
    "WEB-SITE-014": ("Upgrade automatically", "Add upgrade-insecure-requests to the Content Security Policy while fixing the links."),
    "WEB-SITE-015": ("Use a sign-in service", "Redirect to an established identity provider."),
    "WEB-SITE-016": ("Protect it", "If it is really a development site, label it Development and limit who can reach it."),
    "WEB-SITE-017": ("Use short-lived tokens", "Issue a limited, short-lived token to a signed-in user from the server."),
    "WEB-SITE-018": ("Limit access", "Serve source maps only to your own network or monitoring service."),
    "WEB-SITE-019": ("Publish only built files", "Deploy a build output folder, never the project folder."),
    **codesec.ALTERNATIVES,
    **supplychain.ALTERNATIVES,
    **desktopscan.ALTERNATIVES,
}
scanner.ALTERNATIVES.update({k: {"title": t, "steps": [s]} for k, (t, s) in _ALT.items()})
