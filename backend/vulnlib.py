"""Libraries with known vulnerabilities, looked up in the OSV.dev database (https://osv.dev).

Two separate steps:
  * collect(): reads exact package versions from lock files and project files (npm, .NET, and through pkgfiles.py Python, Java,
    Go, Ruby, PHP and Rust) while the project is being read. Nothing leaves the computer.
  * lookup(): runs only for a scan where the person chose it. It sends package names, versions and the package system (npm or
    NuGet, PyPI, Maven and so on) to api.osv.dev, and asks for the details of the problems found. No code, file names or paths are sent. An
    administrator can turn it off with FALCON_LIBRARY_LOOKUP=off, and keep private packages from being sent by listing
    the start of their names in FALCON_LIBRARY_PRIVATE_PREFIXES (for example "@mycompany/,MyCompany.").
    When problems are found, it also downloads CISA's public list of vulnerabilities that attackers are known to be using, and
    compares it here. Nothing about the project is sent to get that list. FALCON_KEV_LOOKUP=off turns only this part off.
  * health(): in the same scan, sends the same package names and versions to Google's deps.dev (api.deps.dev) for licences,
    release dates, deprecation and the OpenSSF Scorecard of each project, and the CVE numbers found to FIRST's EPSS service
    (api.first.org) for the chance of exploitation in the next 30 days. FALCON_HEALTH_LOOKUP=off and FALCON_EPSS_LOOKUP=off
    turn these parts off. Together they cover the OWASP Top 10 Open Source Software Risks (rules.OWASP_OSS).

Packages that come from somewhere other than the public registries are left out. That cannot be recognised in every case, so
use the prefix list for private package names. A clean result means OSV.dev lists nothing for the versions that were sent.
"""
import json
import os
import re
import time
import urllib.error
import urllib.request
from urllib.parse import quote, urlsplit

import pkgfiles

API = "https://api.osv.dev/v1"
DEPS_DEV = "https://api.deps.dev/v3alpha"
EPSS = "https://api.first.org/data/v1/epss"
SYSTEMS = {"npm": "NPM", "PyPI": "PYPI", "Maven": "MAVEN", "Go": "GO", "crates.io": "CARGO", "NuGet": "NUGET", "RubyGems": "RUBYGEMS"}
COPYLEFT = re.compile(r"(?i)^(A?GPL|SSPL|EUPL|OSL|CPAL|RPL|Sleepycat|CC-BY-(NC|ND|SA))")
UNKNOWN_LICENCE = {"", "non-standard", "noassertion", "unknown", "unlicensed", "none"}
PRERELEASE = re.compile(r"(?i)(^0\.0\.|[-.](alpha|beta|rc|pre|preview|dev|snapshot|canary|nightly)\b)")
# Very widely used names, to notice a dependency that differs by one letter (a typo, or a look-alike planted by an attacker).
POPULAR = {
    "npm": {"react", "react-dom", "lodash", "express", "axios", "chalk", "commander", "debug", "moment", "request", "typescript", "webpack",
            "vue", "next", "jquery", "uuid", "dotenv", "cors", "body-parser", "jsonwebtoken", "mongoose", "bcrypt", "yargs", "eslint",
            "prettier", "jest", "mocha", "underscore", "async", "rxjs", "classnames", "minimist", "semver", "glob", "colors", "socket.io",
            "nodemailer", "passport", "redux", "graphql", "dayjs", "zod", "vite", "esbuild", "tslib", "ws", "qs", "mime", "node-fetch"},
    "PyPI": {"requests", "numpy", "pandas", "django", "flask", "urllib3", "boto3", "botocore", "setuptools", "six", "pyyaml", "cryptography",
             "certifi", "idna", "charset-normalizer", "jinja2", "click", "pytest", "matplotlib", "scipy", "pillow", "sqlalchemy",
             "fastapi", "pydantic", "beautifulsoup4", "selenium", "tensorflow", "torch", "scikit-learn", "openai", "colorama", "python-dateutil",
             "attrs", "packaging", "pip", "wheel", "psycopg2", "redis", "celery", "httpx", "aiohttp", "paramiko"},
}
# CISA's own copy of the list on GitHub. The one on www.cisa.gov refuses requests from programs like this one.
EXPLOITED_LIST = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
EXPLOITED_KEEP_SECONDS = 6 * 3600
MAX_EXPLOITED_BYTES = 20 * 1024 * 1024
CVE = re.compile(r"^CVE-\d{4}-\d{4,10}$")
_exploited: tuple[float, frozenset] | None = None
USER_AGENT = "FalconScan-LibraryCheck/1.0"
MAX_PACKAGES = 3000
MAX_LOCK_BYTES = 8 * 1024 * 1024
MAX_DETAILS = 150
MAX_RESPONSE = 5 * 1024 * 1024
BATCH = 1000
TOTAL_SECONDS = 90
PUBLIC_REGISTRIES = {"registry.npmjs.org", "registry.yarnpkg.com"}
VERSION = re.compile(r"^\d[0-9A-Za-z.\-+_]{0,60}$")
NAMES = {"npm": re.compile(r"^(@[a-z0-9~\-][a-z0-9._~\-]{0,100}/)?[A-Za-z0-9~\-][A-Za-z0-9._~\-]{0,150}$"),
         "NuGet": re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._\-]{0,150}$"),
         "PyPI": re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]{0,150}$"),
         "Maven": re.compile(r"^[A-Za-z0-9_.\-]{1,100}:[A-Za-z0-9_.\-]{1,100}$"),                  # group:artifact
         "Go": re.compile(r"^[A-Za-z0-9][A-Za-z0-9._~\-]{0,100}(/[A-Za-z0-9._~\-]{1,100}){0,8}$"),
         "RubyGems": re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]{0,100}$"),
         "Packagist": re.compile(r"^[a-z0-9][a-z0-9_.\-]{0,100}/[a-z0-9][a-z0-9_.\-]{0,100}$"),
         "crates.io": re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_\-]{0,100}$")}
SCOPE_REGISTRY = re.compile(r"(?im)^\s*(@[a-z0-9._~\-]+):registry\s*=\s*(\S+)")
CSPROJ_PACKAGE = re.compile(r"""(?i)<Package(?:Reference|Version)\b[^>]{0,300}?\bInclude\s*=\s*"([^"]{1,200})"[^>]{0,300}?\bVersion\s*=\s*"\[?([^"\],]{1,60})\]?\"""")
CONFIG_PACKAGE = re.compile(r"""(?i)<package\b[^>]{0,100}?\bid\s*=\s*"([^"]{1,200})"[^>]{0,100}?\bversion\s*=\s*"([^"]{1,60})\"""")
YARN_HEAD = re.compile(r'^"?((?:@[^@/"\s]+/)?[^@/"\s]+)@')
YARN_VERSION = re.compile(r'^\s+version:?\s+"?([^"\s]+)"?\s*$')
YARN_RESOLVED = re.compile(r'^\s+resolved\s+"([^"]+)"')
PNPM_ENTRY = re.compile(r"^  '?/?((?:@[^@/'\s]+/)?[^@/'\s(]+)(?:@|/)(\d[^'():\s_]*)[^:]*'?:\s*$")
LOCK_NAMES = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "packages.lock.json")
UNSUPPORTED_LOCKS = ("bun.lock", "bun.lockb")


def reads(path: str) -> bool:
    """True when this file is read for package versions (a lock file, or a project file of Python, Java, Go, Ruby, PHP or Rust)."""
    return path.rsplit("/", 1)[-1].lower() in LOCK_NAMES or pkgfiles.reader_for(path) is not None


class LookupError_(Exception):
    pass


def _public(url: str) -> bool:
    return (urlsplit(url).hostname or "") in PUBLIC_REGISTRIES


def _from_package_lock(text: str):
    """(name, version, from a public registry) for package-lock.json, versions 1 to 3."""
    data = json.loads(text)
    if isinstance(data.get("packages"), dict):
        for where, info in data["packages"].items():
            if "node_modules/" not in where or not isinstance(info, dict) or info.get("link"):
                continue
            resolved = info.get("resolved")
            yield info.get("name") or where.rsplit("node_modules/", 1)[1], str(info.get("version", "")), not resolved or _public(str(resolved))
        return
    todo = [data.get("dependencies") or {}]
    while todo:
        for name, info in todo.pop().items():
            if isinstance(info, dict):
                resolved = info.get("resolved")
                yield name, str(info.get("version", "")), not resolved or _public(str(resolved))
                if isinstance(info.get("dependencies"), dict):
                    todo.append(info["dependencies"])


def _from_yarn(text: str):
    name = version = None
    public = True
    for line in text.split("\n") + [""]:
        if line and not line.startswith((" ", "#")):
            if name and version:
                yield name, version, public
            head = YARN_HEAD.match(line)
            local = re.search(r"@(workspace|file|link|portal|patch|git|https?):", line)
            name, version, public = (head.group(1) if head and not local else None), None, True
        elif name:
            v, r = YARN_VERSION.match(line), YARN_RESOLVED.match(line)
            if v:
                version = v.group(1)
            if r:
                public = _public(r.group(1))
    if name and version:
        yield name, version, public


def _from_pnpm(text: str):
    inside = False
    for line in text.split("\n"):
        if line and not line.startswith(" "):
            inside = line.startswith("packages:")
        elif inside:
            m = PNPM_ENTRY.match(line)
            if m:
                yield m.group(1), m.group(2), True


def _from_nuget_lock(text: str):
    for framework in (json.loads(text).get("dependencies") or {}).values():
        for name, info in framework.items():
            if isinstance(info, dict) and info.get("type") != "Project":
                yield name, str(info.get("resolved", "")), True


class Collector:
    """Gathers the packages of one project, file by file."""

    def __init__(self):
        self.found: set[tuple[str, str, str]] = set()
        self.private: set[str] = set()
        self.held: set[tuple[str, str, str]] = set()    # private packages: listed in the parts list, never looked up
        self.private_scopes: set[str] = set()
        self.problems: list[str] = []
        self.install_scripts: set[str] = set()         # npm packages that run their own scripts when installed (OWASP OSS-2)

    def add(self, ecosystem: str, name: str, version: str, public: bool = True) -> None:
        name, version = str(name).strip(), str(version).strip()
        if not NAMES[ecosystem].match(name) or not VERSION.match(version):
            return                                    # ranges, variables and addresses are not exact versions
        if not public:
            self.private.add(name)
            self.held.add((ecosystem, name, version))
        else:
            self.found.add((ecosystem, name, version))

    def npm_settings(self, text: str) -> None:
        self.private_scopes |= {scope.lower() for scope, url in SCOPE_REGISTRY.findall(text) if not _public(url.strip("\"'"))}

    def lock_file(self, path: str, text: str) -> None:
        base = path.rsplit("/", 1)[-1].lower()
        reader, ecosystem = {"package-lock.json": (_from_package_lock, "npm"), "npm-shrinkwrap.json": (_from_package_lock, "npm"),
                             "yarn.lock": (_from_yarn, "npm"), "pnpm-lock.yaml": (_from_pnpm, "npm"),
                             "packages.lock.json": (_from_nuget_lock, "NuGet")}.get(base) or pkgfiles.reader_for(path)
        try:
            for name, version, public in reader(text):
                self.add(ecosystem, name, version, public)
            if base in ("package-lock.json", "npm-shrinkwrap.json"):
                for where, info in (json.loads(text).get("packages") or {}).items():
                    if isinstance(info, dict) and info.get("hasInstallScript") and "node_modules/" in where:
                        self.install_scripts.add(f"{info.get('name') or where.rsplit('node_modules/', 1)[1]} {info.get('version', '')}".strip())
        except (ValueError, AttributeError, TypeError, RecursionError):
            self.problems.append(f"{path} could not be read")

    def project_file(self, path: str, text: str) -> None:
        text = re.sub(r"<!--.*?-->", "", text, flags=re.S)
        rx = CONFIG_PACKAGE if path.lower().endswith("packages.config") else CSPROJ_PACKAGE
        for name, version in rx.findall(text):
            self.add("NuGet", name, version)

    def result(self) -> dict:
        found = sorted(p for p in self.found if not (p[0] == "npm" and p[1].startswith("@") and p[1].split("/")[0].lower() in self.private_scopes))
        private = self.private | {p[1] for p in self.found if p not in found}
        problems = list(self.problems)
        if len(found) > MAX_PACKAGES:
            problems.append(f"{len(found) - MAX_PACKAGES} packages are over the limit of {MAX_PACKAGES}")
        held = sorted(self.held | (self.found - set(found)))
        return {"packages": [list(p) for p in found[:MAX_PACKAGES]], "privateList": [list(p) for p in held[:MAX_PACKAGES]], "privatePackages": len(private),
                "packageProblems": problems, **({"installScripts": sorted(self.install_scripts)[:200]} if self.install_scripts else {})}


# ---- the lookup -------------------------------------------------------------------------------------------------------------
def allowed_by_server() -> bool:
    return os.environ.get("FALCON_LIBRARY_LOOKUP", "").strip().lower() != "off"


def private_prefixes() -> tuple[str, ...]:
    return tuple(p.strip().lower() for p in os.environ.get("FALCON_LIBRARY_PRIVATE_PREFIXES", "").split(",") if p.strip())


def _call(url: str, payload: dict | None = None, limit: int = MAX_RESPONSE) -> dict:
    """One request to OSV.dev or CISA. Redirects to another host are refused."""
    host = urlsplit(url).hostname
    request = urllib.request.Request(url, data=None if payload is None else json.dumps(payload).encode("utf-8"),
                                     headers={"User-Agent": USER_AGENT, "Content-Type": "application/json", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            if urlsplit(response.geturl()).hostname != host:
                raise LookupError_(f"{host} redirected the request elsewhere")
            body = response.read(limit + 1)
        if len(body) > limit:
            raise LookupError_("the answer was larger than the limit")
        data = json.loads(body)
        if not isinstance(data, dict):
            raise LookupError_("the answer was not in the expected form")
        return data
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise LookupError_(f"{host} could not be reached or gave an unreadable answer ({type(e).__name__})")


def _download_exploited() -> dict:
    return _call(EXPLOITED_LIST, limit=MAX_EXPLOITED_BYTES)


def exploited_cves() -> frozenset:
    """The CVE numbers on CISA's Known Exploited Vulnerabilities list, kept for a few hours."""
    global _exploited
    if _exploited and time.monotonic() - _exploited[0] < EXPLOITED_KEEP_SECONDS:
        return _exploited[1]
    entries = _download_exploited().get("vulnerabilities")
    found = frozenset(str(e.get("cveID")) for e in entries if isinstance(e, dict) and CVE.match(str(e.get("cveID")))) if isinstance(entries, list) else frozenset()
    if not found:
        raise LookupError_("the list was not in the expected form")
    _exploited = (time.monotonic(), found)
    return found


def _cves(record: dict, vuln_id: str) -> list[str]:
    aliases = record.get("aliases")
    return [x for x in [vuln_id, *(aliases if isinstance(aliases, list) else [])] if isinstance(x, str) and CVE.match(x)]


def _clean(text, limit: int) -> str:
    """Text from the database, made safe to show on one line."""
    return re.sub(r"[\x00-\x1f\x7f-\x9f‪-‮⁦-⁩]+", " ", str(text)).strip()[:limit]


def _severity(record: dict, vuln_id: str) -> str | None:
    """High, Medium, Low, or None when the database does not say."""
    if vuln_id.startswith("MAL-"):
        return "High"
    labels = [(record.get("database_specific") or {}).get("severity")]
    labels += [(a.get("ecosystem_specific") or {}).get("severity") for a in record.get("affected") or [] if isinstance(a, dict)]
    ranked = {"CRITICAL": "High", "HIGH": "High", "MODERATE": "Medium", "MEDIUM": "Medium", "LOW": "Low"}
    found = [ranked[str(x).upper()] for x in labels if str(x).upper() in ranked]
    return min(found, key=("High", "Medium", "Low").index) if found else None


def _fixed_in(record: dict, ecosystem: str, name: str) -> list[str]:
    out = []
    for affected in record.get("affected") or []:
        package = affected.get("package") or {}
        if package.get("ecosystem") == ecosystem and str(package.get("name", "")).lower() == name.lower():
            out += [_clean(e["fixed"], 40) for r in affected.get("ranges") or [] if r.get("type") != "GIT" for e in r.get("events") or [] if e.get("fixed")]
    return list(dict.fromkeys(out))


def _vkey(version: str) -> tuple:
    """A sort key that orders most version styles (1.2.10 > 1.2.9, 2.0.0-rc1 < 2.0.0, v1.4 = 1.4). Best effort across ecosystems."""
    parts = [p for p in re.split(r"[.\-+_~]", str(version).strip().lstrip("vV")) if p]
    n = 0
    while n < len(parts) and parts[n].isdigit():
        n += 1
    release = [int(p) for p in parts[:n]]
    while release and release[-1] == 0:
        release.pop()                                     # 1.2 == 1.2.0
    key = [(2, x, "") for x in release]
    rest = [(2, int(p), "") if p.isdigit() else (0, 0, p.lower()) for p in parts[n:]]
    # A pre-release (rc, beta, alpha) sorts below the plain release; the end marker puts "1.2" above "1.2-rc1" but below "1.2.1".
    return tuple(key) + (tuple(rest) and ((0, 0, ""),) + tuple(rest) or ((1, 0, ""),))


def _major(version: str) -> tuple:
    """The part that changes on a breaking release: the first number, or the first two for 0.x versions."""
    nums = [int(x) for x in re.findall(r"\d+", str(version).lstrip("vV"))[:2]] or [0]
    return tuple(nums[:2]) if nums[0] == 0 else (nums[0],)


def patch_advice(version: str, issues: list[dict], malicious: bool) -> dict:
    """The one version that fixes every listed flaw, like a "patch available" view.
    status: available (all flaws fixed in one version), partial (some flaws have no fix yet), none (no fix listed), remove (malicious).
    kind: update (same major version, usually safe) or major (a bigger upgrade that may change behaviour)."""
    if malicious:
        return {"status": "remove", "upgradeTo": None, "kind": None, "unfixed": []}
    now = _vkey(version)
    targets, unfixed = [], []
    for issue in issues:
        later = sorted((f for f in issue.get("fixed") or [] if _vkey(f) > now), key=_vkey)
        if later:
            targets.append(later[0])                       # the nearest fixed release on or after this version's branch
        else:
            unfixed.append(issue["id"])
    if not targets:
        return {"status": "none", "upgradeTo": None, "kind": None, "unfixed": unfixed}
    best = max(targets, key=_vkey)
    # Go lists some fixes as a development build (v0.58.1-0.20261009181718-2f1f834330b2): the next release, v0.58.1, holds it.
    best = re.sub(r"-0\.\d{14}-[0-9a-f]{12}$", "", best)
    return {"status": "partial" if unfixed else "available", "upgradeTo": best,
            "kind": "update" if _major(best) == _major(version) else "major", "unfixed": unfixed}


def _close(a: str, b: str) -> bool:
    """One letter added, removed, changed or two swapped: a likely typo or look-alike."""
    if a == b or abs(len(a) - len(b)) > 1 or min(len(a), len(b)) < 4:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        return len(diff) == 1 or (len(diff) == 2 and diff[1] == diff[0] + 1 and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]])
    short, long_ = (a, b) if len(a) < len(b) else (b, a)
    return any(long_[:i] + long_[i + 1:] == short for i in range(len(long_)))


def _years(stamp: str) -> float | None:
    try:
        then = time.mktime(time.strptime(str(stamp)[:19], "%Y-%m-%dT%H:%M:%S"))
    except ValueError:
        return None
    return (time.time() - then) / (365.25 * 86400)


def health(packages: list, cves: list[str]) -> dict:
    """Facts about each package from deps.dev, and EPSS scores for the CVE numbers.
    -> {"packages": {(system, name, version): {...}}, "epss": {cve: score}, "problems": [text]}. Never raises."""
    out, problems = {}, []
    wanted = [(e, n, v) for e, n, v in packages if e in SYSTEMS]
    if wanted and os.environ.get("FALCON_HEALTH_LOOKUP", "").strip().lower() != "off":
        try:
            projects: dict[str, list] = {}
            for i in range(0, len(wanted), 1000):
                part = wanted[i:i + 1000]
                answer = _call(f"{DEPS_DEV}/versionbatch",
                               {"requests": [{"versionKey": {"system": SYSTEMS[e], "name": n,
                                                             "version": "v" + v if e == "Go" and not v.startswith("v") else v}} for e, n, v in part]})
                for package, reply in zip(part, answer.get("responses") or []):
                    version = (reply or {}).get("version") if isinstance(reply, dict) else None
                    if not isinstance(version, dict):
                        out[package] = {"found": False}
                        continue
                    repo = next((str(_r.get("projectKey", {}).get("id", "")) for _r in version.get("relatedProjects") or []
                                 if isinstance(_r, dict) and _r.get("relationType") == "SOURCE_REPO"), "")
                    out[package] = {"found": True, "deprecated": bool(version.get("isDeprecated")),
                                    "reason": _clean(version.get("deprecatedReason", ""), 120), "latest": bool(version.get("isDefault")),
                                    "age": _years(version.get("publishedAt", "")), "licences": [str(x) for x in version.get("licenses") or []][:4],
                                    "project": repo}
                    if repo:
                        projects.setdefault(repo, []).append(package)
            repos = list(projects)[:1000]
            for i in range(0, len(repos), 500):
                answer = _call(f"{DEPS_DEV}/projectbatch", {"requests": [{"projectKey": {"id": r}} for r in repos[i:i + 500]]})
                for reply in answer.get("responses") or []:
                    project = (reply or {}).get("project") or {}
                    card = project.get("scorecard") or {}
                    rid = str((project.get("projectKey") or {}).get("id", ""))
                    maintained = next((c.get("score") for c in card.get("checks") or [] if c.get("name") == "Maintained"), None)
                    for package in projects.get(rid, []):
                        out[package].update({"score": card.get("overallScore"), "maintained": maintained})
        except LookupError_ as e:
            problems.append(f"deps.dev: {e}")
    epss = {}
    if cves and os.environ.get("FALCON_EPSS_LOOKUP", "").strip().lower() != "off":
        try:
            for i in range(0, len(cves), 100):
                answer = _call(f"{EPSS}?cve={','.join(cves[i:i + 100])}")
                for row in answer.get("data") or []:
                    if isinstance(row, dict) and CVE.match(str(row.get("cve"))):
                        try:
                            epss[str(row["cve"])] = float(row.get("epss"))
                        except (TypeError, ValueError):
                            pass
        except LookupError_ as e:
            problems.append(f"EPSS: {e}")
    return {"packages": out, "epss": epss, "problems": problems}


def judge(packages: list, facts: dict) -> dict:
    """Group the packages by OWASP open source risk: rule -> (severity, [text])."""
    found: dict[str, dict[str, list]] = {}

    def note(rule: str, severity: str, text: str) -> None:
        found.setdefault(rule, {}).setdefault(severity, []).append(text)

    for e, n, v in packages:
        label = f"{n} {v}"
        info = facts.get((e, n, v))
        for popular in POPULAR.get(e, ()):
            if _close(n.lower(), popular):
                note("WEB-LIB-007", "Medium", f"{label} (looks like {popular})")
                break
        if not info:
            continue
        if not info.get("found"):
            note("WEB-LIB-007", "Medium", f"{label} (not in the public registry)")
            continue
        age, score, maintained = info.get("age"), info.get("score"), info.get("maintained")
        if info.get("deprecated"):
            note("WEB-LIB-003", "Medium", f"{label} (deprecated{': ' + info['reason'] if info.get('reason') else ''})")
        elif maintained == 0 and age is not None and age > 2:
            note("WEB-LIB-003", "Low", f"{label} (no project activity in 90 days, release {age:.0f} years old)")
        if not info.get("latest") and age is not None and age > 2:
            note("WEB-LIB-004", "Low", f"{label} ({age:.0f} years old)")
        licences = info.get("licences") or []
        strong = [x for x in licences if COPYLEFT.match(x) and not x.upper().startswith("LGPL")]
        if strong:
            note("WEB-LIB-005", "Medium", f"{label} ({_listed(strong)})")
        elif not licences or all(x.strip().lower() in UNKNOWN_LICENCE for x in licences):
            note("WEB-LIB-005", "Low", f"{label} (no recognised licence)")
        if isinstance(score, (int, float)) and score < 3:
            note("WEB-LIB-006", "Low", f"{label} (OpenSSF Scorecard {score:.1f} of 10)")
        elif PRERELEASE.search(v):
            note("WEB-LIB-006", "Low", f"{label} (pre-release version)")
    return found


def _listed(items: list, n: int = 3) -> str:
    return ", ".join(items[:n]) + (f" and {len(items) - n} more" if len(items) > n else "")


def lookup(packages: list) -> dict:
    """packages: [[system, name, version]] -> {"sent", "heldBack", "findings": [{system, name, version, severity, unrated, issues, malicious, patch}]}.
    Raises LookupError_ when the check cannot be completed."""
    if not allowed_by_server():
        raise LookupError_("the library check is turned off on this server (FALCON_LIBRARY_LOOKUP=off)")
    valid = [(p[0], p[1], p[2]) for p in packages[:MAX_PACKAGES]
             if isinstance(p, list) and len(p) == 3 and all(isinstance(x, str) for x in p) and p[0] in NAMES and NAMES[p[0]].match(p[1]) and VERSION.match(p[2])]
    prefixes = private_prefixes()
    send = [p for p in valid if not (prefixes and p[1].lower().startswith(prefixes))]
    started = time.monotonic()
    hits: list[tuple[tuple, list[str]]] = []
    for i in range(0, len(send), BATCH):
        part = send[i:i + BATCH]
        answer = _call(f"{API}/querybatch", {"queries": [{"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v in part]})
        results = answer.get("results")
        if not isinstance(results, list) or len(results) != len(part):
            raise LookupError_("OSV.dev did not answer for every package")
        for package, result in zip(part, results):
            ids = [str(v.get("id", "")) for v in (result or {}).get("vulns") or [] if re.match(r"^[A-Za-z0-9\-.:_]{3,80}$", str(v.get("id", "")))]
            if ids:
                hits.append((package, ids))
        if time.monotonic() - started > TOTAL_SECONDS:
            raise LookupError_("the check took too long")
    records: dict[str, dict] = {}
    for vuln_id in list(dict.fromkeys(i for _, ids in hits for i in ids))[:MAX_DETAILS]:
        if time.monotonic() - started > TOTAL_SECONDS:
            break
        try:
            records[vuln_id] = _call(f"{API}/vulns/{quote(vuln_id, safe='')}")
        except LookupError_:
            pass                                        # the problem is still reported, with its rating shown as unknown
    exploited, exploited_list = frozenset(), "checked"
    if os.environ.get("FALCON_KEV_LOOKUP", "").strip().lower() == "off":
        exploited_list = "off"
    elif hits:
        try:
            exploited = exploited_cves()
        except LookupError_ as e:
            exploited_list = str(e)
    findings = []
    for (ecosystem, name, version), ids in hits:
        rated = [_severity(records.get(i, {}), i) for i in ids]
        known = [s for s in rated if s]
        issues = [{"id": i, "summary": _clean(records.get(i, {}).get("summary", ""), 120), "fixed": _fixed_in(records.get(i, {}), ecosystem, name),
                   "exploited": [c for c in _cves(records.get(i, {}), i) if c in exploited]} for i in ids]
        issues.sort(key=lambda x: not x["exploited"])            # the ones being used by attackers are shown first
        used = sorted({c for x in issues for c in x["exploited"]})
        malicious = any(i.startswith("MAL-") for i in ids)
        findings.append({"system": ecosystem, "name": name, "version": version,
                         "severity": "High" if used else min(known, key=("High", "Medium", "Low").index) if known else "Medium", "exploited": used,
                         "unrated": len(rated) - len(known), "issues": issues, "malicious": malicious,
                         "patch": patch_advice(version, issues, malicious)})
    unmatched = len({i for _, ids in hits for i in ids if i not in records and not CVE.match(i) and not i.startswith("MAL-")})
    cves = sorted({c for (_, _, _), ids in hits for i in ids for c in _cves(records.get(i, {}), i)})
    facts = health(send, cves)
    for f in findings:
        scores = [facts["epss"][c] for x in f["issues"] for c in _cves(records.get(x["id"], {}), x["id"]) if c in facts["epss"]]
        f["epss"] = max(scores) if scores else None
        if f["epss"] is not None and f["epss"] >= 0.5:
            f["severity"] = "High"
    return {"sent": len(send), "heldBack": len(valid) - len(send), "findings": findings, "exploitedList": exploited_list, "unmatched": unmatched,
            "health": judge(send, facts["packages"]), "healthProblems": facts["problems"], "healthChecked": len(facts["packages"])}
