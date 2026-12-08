"""Safe penetration checks: three harmless probes sent to pages of a Development or Test site that the owner has approved.

Unlike every other check, this sends test input to a running system, so all of these have to be true:
  1. The site is listed by the server's administrator in FALCON_PENTEST_TARGETS (host or host:port), and FALCON_PENTEST_KEY
     (a random value of 16 characters or more) is set. Without both, the feature is off.
  2. The site shows that whoever runs it agrees: https://site/.well-known/falconscan-pentest.txt holds the token made for that
     site from the server's key. It is checked before every run.
  3. The environment is Development or Test. There is no way to run it against an environment labelled Production.
  4. A person confirms the run. It is started only by its own request: nothing saved can start it, so schedules, release gates
     and "scan again" never do.
  5. Only the pages the person lists, only GET (signing in is the one exception, see signin.py), one at a time with a pause, with a fixed limit on requests. Nothing is crawled.
     Pages and parameters whose names suggest that a visit changes something are left out.
  6. Three probes: is input echoed into a page without escaping, does a stray quote bring up a database error, and can a
     parameter send the visitor to another website. No data is extracted, changed or guessed, and nothing is timed or forced.

A run can sign in with a test account first (signin.py), so that pages behind the sign-in can be probed. The two-account
permission test is a second kind of run: for pages that belong to the first account, it asks whether they also open without
signing in, or for the second account. It only reads those listed pages, and keeps none of their content.

A GET request can still change data on a badly built site: use a test copy with made-up data. This is a limited security test,
not a penetration test by a person, and finding nothing does not show that a site is secure.

    python activetest.py token https://test.your-site.com        (prints the text for the verification file)
"""
import difflib
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import time
from datetime import datetime, timezone
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit

import scanner
import signin
import webfetch
from modeldriven import _listed
from rpascan import _finish

ENVIRONMENTS = ("Development", "Test")
PROOF_PATH = "/.well-known/falconscan-pentest.txt"
MAX_PAGES = 10
MAX_PARAMETERS = 5
MAX_REQUESTS = 80
MAX_SECONDS = 180
REDIRECT_HOST = "falconscan-redirect-check.invalid"      # .invalid is reserved, so this address can never exist
REDIRECT_PROBE = f"https://{REDIRECT_HOST}/probe"
# Parameter names that usually say where to go next.
GOES_SOMEWHERE = re.compile(r"(?i)redirect|return|url|uri|next|dest|continue|goto|target|forward|callback|^(to|go|back|link|out)$")
# Words that suggest a visit does something. Such pages and parameters are never requested.
CHANGES_THINGS = re.compile(r"(?i)delete|remove|destroy|drop|purge|erase|reset|revoke|disable|deactivate|enable|activate|approve|reject|cancel|confirm|"
                            r"log-?out|sign-?out|unsubscribe|pay|purchase|checkout|order/submit|transfer|send|invite|create|update|insert|upload|import|run|exec|restart|shutdown")
DATABASE_ERRORS = re.compile(r"(?i)SQL syntax.{0,80}(MySQL|MariaDB)|You have an error in your SQL syntax|Warning.{0,20}\bmysqli?_|PostgreSQL.{0,40}ERROR|PG::SyntaxError|"
                             r"unterminated quoted string at or near|syntax error at or near|SQLiteException|sqlite3\.OperationalError|SQLITE_ERROR|"
                             r"Unclosed quotation mark after the character string|Incorrect syntax near|Microsoft OLE DB Provider for SQL Server|"
                             r"System\.Data\.SqlClient\.SqlException|Microsoft\.Data\.SqlClient\.SqlException|ORA-0\d{4}|SQLSTATE\[\d{5}\]|quoted string not properly terminated")
_pause = time.sleep                      # tests replace this


class Refused(ValueError):
    """The run is not allowed. Nothing was sent to the site, except where the message says the verification file was read."""


def approved_targets() -> list[str]:
    return sorted({t.strip().lower() for t in os.environ.get("FALCON_PENTEST_TARGETS", "").split(",") if t.strip()})


def _key() -> bytes:
    return os.environ.get("FALCON_PENTEST_KEY", "").strip().encode()


def enabled() -> bool:
    return bool(approved_targets()) and len(_key()) >= 16


def _delay() -> float:
    try:
        return max(0.2, float(os.environ.get("FALCON_PENTEST_DELAY", "0.5")))
    except ValueError:
        return 0.5


def origin(url: str) -> str:
    scheme, host, port, _ = webfetch.parse(url)
    return f"{scheme}://{f'[{host}]' if ':' in host else host}:{port}"


def _check_approved(url: str) -> None:
    if not enabled():
        raise Refused("Penetration checks are off. An administrator has to set FALCON_PENTEST_TARGETS and FALCON_PENTEST_KEY (16 characters or more) on the server.")
    scheme, host, port, _ = webfetch.parse(url)
    listed = approved_targets()
    # A bare host name approves the two standard web ports only; any other port has to be listed with it.
    if f"{host}:{port}" not in listed and not (host in listed and port == (443 if scheme == "https" else 80)):
        raise Refused("That site is not on the server's approved list (FALCON_PENTEST_TARGETS). Nothing was sent to it.")


def token_for(url: str) -> str:
    """The text the site has to publish. It belongs to this server and this exact site."""
    _check_approved(url)
    return "falconscan-pentest=" + hmac.new(_key(), origin(url).encode(), hashlib.sha256).hexdigest()[:40]


def pages_to_test(base: str, pages: list[str], need_parameter: bool = True) -> tuple[list[tuple[str, list]], list[str]]:
    """([(address without query, [(name, value)])], notes about what is left out)."""
    out, notes = [], []
    if not isinstance(pages, list) or not pages:
        raise Refused("List at least one page with a parameter, for example /search?q=shoes")
    if len(pages) > MAX_PAGES:
        raise Refused(f"List at most {MAX_PAGES} pages in one run.")
    for raw in pages:
        text = str(raw).strip()
        if not text.startswith("/") or text.startswith("//") or "\\" in text or any(c <= " " for c in text) or len(text) > 500:
            raise Refused("Each page starts with one / and belongs to the site, for example /search?q=shoes")
        parts = urlsplit(urljoin(base, text))
        address = f"{parts.scheme}://{parts.netloc}{parts.path or '/'}"
        if origin(address) != origin(base):
            raise Refused("Every page has to be on the approved site.")
        params = parse_qsl(parts.query, keep_blank_values=True)
        label = parts.path or "/"
        if CHANGES_THINGS.search(parts.path) or any(CHANGES_THINGS.search(k) or CHANGES_THINGS.search(v) for k, v in params):
            notes.append(f"{label} (its name or a parameter suggests that a visit changes something)")
            continue
        if need_parameter and not params:
            notes.append(f"{label} (it has no parameter to test)")
            continue
        if len(params) > MAX_PARAMETERS:
            notes.append(f"{len(params) - MAX_PARAMETERS} parameter(s) of {label}")
        out.append((address, params))
    return out, notes


class _Run:
    def __init__(self):
        self.session = webfetch.Session(max_requests=MAX_REQUESTS, total_seconds=MAX_SECONDS, require_certificate=True)

    def get(self, url: str, headers: dict | None = None) -> dict:
        _pause(_delay())
        return self.session.get(url, headers)

    def send(self, url: str, headers: dict, body: bytes) -> dict:
        _pause(_delay())
        return self.session.get(url, headers, body)

    def visitor(self, site: str) -> signin.Session:
        return signin.Session(site, origin, self.get, self.send)


def _with(address: str, params: list, index: int, value: str) -> str:
    changed = [(k, value if i == index else v) for i, (k, v) in enumerate(params)]
    return f"{address}?{urlencode(changed)}"


def _redirect_probes(site: str, parameter: str, value: str) -> list[str]:
    """Outside addresses to try. The plain one always; disguised ones only where the parameter looks like it holds an address,
    because many sites check the address in a way that can be fooled."""
    given = urlsplit(value)
    address = given.scheme in ("http", "https") and bool(given.hostname)
    if not (address or value.startswith("/") or GOES_SOMEWHERE.search(parameter)):
        return [REDIRECT_PROBE]
    trusted = given.hostname if address else urlsplit(site).hostname
    return [REDIRECT_PROBE,
            f"//{REDIRECT_HOST}/probe",                              # passes "has to start with /"
            f"https://{trusted}.{REDIRECT_HOST}/probe",              # passes "has to start with https://our-name"
            *([f"{REDIRECT_PROBE}?keep={value}"] if value else [])]  # passes "has to contain an approved address"


def _leaves_for_probe(response: dict, address: str) -> bool:
    """Only the redirect header is read; the address in it is never visited."""
    if response["status"] not in (301, 302, 303, 307, 308):
        return False
    host = urlsplit(urljoin(address, webfetch.header(response, "location"))).hostname or ""
    return host == REDIRECT_HOST or host.endswith("." + REDIRECT_HOST)


def _gate(url: str, environment: str, confirmed: bool) -> str:
    """The checks that come before anything is sent. Returns the site."""
    if environment not in ENVIRONMENTS:
        raise Refused("Penetration checks run only against Development or Test sites, never Production.")
    if confirmed is not True:
        raise Refused("Confirm this run: you are allowed to send test input to this site, and it holds only test data.")
    _check_approved(url)
    return origin(url)


def _prove(tester: _Run, url: str, site: str) -> None:
    """The site has to show the verification line. It is read without any sign-in."""
    proof = tester.get(site + PROOF_PATH)
    expected = token_for(url)
    if proof["status"] != 200 or not any(hmac.compare_digest(line.strip().encode(), expected.encode()) for line in proof["body"].split("\n")[:20]):
        raise Refused(f"The site did not show the verification token at {PROOF_PATH}. Only that file was read; no test input was sent.")


def _sign_in(tester: _Run, site: str, spec: dict, anonymous: signin.Session, who: str) -> signin.Session:
    session = tester.visitor(site)
    try:
        signin.sign_in(session, spec)
        ok = signin.signed_in(session, anonymous, spec)
    except signin.SignInError as e:
        raise Refused(f"{who}: {e}")
    if not ok:
        raise Refused(f"{who}: could not confirm the sign-in. The signed-in check page has to open for this account and not for a visitor "
                      "(or show the text only a signed-in user sees). Nothing was tested.")
    return session


def _wants_sign_in(spec) -> bool:
    return isinstance(spec, dict) and str(spec.get("type") or "none") != "none"


def run(url: str, pages: list[str], environment: str, confirmed: bool, sign_in: dict | None = None) -> dict:
    """Run the three probes and return one result in the same shape as every other scan. Raises Refused or FetchError."""
    site = _gate(url, environment, confirmed)
    if _wants_sign_in(sign_in):
        try:
            signin.check_transport(url)
        except signin.SignInError as e:
            raise Refused(str(e))
    targets, skipped = pages_to_test(site, pages)
    tester = _Run()
    _prove(tester, url, site)
    anonymous = tester.visitor(site)
    visitor = _sign_in(tester, site, sign_in, anonymous, "Sign-in") if _wants_sign_in(sign_in) else anonymous
    signed = visitor is not anonymous

    findings, steps = [], []
    name = f"{urlsplit(site).netloc} (penetration checks, {environment})"
    steps.append({"id": "flow:config", "kind": "flow", "name": name, "type": "Metadata", "path": name, "depth": 0, "connector": None, "connection": None,
                  "json": {"site": webfetch.shown(url), "environment": environment, "pagesListed": len(pages)}})

    def add(severity, rule, title, detail, sid, key):
        findings.append({"severity": severity, "ruleId": rule, "title": title, "detail": detail, "location": sid, "jsonPath": ["pentest", *key],
                         "fix": scanner.FIXES.get(rule, []), "alternative": scanner.ALTERNATIVES.get(rule), "example": scanner.EXAMPLES.get(rule)})

    tested, failed, expired = 0, [], False
    for n, (address, params) in enumerate(targets):
        if expired:
            failed.append(f"{urlsplit(address).path} (the sign-in had ended)")
            continue
        path, sid = urlsplit(address).path, f"pentest:{n}"
        steps.append({"id": sid, "kind": "action", "name": path[-90:], "type": "Page", "path": path, "depth": 0, "connector": None, "connection": None,
                      "json": {"page": path, "parameters": [k for k, _ in params]}})      # names only: values can be private
        counted = tested
        try:
            baseline = visitor.get(f"{address}?{urlencode(params)}")
        except webfetch.FetchError as e:
            failed.append(f"{path} ({e})")
            continue
        if baseline["status"] >= 400:
            failed.append(f"{path} (answered with error {baseline['status']} before any test input)")
            continue
        for i, (parameter, value) in enumerate(params[:MAX_PARAMETERS]):
            label = f"parameter '{parameter[:60]}' of {path}"
            marker = "fs" + secrets.token_hex(4)
            try:
                echoed = visitor.get(_with(address, params, i, f"{marker}<{marker}x>\"'"))
                kind = webfetch.header(echoed, "content-type").lower()
                if f"<{marker}x>" in echoed["body"] and ("html" in kind or not kind):
                    add("High", "PT-XSS-001", "Input is put into the page without escaping",
                        f"A harmless test tag sent in {label} came back unchanged inside a web page, which usually allows cross-site scripting.", sid, [path, parameter, "xss"])
                quoted = visitor.get(_with(address, params, i, value + "'"))
                error = DATABASE_ERRORS.search(quoted["body"])
                if error and not DATABASE_ERRORS.search(baseline["body"]):
                    add("High", "PT-SQL-001", "A quote in the input causes a database error",
                        f"Adding one quote to {label} made the page show a database error, which suggests the value is built into a query. "
                        "Confirm it in the code; nothing was read from the database.", sid, [path, parameter, "sql"])
                for attempt, probe in enumerate(_redirect_probes(site, parameter, value)):
                    if _leaves_for_probe(visitor.get(_with(address, params, i, probe)), address):
                        how = " The outside address had to be disguised, so the site checks it, but the check can be fooled." if attempt else ""
                        add("Medium", "PT-REDIR-001", "A parameter can send visitors to another website",
                            f"{label[0].upper() + label[1:]} made the site redirect to an address on another website.{how}", sid, [path, parameter, "redirect"])
                        break
                tested += 1
            except webfetch.FetchError as e:
                failed.append(f"{label} ({e})")
                break
        if signed:
            # A session that ends part way would turn sign-in pages into "nothing found", so it is checked after every page.
            try:
                still = signin.signed_in(visitor, anonymous, sign_in)
            except (webfetch.FetchError, signin.SignInError):
                still = False
            if not still:
                expired, tested = True, counted              # this page's parameters do not count as tested
                failed.append(f"{path} (the sign-in ended while it was being tested, so its results are not complete)")
    not_tested = skipped + failed
    if not_tested or not tested:
        add("Medium", "PT-COV-001", "Some pages or parameters were not tested",
            f"Not tested: {_listed(not_tested)}." if not_tested else "No parameter could be tested.", "flow", ["coverage"])
    ids = {s["id"] for s in steps}
    for f in findings:
        if f["location"] not in ids:
            f["location"] = "flow"
    metadata = {"Site": webfetch.shown(url), "Environment": environment, "Parameters tested": tested,
                "Checked at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"), "Requests made": tester.session.count,
                "Probes": "Unescaped input, database error after a quote, redirect to another site",
                "Signed in": f"Yes ({sign_in['type']})" if signed else "No",
                "How it was checked": "GET only for tests, listed pages only, no data extraction" + ("; signed in with a test account for this run" if signed else "")}
    result = _finish(name, name, "Web application", f"Penetration checks ({environment})", steps, metadata, findings, None)
    result["testedParameters"] = tested
    return _without_secrets(result, [visitor, anonymous])


def _without_secrets(result: dict, visitors: list) -> dict:
    """A last guard: nothing given for the sign-in may appear anywhere in a result."""
    hidden = sorted({s for v in visitors for s in v.secrets}, key=len, reverse=True)
    if not hidden:
        return result
    text = json.dumps(result)
    for secret in hidden:
        text = text.replace(json.dumps(secret)[1:-1], "***redacted***")
    return json.loads(text)


# ---- the two-account permission test ---------------------------------------------------------------------------------------
def _same_page(a: str, b: str) -> bool:
    # Words and tags are compared, not single characters, which keeps large pages quick. Long one-time values differ on every visit.
    parts = lambda s: re.findall(r"<[^<>]{0,300}>|[^\s<>]+", re.sub(r"[A-Za-z0-9+/_\-]{24,}={0,2}", "", s[:200000]))[:4000]
    x, y = parts(a), parts(b)
    if sum(map(len, x)) < 40:
        return False
    matcher = difflib.SequenceMatcher(None, x, y, autojunk=False)
    return matcher.quick_ratio() >= 0.95 and matcher.ratio() >= 0.95


def access_pages(site: str, lines: list) -> tuple[list[tuple[str, str]], list[str]]:
    """Each line is a page, optionally followed by " | " and text that only the first account should be able to see."""
    if not isinstance(lines, list) or not lines or len(lines) > MAX_PAGES:
        raise Refused(f"List from 1 to {MAX_PAGES} pages that belong to the first account, one on each line.")
    out, notes = [], []
    for raw in lines:
        page, _, marker = str(raw).partition(" | ")
        targets, skipped = pages_to_test(site, [page.strip()], need_parameter=False)
        notes += skipped
        for address, params in targets:
            out.append((f"{address}?{urlencode(params)}" if params else address, marker.strip()[:200]))
    return out, notes


def run_access(url: str, pages: list, environment: str, confirmed: bool, first: dict, second: dict) -> dict:
    """Do pages that belong to the first account also open without signing in, or for the second account?"""
    site = _gate(url, environment, confirmed)
    if not _wants_sign_in(first) or not _wants_sign_in(second):
        raise Refused("The permission test needs two different test accounts: the owner of the pages, and one that must not see them.")
    try:
        signin.check_transport(url)
    except signin.SignInError as e:
        raise Refused(str(e))
    identity = lambda s: (str(s.get("value") or "").strip(), str(s.get("username") or "").strip().lower())
    if identity(first) == identity(second):
        raise Refused("Both sign-ins are the same. Use two different test accounts.")
    targets, skipped = access_pages(site, pages)
    tester = _Run()
    _prove(tester, url, site)
    anonymous = tester.visitor(site)
    owner = _sign_in(tester, site, first, anonymous, "First account")
    other = _sign_in(tester, site, second, anonymous, "Second account")

    findings, steps = [], []
    name = f"{urlsplit(site).netloc} (permission test, {environment})"
    steps.append({"id": "flow:config", "kind": "flow", "name": name, "type": "Metadata", "path": name, "depth": 0, "connector": None, "connection": None,
                  "json": {"site": webfetch.shown(url), "environment": environment, "pagesListed": len(pages)}})

    def add(severity, rule, title, detail, sid, key):
        findings.append({"severity": severity, "ruleId": rule, "title": title, "detail": detail, "location": sid, "jsonPath": ["pentest", *key],
                         "fix": scanner.FIXES.get(rule, []), "alternative": scanner.ALTERNATIVES.get(rule), "example": scanner.EXAMPLES.get(rule)})

    tested, unsure = 0, []
    for n, (address, marker) in enumerate(targets):
        path, sid = urlsplit(address).path, f"pentest:{n}"
        label = path + (" (with a query)" if urlsplit(address).query else "")
        steps.append({"id": sid, "kind": "action", "name": path[-90:], "type": "Page", "path": path, "depth": 0, "connector": None, "connection": None,
                      "json": {"page": path, "ownerTextGiven": bool(marker)}})
        try:
            mine = owner.get(address)
            if mine["status"] != 200 or (marker and marker not in mine["body"]):
                unsure.append(f"{label} (it did not open for its owner" + (" with the text you gave)" if marker else ")"))
                continue
            visitor_got, other_got = anonymous.get(address), other.get(address)
            # Both accounts must still be signed in, or "refused" would only mean "signed out".
            if not signin.signed_in(owner, anonymous, first) or not signin.signed_in(other, anonymous, second):
                unsure.extend(f"{urlsplit(a).path} (a sign-in had ended)" for a, _ in targets[n:])
                break
        except (webfetch.FetchError, signin.SignInError) as e:
            unsure.append(f"{label} ({e})")
            continue
        tested += 1
        open_to_all = False
        for who, response, rule, title in (("without signing in", visitor_got, "PT-AC-001", "A private page opens without signing in"),
                                           ("for the second account", other_got, "PT-AC-002", "Another user can open a user's page")):
            if open_to_all or response["status"] != 200:
                continue
            shows = (marker in response["body"]) if marker else _same_page(mine["body"], response["body"])
            if shows:
                severity = "High" if marker else "Medium"
                how = "showed the text that only the owner should see" if marker else \
                    "showed practically the same page the owner gets (no owner-only text was given, so check by hand: some pages are meant to look alike)"
                add(severity, rule, title, f"{label}, opened {who}, {how}.", sid, [path, str(n), rule])
                open_to_all = rule == "PT-AC-001"             # a page open to everyone is reported once
            elif not marker:
                unsure.append(f"{label} (it opened {who} with different content; give owner-only text to decide)")
    if skipped or unsure or not tested:
        add("Medium", "PT-COV-001", "Some pages or parameters were not tested",
            f"Not tested or undecided: {_listed(skipped + unsure)}." if skipped or unsure else "No page could be tested.", "flow", ["coverage"])
    ids = {s["id"] for s in steps}
    for f in findings:
        if f["location"] not in ids:
            f["location"] = "flow"
    metadata = {"Site": webfetch.shown(url), "Environment": environment, "Pages tested": tested,
                "Checked at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"), "Requests made": tester.session.count,
                "Test": "Pages of one account, opened without sign-in and by a second account",
                "How it was checked": "GET only for tests, listed pages only, page contents not kept"}
    result = _finish(name, name, "Web application", f"Permission test ({environment})", steps, metadata, findings, None)
    result["testedParameters"] = tested
    return _without_secrets(result, [owner, other, anonymous])


FIXES = {
    "PT-XSS-001": ["Escape values when putting them into a page, normally by using the framework's standard output.",
                   "Check the same value everywhere it is shown, and add a Content Security Policy as a second layer."],
    "PT-SQL-001": ["Use query parameters, so a value can never change the query.", "Show visitors a general error page and keep database messages in server logs."],
    "PT-REDIR-001": ["Redirect only to paths on your own site, or to addresses chosen from a fixed list."],
    "PT-COV-001": ["Test the listed parts another way. Do not treat them as passed."],
    "PT-AC-001": ["Require sign-in on the server for this page and the data behind it, not only in the screen's menus.",
                  "Check the other pages and API actions that return the same data."],
    "PT-AC-002": ["On the server, check that the signed-in person is allowed to see this particular record before returning it.",
                  "Apply the same check to changing and deleting it, and to every API that returns it."],
}
_ALT = {
    "PT-XSS-001": ("Return data, not markup", "Send the value as data and let the browser code show it as text."),
    "PT-SQL-001": ("Use an ORM or stored query", "Let a library or a parameterised stored procedure build the query."),
    "PT-REDIR-001": ("Use short names", "Pass a name such as 'help' and look the address up on the server."),
    "PT-COV-001": ("Test by hand", "Have a tester check those parts in an agreed test window."),
    "PT-AC-001": ("Protect by default", "Require sign-in for everything, and name the few public pages."),
    "PT-AC-002": ("Filter at the data layer", "Look records up together with their owner, so another person's record is never found."),
}
scanner.FIXES.update(FIXES)
scanner.ALTERNATIVES.update({k: {"title": t, "steps": [s]} for k, (t, s) in _ALT.items()})


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] != "token":
        print("usage: python activetest.py token https://test.your-site.com", file=sys.stderr)
        sys.exit(2)
    try:
        print(token_for(sys.argv[2]))
        print(f"Publish that line at {origin(sys.argv[2])}{PROOF_PATH}", file=sys.stderr)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        sys.exit(1)
