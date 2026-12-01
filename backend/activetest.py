"""Safe penetration checks: three harmless probes sent to pages of a Development or Test site that the owner has approved.

Unlike every other check, this sends test input to a running system, so all of these have to be true:
  1. The site is listed by the server's administrator in FALCON_PENTEST_TARGETS (host or host:port), and FALCON_PENTEST_KEY
     (a random value of 16 characters or more) is set. Without both, the feature is off.
  2. The site shows that whoever runs it agrees: https://site/.well-known/falconscan-pentest.txt holds the token made for that
     site from the server's key. It is checked before every run.
  3. The environment is Development or Test. There is no way to run it against an environment labelled Production.
  4. A person confirms the run. It is started only by its own request: nothing saved can start it, so schedules, release gates
     and "scan again" never do.
  5. Only the pages the person lists, only GET, one at a time with a pause, with a fixed limit on requests. Nothing is crawled.
     Pages and parameters whose names suggest that a visit changes something are left out.
  6. Three probes: is input echoed into a page without escaping, does a stray quote bring up a database error, and can a
     parameter send the visitor to another website. No data is extracted, changed or guessed, and nothing is timed or forced.

A GET request can still change data on a badly built site: use a test copy with made-up data. This is a limited security test,
not a penetration test by a person, and finding nothing does not show that a site is secure.

    python activetest.py token https://test.your-site.com        (prints the text for the verification file)
"""
import hashlib
import hmac
import os
import re
import secrets
import sys
import time
from datetime import datetime, timezone
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit

import scanner
import webfetch
from modeldriven import _listed
from rpascan import _finish

ENVIRONMENTS = ("Development", "Test")
PROOF_PATH = "/.well-known/falconscan-pentest.txt"
MAX_PAGES = 10
MAX_PARAMETERS = 5
MAX_REQUESTS = 80
MAX_SECONDS = 180
REDIRECT_PROBE = "https://falconscan-redirect-check.invalid/probe"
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


def pages_to_test(base: str, pages: list[str]) -> tuple[list[tuple[str, list]], list[str]]:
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
        if not params:
            notes.append(f"{label} (it has no parameter to test)")
            continue
        if len(params) > MAX_PARAMETERS:
            notes.append(f"{len(params) - MAX_PARAMETERS} parameter(s) of {label}")
        out.append((address, params))
    return out, notes


class _Run:
    def __init__(self):
        self.session = webfetch.Session(max_requests=MAX_REQUESTS, total_seconds=MAX_SECONDS, require_certificate=True)

    def get(self, url: str) -> dict:
        _pause(_delay())
        return self.session.get(url)


def _with(address: str, params: list, index: int, value: str) -> str:
    changed = [(k, value if i == index else v) for i, (k, v) in enumerate(params)]
    return f"{address}?{urlencode(changed)}"


def run(url: str, pages: list[str], environment: str, confirmed: bool) -> dict:
    """Run the three probes and return one result in the same shape as every other scan. Raises Refused or FetchError."""
    if environment not in ENVIRONMENTS:
        raise Refused("Penetration checks run only against Development or Test sites, never Production.")
    if confirmed is not True:
        raise Refused("Confirm this run: you are allowed to send test input to this site, and it holds only test data.")
    _check_approved(url)
    site = origin(url)
    targets, skipped = pages_to_test(site, pages)
    tester = _Run()

    proof = tester.get(site + PROOF_PATH)
    expected = token_for(url)
    if proof["status"] != 200 or not any(hmac.compare_digest(line.strip().encode(), expected.encode()) for line in proof["body"].split("\n")[:20]):
        raise Refused(f"The site did not show the verification token at {PROOF_PATH}. Only that file was read; no test input was sent.")

    findings, steps = [], []
    name = f"{urlsplit(site).netloc} (penetration checks, {environment})"
    steps.append({"id": "flow:config", "kind": "flow", "name": name, "type": "Metadata", "path": name, "depth": 0, "connector": None, "connection": None,
                  "json": {"site": webfetch.shown(url), "environment": environment, "pagesListed": len(pages)}})

    def add(severity, rule, title, detail, sid, key):
        findings.append({"severity": severity, "ruleId": rule, "title": title, "detail": detail, "location": sid, "jsonPath": ["pentest", *key],
                         "fix": scanner.FIXES.get(rule, []), "alternative": scanner.ALTERNATIVES.get(rule), "example": scanner.EXAMPLES.get(rule)})

    tested, failed = 0, []
    for n, (address, params) in enumerate(targets):
        path, sid = urlsplit(address).path, f"pentest:{n}"
        steps.append({"id": sid, "kind": "action", "name": path[-90:], "type": "Page", "path": path, "depth": 0, "connector": None, "connection": None,
                      "json": {"page": path, "parameters": [k for k, _ in params]}})      # names only: values can be private
        try:
            baseline = tester.get(f"{address}?{urlencode(params)}")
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
                echoed = tester.get(_with(address, params, i, f"{marker}<{marker}x>\"'"))
                kind = webfetch.header(echoed, "content-type").lower()
                if f"<{marker}x>" in echoed["body"] and ("html" in kind or not kind):
                    add("High", "PT-XSS-001", "Input is put into the page without escaping",
                        f"A harmless test tag sent in {label} came back unchanged inside a web page, which usually allows cross-site scripting.", sid, [path, parameter, "xss"])
                quoted = tester.get(_with(address, params, i, value + "'"))
                error = DATABASE_ERRORS.search(quoted["body"])
                if error and not DATABASE_ERRORS.search(baseline["body"]):
                    add("High", "PT-SQL-001", "A quote in the input causes a database error",
                        f"Adding one quote to {label} made the page show a database error, which suggests the value is built into a query. "
                        "Confirm it in the code; nothing was read from the database.", sid, [path, parameter, "sql"])
                sent = tester.get(_with(address, params, i, REDIRECT_PROBE))
                location = webfetch.header(sent, "location")
                if sent["status"] in (301, 302, 303, 307, 308) and urlsplit(urljoin(address, location)).hostname == urlsplit(REDIRECT_PROBE).hostname:
                    add("Medium", "PT-REDIR-001", "A parameter can send visitors to another website",
                        f"{label[0].upper() + label[1:]} made the site redirect to an address on another website.", sid, [path, parameter, "redirect"])
                tested += 1
            except webfetch.FetchError as e:
                failed.append(f"{label} ({e})")
                break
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
                "How it was checked": "GET only, listed pages only, no sign-in, no data extraction"}
    result = _finish(name, name, "Web application", f"Penetration checks ({environment})", steps, metadata, findings, None)
    result["testedParameters"] = tested
    return result


FIXES = {
    "PT-XSS-001": ["Escape values when putting them into a page, normally by using the framework's standard output.",
                   "Check the same value everywhere it is shown, and add a Content Security Policy as a second layer."],
    "PT-SQL-001": ["Use query parameters, so a value can never change the query.", "Show visitors a general error page and keep database messages in server logs."],
    "PT-REDIR-001": ["Redirect only to paths on your own site, or to addresses chosen from a fixed list."],
    "PT-COV-001": ["Test the listed parts another way. Do not treat them as passed."],
}
_ALT = {
    "PT-XSS-001": ("Return data, not markup", "Send the value as data and let the browser code show it as text."),
    "PT-SQL-001": ("Use an ORM or stored query", "Let a library or a parameterised stored procedure build the query."),
    "PT-REDIR-001": ("Use short names", "Pass a name such as 'help' and look the address up on the server."),
    "PT-COV-001": ("Test by hand", "Have a tester check those parts in an agreed test window."),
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
