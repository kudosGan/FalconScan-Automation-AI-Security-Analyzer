"""Checks of uploaded code for API weaknesses, SQL injection and possible backdoors: JavaScript/TypeScript (browser and Node)
and C#/.NET, plus dynamic SQL in .sql files.

These are pattern checks of one file at a time. A value is followed only one step, from the request into a variable in the same
file, so input that travels through functions or other files is not seen. A backdoor finding means "a person should look at
this": ordinary code can look like it, and a carefully hidden backdoor will not be found. Nothing is run or sent anywhere.
"""
import json
import re

import jscs

from modeldriven import _lines, _listed

CSHARP = (".cs", ".cshtml")
HOLE = "§"          # stands for the non-text part of a string that is put together

# Values that come from whoever sends the request.
INPUT = (r"(?:\b(?:req|request|ctx\.request|event)\s*\??\.\s*(?:query|params|body|headers|cookies|queryStringParameters|pathParameters)\b"
         r"|\bctx\.(?:query|params)\b|\bRequest\s*(?:\.\s*(?:Query|Form|Params|QueryString|Headers|Cookies|RouteValues)\b|\[)"
         r"|\bsearchParams\.get\s*\(|\bformData\.get\s*\(|\bawait\s+req(?:uest)?\.(?:json|text|formData)\s*\()")
INPUT_RE = re.compile(INPUT)
# A value that went through one of these is a number, a bare file name or encoded text, and no longer lets a caller change what a query, path or address means.
MADE_NUMBER = re.compile(r"\b(?:parseInt|parseFloat|Number|int\.Parse|long\.Parse|Guid\.Parse|Convert\.ToInt\d+|Path\.GetFileName|path\.basename|"
                         r"encodeURIComponent|Uri\.EscapeDataString|WebUtility\.\w*Encode|HtmlEncoder\.Default\.Encode|escapeHtml|Guid\.NewGuid)\s*\(")
# Repeats are limited throughout, so that a strangely built file cannot make a check run for hours.
ASSIGNED = re.compile(r"\b(?:const|let|var|string|String)\s+([A-Za-z_$][\w$]{0,80})\s*=\s*([^;\n]{1,300})")
UNPACKED = re.compile(r"\b(?:const|let|var)\s*\{([^{}]{1,400})\}\s*=\s*(?:await\s+)?([^;\n]{1,300})")
NAMES = re.compile(r"(?<![\w$.])[A-Za-z_$][\w$]*")

SERVER_IMPORT = re.compile(r"""(?:require\s*\(\s*|\bfrom\s+|\bimport\s+)["'](?:node:)?(?:express|fastify|koa|hono|restify|@nestjs/[\w\-]+|@hapi/[\w\-]+|https?|child_process|fs|net|vm|pg|mysql2?|mssql|sqlite3|better-sqlite3|mongodb|mongoose|sequelize|knex|typeorm|@prisma/client|jsonwebtoken)(?:/[\w\-]+)?["']""")
SERVER_PATH = re.compile(r"(?i)(^|/)(pages/api/.+|app/(.*/)?route)\.(js|ts)x?$")
USE_SERVER = re.compile(r"""^\s*["']use server["']""", re.M)

# ---- text that is put together -------------------------------------------------------------------------------------------
LITERAL = re.compile(r'''(?P<cs>(?:\$@|@\$|@)"(?:""|[^"])*")|(?P<raw>\$*"""(?:.|\n)*?""")|(?P<dq>\$?"(?:\\.|[^"\\\n])*")|(?P<sq>'(?:\\.|[^'\\\n])*')|(?P<bt>`)''')
JS_TAG = re.compile(r"(?:(?<![\w$])(?!(?:return|case|yield|await|typeof|else|in|of)`)[A-Za-z_$][\w$]*|(?:\$queryRaw|\$executeRaw|\bsql)\s*<[^`;()]*>)$")
EF_SAFE = re.compile(r"\b(?:FromSql|FromSqlInterpolated|ExecuteSql|ExecuteSqlAsync|ExecuteSqlInterpolated|ExecuteSqlInterpolatedAsync|SqlQuery(?:<[^<>()]+>)?)\s*\(\s*$")
STRING_FORMAT = re.compile(r"\b[Ss]tring\.Format\s*\(\s*$")


def _template(code: str, start: int) -> tuple[str, list[str], int]:
    """A JavaScript template starting at the backtick: (text with holes, the expressions, position after it)."""
    body, exprs, i = [], [], start + 1
    while i < len(code):
        c = code[i]
        if c == "\\":
            body.append(code[i:i + 2])
            i += 2
        elif c == "`":
            return "".join(body), exprs, i + 1
        elif code.startswith("${", i):
            depth, j = 1, i + 2
            while j < len(code) and depth:
                depth += {"{": 1, "}": -1}.get(code[j], 0)
                j += 1
            exprs.append(code[i + 2:j - 1])
            body.append(HOLE)
            i = j
        else:
            body.append(c)
            i += 1
    return "".join(body), exprs, i


def _literal(code: str, m: re.Match, csharp: bool) -> tuple[str, list[str], int]:
    """(text with holes, expressions, end) of the string that LITERAL matched."""
    if m.group("bt"):
        return _template(code, m.start())
    s = m.group(0)
    prefix = s[:s.index(s[-1])]
    quotes = 3 if m.group("raw") else 1
    body = s[len(prefix) + quotes:-quotes]
    exprs: list[str] = []
    if csharp and "$" in prefix:
        def hole(x):
            exprs.append(re.split(r"[:,](?![^()]*\))", x.group(1))[0])
            return HOLE
        body = re.sub(r"(?<!\{)\{(?!\{)([^{}]+)\}", hole, body)
    return body, exprs, m.end()


def _term(code: str, i: int) -> tuple[str, int]:
    """The expression that follows a "+", up to the next "+", end of statement or end of the surrounding call."""
    depth, start = 0, i
    while i < len(code) and i - start < 300:
        c = code[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if not depth:
                break
            depth -= 1
        elif not depth and (c in "+,;" or c == "\n"):
            break
        i += 1
    return code[start:i].strip(), i


def _strings(code: str, csharp: bool):
    """Every string, joined with whatever is added to it: (position, text with holes, expressions, how it is protected)."""
    pos = 0
    plus = re.compile(r"\s*\+(?![+=])\s*")
    while True:
        m = LITERAL.search(code, pos)
        if not m:
            return
        text, exprs, end = _literal(code, m, csharp)
        before = code[max(0, m.start() - 80):m.start()]
        safe = bool(m.group("bt") and JS_TAG.search(before)) or bool(csharp and EF_SAFE.search(before))
        if csharp and STRING_FORMAT.search(before) and re.search(r"\{\d+\}", text):
            exprs += [e.strip() for e in code[end:end + 200].split(")")[0].split(",") if e.strip()]
            text = re.sub(r"\{\d+\}", HOLE, text)
        while True:
            p = plus.match(code, end)
            if not p:
                break
            nxt = LITERAL.match(code, p.end())
            if nxt:
                more, found, end = _literal(code, nxt, csharp)
                text += more
                exprs += found
            else:
                term, stop = _term(code, p.end())
                if not term:
                    break
                text += HOLE
                exprs.append(term)
                end = stop
        yield m.start(), text, exprs, safe
        pos = max(end, m.end())


# ---- what the request controls -------------------------------------------------------------------------------------------
CS_ACTION = re.compile(r"\[Http(?:Get|Post|Put|Patch|Delete)\b[^\]]*\]\s*(?:\[[^\]]*\]\s*)*(?:public|protected|internal)\s+(?:async\s+)?[\w<>\[\]?.,\s]+?\s+\w+\s*\(((?:[^()]|\([^()]*\))*)\)")
CS_PARAM = re.compile(r"\[From(?:Query|Route|Body|Form|Header)\b(?:\([^)]*\))?\]\s*(?:[\w<>?\[\].]+)\s+(\w+)")
MINIMAL_ROUTE = re.compile(r"\.Map(?:Get|Post|Put|Patch|Delete)\s*\(\s*\$?\"([^\"]*)\"")
REASSIGNED = re.compile(r"(?<![\w$.\"'])([A-Za-z_$][\w$]{0,80})\s*(\+?=)(?![=>])\s*([^;\n]{1,300})")


def _tainted(code: str) -> set[str]:
    """Names in this file that hold request data: given straight from a request, or from another such name (followed up to six steps).
    C# parameters marked [FromQuery], [FromRoute], [FromBody], [FromForm] or [FromHeader] and {names} in minimal API routes count too."""
    names = {m.group(1) for m in ASSIGNED.finditer(code) if INPUT_RE.search(m.group(2)) and not MADE_NUMBER.search(m.group(2))}
    for m in UNPACKED.finditer(code):
        if INPUT_RE.search(m.group(2)):
            names |= {part.split(":")[-1].split("=")[0].strip().lstrip(".") for part in m.group(1).split(",")} - {""}
    names |= {m.group(1) for m in CS_PARAM.finditer(code)}
    for m in CS_ACTION.finditer(code):          # a plain string parameter of an action is read from the query or the route
        for param in re.split(r",(?![^<>]*>)", m.group(1)):
            if "[FromServices" not in param and "[FromServices" not in param:
                found = re.search(r"(?:^|\s)(?:string|String)\??\s+(\w+)\s*(?:=.*)?$", param.strip())
                if found:
                    names.add(found.group(1))
    for m in MINIMAL_ROUTE.finditer(code):
        names |= set(re.findall(r"\{(\w+)[^}]*\}", m.group(1)))
    for _ in range(6):                               # a value copied from a tainted name is tainted too
        before = len(names)
        for m in ASSIGNED.finditer(code):
            if not MADE_NUMBER.search(m.group(2)) and not names.isdisjoint(NAMES.findall(m.group(2))):
                names.add(m.group(1))
        for m in REASSIGNED.finditer(code):
            value = m.group(3)
            if not MADE_NUMBER.search(value) and (INPUT_RE.search(value) or not names.isdisjoint(NAMES.findall(value))):
                names.add(m.group(1))
        if len(names) == before:
            break
    return names


def _from_request(expr: str, tainted: set[str]) -> bool:
    if MADE_NUMBER.search(expr):
        return False
    return bool(INPUT_RE.search(expr)) or not tainted.isdisjoint(NAMES.findall(expr))


# ---- SQL ------------------------------------------------------------------------------------------------------------------
SQL_SELECT = re.compile(r"(?is)^[\s(]*select\s+(?:distinct\s+|top\s+\S+\s+)?(?P<cols>.{1,400}?)\s+from\s+[\[\"`']?[\w§]")
SQL_OTHER = re.compile(r"(?is)^\s*(?:insert\s+into\s+[\w.\[\]`\"'§]+\s*(?:\(|values\b)|update\s+[\w.\[\]`\"'§]+\s+set\s+[\w.\[\]`\"'§]+\s*=|delete\s+from\s+[\w.\[\]`\"'§]+\s+where\b|exec(?:ute)?\s+[\w.\[\]]*u?sp_\w+)")
SQL_UPPER = re.compile(r"^\s*(?:DELETE\s+FROM|DROP\s+TABLE|TRUNCATE\s+TABLE)\s")
SQL_PART = re.compile(r"(?i)\bwhere\s+[\w.\[\]`\"]+\s*(?:=|<>|!=|>=?|<=?|\s(?:like|in)\s)\s*\(?\s*['%]*§|\b(?:and|or)\s+[\w.\[\]`\"]+\s*(?:=|<>|\slike\s)\s*['%]+§|\border\s+by\s+§")
SQL_FILE_DYNAMIC = re.compile(r"(?is)@\w{1,80}\s*\+?=\s*N?'(?:[^']|''){0,300}?\b(?:select|where|insert|update|delete|and)\b(?:[^']|''){0,300}'\s*\+\s*@\w+|\bexec(?:ute)?\s*\(\s*N?'(?:[^']|''){0,600}'\s*\+\s*@\w+")
NOSQL = re.compile(r"\.(?:find|findOne|findOneAndUpdate|findOneAndDelete|updateOne|updateMany|deleteOne|deleteMany|countDocuments|aggregate)\s*\(\s*(?:req|request)\.(?:body|query)\b(?!\s*[.\[])|[\"']?\$where[\"']?\s*:")


def _is_sql(text: str) -> bool:
    if SQL_OTHER.search(text) or SQL_UPPER.search(text) or SQL_PART.search(text):
        return True
    m = SQL_SELECT.search(text)
    if not m:
        return False
    # "Select a file from the list" is ordinary text, so a SELECT also needs something that only a query has.
    return bool("*" in m.group("cols") or "," in m.group("cols") or (re.search(r"\bSELECT\b", text) and re.search(r"\bFROM\b", text))
                or re.search(r"(?i)\bwhere\s+\S+\s*(?:=|<|>|\slike\s|\sin\s)", text))


# ---- API connections ------------------------------------------------------------------------------------------------------
KEY_IN_ADDRESS = re.compile(r"(?i)[?&](?:api[_-]?key|access[_-]?token|auth[_-]?token|token|client[_-]?secret|secret|password|passwd)=§")
TOKEN_UNCHECKED = re.compile(r"""\balgorithms?\s*:\s*\[?\s*["']none["']|\bignoreExpiration\s*:\s*true|\b(?:ValidateIssuerSigningKey|RequireSignedTokens|ValidateLifetime|RequireExpirationTime)\s*=\s*false""")
TOKEN_PARTLY = re.compile(r"\b(?:ValidateAudience|ValidateIssuer)\s*=\s*false")
TOKEN_DECODE = re.compile(r"\bjwt\.decode\s*\(|\bjwtDecode\s*\(|\bjwt_decode\s*\(")
EXPRESS_WRITE = re.compile(r"""\b(?:app|router|server|fastify)\s*\.\s*(?:post|put|patch|delete)\s*\(\s*["'`](?P<route>/[^"'`]*)["'`]""")
NET_WRITE = re.compile(r"""\[Http(?:Post|Put|Patch|Delete)\b|\.Map(?:Post|Put|Patch|Delete)\s*\(""")
OPEN_ROUTE = re.compile(r"(?i)log-?in|log-?out|sign-?in|sign-?up|sign-?out|register|forgot|reset|webhook|callback|/auth\b|/token\b|health")
JS_GUARD = re.compile(r"(?i)\bauth\b|\bauth\w*\s*[(,]|authenticat|authori[sz]|requireAuth|requireUser|requireLogin|requireRole|ensureLoggedIn|isLoggedIn|isAdmin|verifyToken|verifyUser|checkJwt|jwtCheck|jwt\.verify|jwtVerify|passport\.|getServerSession|getSession|currentUser|\bprotect\b|session\.user|req\.user|timingSafeEqual|verifySignature|constructEvent|@UseGuards")
NET_GUARD = re.compile(r"\[Authorize\b|RequireAuthorization\s*\(|User\.Identity|User\.IsInRole|User\.HasClaim|AuthorizeAsync\s*\(")
OUTSIDE_CALL = re.compile(r"(?:(?<![\w$.])(?:fetch|axios|got|request)|\baxios\.(?:get|post|put|patch|delete|request)|\bhttps?\.(?:get|request)|\.(?:GetAsync|PostAsync|PutAsync|DeleteAsync|GetStringAsync|GetByteArrayAsync|GetStreamAsync|DownloadString)|\bWebRequest\.Create)\s*\(\s*(?P<arg>[^,;\n)]{1,200})")
CORS_NET_ANY = re.compile(r"\.AllowAnyOrigin\s*\(")
CORS_REFLECT = re.compile(r"""\bSetIsOriginAllowed\s*\(\s*\(?\s*\w*\s*\)?\s*=>\s*true|\borigin\s*:\s*true\b""")
CORS_CREDENTIALS = re.compile(r"\.AllowCredentials\s*\(|\bcredentials\s*:\s*true")
NET_TLS_OFF = re.compile(r"ServerCertificate(?:Custom)?ValidationCallback\s*\+?=\s*(?:delegate\s*(?:\([^)]*\))?\s*\{\s*return\s+true|(?:\([^()]*\)|\w+)\s*=>\s*(?:\{\s*return\s+)?true)|DangerousAcceptAnyServerCertificateValidator")
NET_TRUST_CERT = re.compile(r"(?i)\bTrust\s?Server\s?Certificate\s*=\s*true")
RAZOR_RAW = re.compile(r"@?\bHtml\.Raw\s*\(\s*(?![\"'])")

# ---- possible backdoors ---------------------------------------------------------------------------------------------------
_SECRET_NAME = r"[\w$]{0,60}(?:password|passwd|passcode|pwd|master_?key|api_?key|secret)"
FIXED_LOGIN = re.compile(rf"""(?i)(?<![\w$."'])(?:[\w$]{{1,60}}\??\.){{0,6}}(?:{_SECRET_NAME})\s*(?:===?\s*|\.Equals\s*\(\s*)(["'])(?P<v>[^"'\n]{{3,200}})\1""")
FIXED_LOGIN_REVERSED = re.compile(rf"""(?i)(["'])(?P<v>[^"'\n]{{3,200}})\1\s*===?\s*(?:[\w$]{{1,60}}\??\.){{0,6}}(?:{_SECRET_NAME})(?![\w$])""")
NOT_A_PASSWORD = {"string", "undefined", "object", "number", "boolean", "null", "none", "password", "new-password", "current-password",
                  "text", "hidden", "secret", "required", "invalid", "empty", "apikey", "api_key", "true", "false"}
MAGIC_REQUEST = re.compile(rf"""(?i)(?:{INPUT}|\breq\.(?:get|header)\s*\()[\s\[\].?("'\]]{{0,8}}(?P<key>[\w\-]{{0,40}}(?:debug|admin|bypass|backdoor|secret|master|override|god|skip|internal|impersonat|sudo|magic)[\w\-]{{0,40}})["'\])]{{0,6}}\s*(?:===?|\.Equals\s*\()\s*["']""")
BYPASS_FLAG = re.compile(r"(?i)\b(?:skip|bypass|disable)_?(?:auth(?:entication|orization)?|login|signin)\w{0,40}[\"']?\s*[:=]\s*true\b")
RUNS = re.compile(r"(?:(?<![\w$.])(?:exec|execSync|execFile|execFileSync|spawn|spawnSync|eval|Function)|\b(?:child_process|cp|childProcess)\.(?:exec|execSync|execFile|spawn|spawnSync)|\bvm\.(?:runInThisContext|runInNewContext|runInContext)|\bProcess\.Start|\bnew\s+ProcessStartInfo|\bCSharpScript\.(?:EvaluateAsync|RunAsync))\s*\(\s*(?P<arg>[^;\n]{0,200})|\b(?:FileName|Arguments)\s*=\s*(?P<net>[^;\n]{0,200})")
DISGUISED = re.compile(r"\b(?:eval|Function)\s*\(\s*(?:window\.)?(?:atob|unescape|String\.fromCharCode|Buffer\.from)\s*\(|\bAssembly\.Load\s*\(\s*Convert\.FromBase64String")
OBFUSCATED = re.compile(r"\b_0x[a-f0-9]{4,}\b")
HIDDEN_ORDER = re.compile("[‪-‮⁦-⁩]")      # characters that make code read differently from how it runs
REVERSE_SHELL = re.compile(r"/dev/tcp/|\bbash\s+-i\b|\bnc(?:\.exe)?\s+(?:-\w+\s+)*-e\s")
OPENS_SOCKET = re.compile(r"\bnet\.(?:connect|createConnection)\s*\(|\bnew\s+net\.Socket\b|\bnew\s+TcpClient\b")
STARTS_SHELL = re.compile(r"""(?i)(?:spawn\w*|exec\w*|Process\.Start|ProcessStartInfo|FileName\s*=)\s*\(?\s*@?["'](?:/bin/(?:ba)?sh|sh|bash|cmd(?:\.exe)?|powershell(?:\.exe)?)["']""")
COLLECTOR = re.compile(r"(?i)\b(?:webhook\.site|requestbin\.(?:com|net)|pipedream\.net|ngrok(?:-free)?\.(?:io|app|dev)|burpcollaborator\.net|oastify\.com|oast\.(?:pro|live|fun|me|online|site)|interact\.sh|requestcatcher\.com|beeceptor\.com|discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot)")
INSTALL_HOOKS = ("preinstall", "install", "postinstall", "prepare")
INSTALL_RISK = re.compile(r"(?i)\b(?:curl|wget|powershell|Invoke-WebRequest|certutil)\b|\bnode\s+(?:-e|--eval)\b|\bbase64\b|https?://")


def check_package(label: str, text: str, add, sid: str, jp: list) -> None:
    """Commands that run by themselves when the project's packages are installed."""
    try:
        scripts = json.loads(text).get("scripts")
    except (ValueError, AttributeError):
        return
    for hook in INSTALL_HOOKS:
        command = scripts.get(hook) if isinstance(scripts, dict) else None
        if isinstance(command, str) and INSTALL_RISK.search(command):
            add("High", "WEB-BD-004", "Suspicious outside connection or install step",
                f"{label} runs a download or inline command by itself on '{hook}'. Confirm what it does.", sid, [*jp, hook])


def check_sql_file(label: str, code: str, add, sid: str, jp: list) -> None:
    hits = [m.start() for m in SQL_FILE_DYNAMIC.finditer(code)]
    if hits:
        add("Medium", "WEB-SQL-002", "Database query built by joining text",
            f"{label} builds dynamic SQL by adding a variable to the text ({_lines(code, hits)}). Confirm the value cannot be chosen by a user.", sid, jp)


def check(path: str, code: str, raw: str, add, sid: str, jp: list) -> None:
    """code: the file with comments blanked out; raw: the file as uploaded (with secrets removed)."""
    label = f"'{path}'"
    low = path.lower()
    csharp = low.endswith(CSHARP)
    server = csharp or bool(SERVER_PATH.search(path) or SERVER_IMPORT.search(code) or USE_SERVER.search(code))
    tainted = _tainted(code) if server or INPUT_RE.search(code) else set()

    def report(hits: list[int], severity: str, rule: str, title: str, why: str, note: str = "", key: str = "") -> None:
        if hits:
            add(severity, rule, title, f"{label} {why} ({_lines(code, hits)}).{' ' + note if note else ''}", sid, [*jp, key] if key else jp)

    def found(rx: re.Pattern) -> list[int]:
        return [m.start() for m in rx.finditer(code)]

    # ---- SQL and keys in addresses, both of which are strings that are put together
    direct, joined, keys = [], [], []
    for at, text, exprs, safe in _strings(code, csharp):
        live = [e for e in exprs if not re.fullmatch(r"\s*(?:[A-Z][A-Z0-9_]*|\d+|nameof\([^)]*\))\s*", e)]
        if not live:
            continue
        if KEY_IN_ADDRESS.search(text):
            keys.append(at)
        if not safe and _is_sql(text):
            (direct if any(_from_request(e, tainted) for e in live) else joined).append(at)
    report(direct, "High", "WEB-SQL-001", "Database query built from request input",
           "puts a value from the request into the text of an SQL query, which can allow SQL injection")
    report(joined, "Medium", "WEB-SQL-002", "Database query built by joining text", "builds an SQL query by adding values to the text",
           "Use query parameters. Where the value comes from was not traced.")
    report(found(NOSQL), "Medium", "WEB-SQL-003", "Request data passed straight into a database query",
           "passes request data to a database query as it is, or uses $where, which can let a caller change what the query does")

    # ---- API connections
    report(keys, "Medium", "WEB-API-001", "Key or token sent in the address",
           "puts a key, token or password in a web address, where it can end up in logs and browser history")
    loose = found(TOKEN_UNCHECKED)
    if server and not csharp and not re.search(r"(?i)verify\w*\s*\(", code):
        loose += found(TOKEN_DECODE)
    report(loose, "High", "WEB-API-002", "Sign-in token not properly checked",
           "accepts or reads a sign-in token without fully checking its signature or expiry")
    report(found(TOKEN_PARTLY), "Medium", "WEB-API-002", "Sign-in token not properly checked",
           "does not check who issued a sign-in token or who it was meant for", key="audience")
    if server:
        if csharp:
            open_writes = [] if NET_GUARD.search(code) or re.search(r"(?i)(auth|account|login|webhook)\w*\.cs$", path) else \
                [m.start() for m in NET_WRITE.finditer(code) if not OPEN_ROUTE.search(code[m.start():m.start() + 150].split("\n")[0])]
        else:
            open_writes = [] if JS_GUARD.search(code) else [m.start() for m in EXPRESS_WRITE.finditer(code) if not OPEN_ROUTE.search(m.group("route"))]
        report(open_writes, "Medium", "WEB-API-003", "API action with no visible sign-in check",
               "has an API action that changes data with no sign-in or permission check visible in the file",
               "The check may be set for the whole application elsewhere; confirm it.")
        chosen = []
        for m in OUTSIDE_CALL.finditer(code):
            arg = m.group("arg").strip()
            start = re.sub(r"^(?:\$?\"|'|`)\{?\$?\{?|^await\s+|^new\s+Uri\(\s*", "", arg) if re.match(r"(?:\$\"\{|`\$\{|await\s|new\s+Uri\()", arg) else arg
            first = NAMES.match(start)
            if (INPUT_RE.match(start) or first and first.group(0) in tainted) and not MADE_NUMBER.search(arg):
                chosen.append(m.start())
        report(chosen, "High", "WEB-API-004", "Server calls an address chosen by the caller",
               "makes a server request to an address taken from the request, which can reach internal systems")
    if CORS_CREDENTIALS.search(code):
        report(found(CORS_REFLECT), "High", "WEB-CORS-001", "Any website allowed to call the server",
               "accepts every origin and also allows credentials", key="credentials")
    report(found(CORS_NET_ANY), "Medium", "WEB-CORS-001", "Any website allowed to call the server", "allows requests from every origin")
    if csharp:
        report(found(NET_TLS_OFF), "High", "WEB-NET-002", "TLS certificate checking disabled", "turns off certificate checking")
        report(found(RAZOR_RAW), "Medium", "WEB-JS-002", "Unescaped HTML inserted into the page",
               "writes values as raw HTML, which allows cross-site scripting if they come from users or data")

    # ---- possible backdoors
    fixed = [m.start() for rx in (FIXED_LOGIN, FIXED_LOGIN_REVERSED) for m in rx.finditer(code) if m.group("v").lower() not in NOT_A_PASSWORD]
    report(sorted(fixed), "High", "WEB-BD-001", "Possible hidden sign-in or bypass",
           "compares a password or key with a value written in the code", "A person should check whether this lets someone in.", "fixed")
    report(found(MAGIC_REQUEST), "High", "WEB-BD-001", "Possible hidden sign-in or bypass",
           "behaves differently when a request carries a particular debug, admin or bypass value", "A person should check what it unlocks.", "request")
    report(found(BYPASS_FLAG), "Medium", "WEB-BD-001", "Possible hidden sign-in or bypass",
           "has a switch that turns sign-in checks off", "Confirm it cannot be on in production.", "switch")
    run = [m.start() for m in RUNS.finditer(code) if _from_request(m.group("arg") or m.group("net") or "", tainted)]
    report(run, "High", "WEB-BD-002", "Request input run as a command or code",
           "passes a value from the request to something that runs commands or code, which lets a caller take over the server")
    jscs.check(label, path, code, add, sid, jp, tainted, _from_request)          # the checks the other languages already had
    report(found(DISGUISED), "High", "WEB-BD-003", "Hidden or disguised code", "decodes text and runs it, which hides what the code does")
    if len(OBFUSCATED.findall(code)) >= 15:
        report(found(OBFUSCATED)[:1], "High", "WEB-BD-003", "Hidden or disguised code",
               "looks deliberately scrambled", "If it is a bundled library, confirm where it came from.", "scrambled")
    order = [m.start() for m in HIDDEN_ORDER.finditer(raw)]
    if order:
        add("High", "WEB-BD-003", "Hidden or disguised code", f"{label} contains invisible characters that change the order code is shown in "
            f"({_lines(raw, order)}). Check that it does what it appears to do.", sid, [*jp, "order"])
    shell = found(REVERSE_SHELL)
    if OPENS_SOCKET.search(code):
        shell += found(STARTS_SHELL)
    report(shell, "High", "WEB-BD-004", "Suspicious outside connection or install step",
           "looks like it can connect a command shell to another computer", key="shell")
    hosts = sorted({m.group(0).lower() for m in COLLECTOR.finditer(code)})
    if hosts:
        add("Medium", "WEB-BD-004", "Suspicious outside connection or install step",
            f"{label} sends to a tunnel, chat hook or request-collecting service: {_listed(hosts)}. Confirm it is expected.", sid, [*jp, "collector"])


# ---- guidance -------------------------------------------------------------------------------------------------------------
FIXES = {
    "WEB-SQL-001": ["Use query parameters: keep the SQL text fixed and pass values separately.",
                    "For names that cannot be parameters, such as a sort column, pick from a fixed list of allowed values."],
    "WEB-SQL-002": ["Use query parameters or the database library's safe query builder.",
                    "Confirm where each added value comes from; check it against an allowed list if it cannot be a parameter."],
    "WEB-SQL-003": ["Build the query from named fields after checking their types, and do not use $where."],
    "WEB-API-001": ["Send keys and tokens in a header such as Authorization, over HTTPS."],
    "WEB-API-002": ["Verify the signature with a fixed list of algorithms, and check expiry, issuer and audience."],
    "WEB-API-003": ["Require a signed-in user and check their permission for this action, or confirm that a global check covers it."],
    "WEB-API-004": ["Do not call addresses supplied by the caller. Map an allowed name to a fixed address, and block internal networks."],
    "WEB-BD-001": ["Find out who added this and why. Remove fixed passwords, magic values and bypass switches.",
                   "If it reached a shared or live system, treat it as a possible incident: change credentials and review access logs."],
    "WEB-BD-002": ["Remove the feature, or run only fixed commands with checked arguments passed as a list.",
                   "If nobody can explain it, treat it as a possible incident and review the server."],
    "WEB-BD-003": ["Replace it with readable code. Find out where it came from before releasing.",
                   "If nobody can explain it, treat it as a possible incident."],
    "WEB-BD-004": ["Confirm the destination or command is expected and approved; otherwise remove it.",
                   "If nobody can explain it, treat it as a possible incident and change any exposed credentials."],
}
EXAMPLES = {
    "WEB-SQL-001": {"before": 'db.query("SELECT * FROM users WHERE id = " + req.query.id)',
                    "after": 'db.query("SELECT * FROM users WHERE id = $1", [req.query.id])'},
    "WEB-API-001": {"before": "fetch(`https://api.example.com/items?api_key=${key}`)",
                    "after": "fetch('https://api.example.com/items', { headers: { Authorization: `Bearer ${key}` } })"},
}
ALTERNATIVES = {
    "WEB-SQL-001": ("Use a stored query", "Call a stored procedure or ORM method that takes parameters and builds no SQL from text."),
    "WEB-SQL-002": ("Use an ORM", "Let an ORM or query builder create the statement from values."),
    "WEB-SQL-003": ("Check against a schema", "Validate the request with a schema that rejects objects where text is expected."),
    "WEB-API-001": ("Use short-lived links", "Where only a link works, sign it for one item and a short time."),
    "WEB-API-002": ("Use the identity provider's library", "Let the provider's maintained middleware validate tokens."),
    "WEB-API-003": ("Require sign-in by default", "Protect everything globally and mark the few public actions."),
    "WEB-API-004": ("Send calls through a gateway", "Use an outbound proxy that allows only approved destinations."),
    "WEB-BD-001": ("Use a real emergency account", "Give emergency access through the identity provider, with multi-factor sign-in and alerts."),
    "WEB-BD-002": ("Use a job queue", "Let callers choose from named tasks that a worker runs."),
    "WEB-BD-003": ("Use the published package", "Install the library from its official source at a fixed version."),
    "WEB-BD-004": ("Limit outbound traffic", "Allow the server to connect only to approved destinations."),
}
