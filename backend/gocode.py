"""Security checks of Go web code (net/http, Gin, Echo, Fiber, chi, gorilla/mux, GORM).

The file (with comments removed) is split into functions by matching braces; closures such as Gin handlers stay inside the
function that registers them. Request data (r.URL.Query(), r.FormValue(), mux.Vars(r), chi.URLParam(), c.Query(), c.Param(),
and values decoded from r.Body or bound with c.Bind/ShouldBindJSON) is followed through :=, = and += inside the function.
strconv.Atoi(), filepath.Base(), html.EscapeString() and similar calls end the trace. Go's standard library has no unsafe object
loading and its XML parser does not fetch outside entities, so those checks do not apply. Nothing is built, run or sent.
"""
import re

from modeldriven import _listed

GO_FILE = re.compile(r"(?i)\.go$")
SOURCE = re.compile(r"\b\w+\.URL\.(?:Query\(\)|RawQuery|Path)|\b\w+\.(?:FormValue|PostFormValue|FormFile)\s*\(|\b\w+\.(?:Form|PostForm|MultipartForm)\b|"
                    r"\b\w+\.Header\.(?:Get|Values)\s*\(|\b\w+\.Cookie\s*\(|\bmux\.Vars\s*\(|\bchi\.URLParam\s*\(|\b\w+\.PathValue\s*\(|"
                    r"\b\w+\.(?:Query|DefaultQuery|QueryArray|QueryMap|Param|Params|PostForm|DefaultPostForm|GetHeader|FormValue|QueryParam|"
                    r"QueryParams|Cookies|GetRawData|Body|BodyParser)\s*\(|\bio(?:util)?\.ReadAll\s*\(\s*\w+\.Body|\bos\.Args\b")
BIND_INTO = re.compile(r"(?:\.Decode|\.Bind\w*|\.ShouldBind\w*|\.BodyParser|json\.Unmarshal|xml\.Unmarshal|yaml\.Unmarshal)\s*\(\s*(?:[^,()]*(?:\([^()]*\))?[^,()]*,\s*)?&(\w+)")
CLEANERS = re.compile(r"^\s*(?:strconv\.(?:Atoi|ParseInt|ParseUint|ParseFloat|ParseBool)|uuid\.(?:Parse|MustParse)|filepath\.Base|path\.Base|"
                      r"html\.EscapeString|url\.(?:QueryEscape|PathEscape)|template\.(?:HTMLEscapeString|JSEscapeString)|len)\s*\(")
FUNC = re.compile(r"\bfunc\s*(?:\((?:[^()]|\([^()]*\))*\)\s*)?(?P<name>\w+)\s*(?:\[[^\]]*\])?\s*\((?P<params>(?:[^()]|\([^()]*\))*)\)[^{\n]*\{")
SQL = re.compile(r"\.(?:Query|QueryRow|Exec|QueryContext|QueryRowContext|ExecContext|Prepare|PrepareContext|Raw|Select|Get|NamedExec|Queryx|QueryRowx|"
                 r"Where|Order|Having|Joins|Group)\s*\(")
COMMAND = re.compile(r"\bexec\.Command(?:Context)?\s*\(")
OUTSIDE = re.compile(r"\bhttp\.(?:Get|Post|Head|PostForm)\s*\(|\bhttp\.NewRequest(?:WithContext)?\s*\(|\b\w+\.(?:Get|Post|Head)\s*\((?=[^)]*(?:url|URL|addr|target|link|endpoint))|"
                     r"\bresty\.\w+\(\)\.R\(\)\.\w+\s*\(|\.SetURL\s*\(")
FILES = re.compile(r"\bos\.(?:Open|OpenFile|ReadFile|Create|WriteFile|Remove|RemoveAll|ReadDir|Stat)\s*\(|\bioutil\.(?:ReadFile|WriteFile|ReadDir)\s*\(|"
                   r"\bhttp\.ServeFile\s*\(|\b\w+\.(?:File|Attachment|SendFile|FileAttachment)\s*\(")
REDIRECT = re.compile(r"\bhttp\.Redirect\s*\(|\b\w+\.Redirect\s*\(")
HTML_OUT = re.compile(r"\bfmt\.Fprint(?:f|ln)?\s*\((?=\s*w\b)|\bio\.WriteString\s*\((?=\s*w\b)|\bw\.Write\s*\(|\btemplate\.HTML\s*\(|\b\w+\.(?:HTML|String)\s*\(\s*(?:http\.StatusOK|200)\s*,")
TEMPLATE_PARSE = re.compile(r"\btemplate\.(?:New\s*\([^)]*\)\s*\.\s*)?Parse\s*\(|\b(?:t|tmpl|tpl|templ)\w*\s*\.\s*Parse\s*\(")
LOGGING = re.compile(r"\blog\.(?:Print|Printf|Println|Fatal|Fatalf|Panic|Panicf)\s*\(|\b(?:logger|log|zap|logrus|slog)\.(?:Info|Infof|Debug|Debugf|Warn|Warnf|"
                     r"Error|Errorf|With|WithField|WithFields)\s*\(|\bfmt\.Print(?:f|ln)?\s*\(")
SECRET_NAME = re.compile(r"(?i)(password|passwd|pwd|passphrase|secret|token|apikey|api_key|accesskey|privatekey|cardnumber|cvv)")
NOT_SECRET = re.compile(r"(?i)(id|ids|count|len|length|url|uri|type|name|field|hash|hashed|expiry|expires|header|key\w*func)$")
TOKEN_WORD = re.compile(r"(?i)token|secret|password|passwd|otp|nonce|salt|session|apikey|reset|verification|code|key")
TLS_OFF = re.compile(r"\bInsecureSkipVerify\s*:\s*true\b|\bMinVersion\s*:\s*tls\.Version(?:SSL30|TLS10|TLS11)\b")
TOKEN_UNCHECKED = re.compile(r"\bParseUnverified\s*\(|\bjwt\.Parse\s*\([^)]*,\s*nil\s*\)|\bSigningMethodNone\b|UnsafeAllowNoneSignatureType")
JWT_PARSE = re.compile(r"\bjwt\.Parse(?:WithClaims)?\s*\(")
WEAK_HASH = re.compile(r"\b(?:md5\.(?:Sum|New)|sha1\.(?:Sum|New)|sha256\.(?:Sum256|New)|sha512\.(?:Sum512|New))\s*\(")
WEAK_CIPHER = re.compile(r"\bdes\.New(?:TripleDES)?Cipher\s*\(|\brc4\.NewCipher\s*\(|\bblowfish\.NewCipher\s*\(")
CORS_ANY = re.compile(r"Header\(\)\.(?:Set|Add)\s*\(\s*\"Access-Control-Allow-Origin\"\s*,\s*\"\*\"|\bcors\.AllowAll\s*\(\s*\)|AllowOrigins\s*:\s*\[\]string\s*\{\s*\"\*\"|"
                      r"AllowAllOrigins\s*:\s*true|AllowOrigins\s*:\s*\"\*\"")
DEBUG = re.compile(r"\bgin\.SetMode\s*\(\s*gin\.DebugMode\s*\)|_\s+\"net/http/pprof\"|\.Debug\s*=\s*true\b|\bfiber\.Config\s*\{[^}]*EnablePrintRoutes\s*:\s*true")
FIXED_LOGIN = re.compile(r"\b(\w*(?:[Pp]assword|[Pp]asswd|[Pp]wd|[Ss]ecret|[Tt]oken|[Aa]pi[Kk]ey)\w*)\s*==\s*\"([^\"\n]{3,200})\"|"
                         r"\"([^\"\n]{3,200})\"\s*==\s*(\w*(?:[Pp]assword|[Pp]asswd|[Pp]wd|[Ss]ecret|[Tt]oken|[Aa]pi[Kk]ey)\w*)\b")
WRITE_ROUTE = re.compile(r"\.(?:POST|PUT|PATCH|DELETE|Post|Put|Patch|Delete)\s*\(\s*\"([^\"]*)\"|\.HandleFunc\s*\(\s*\"(?:POST|PUT|PATCH|DELETE)\s+([^\"]*)\"|"
                         r"\.HandleFunc\s*\(\s*\"([^\"]*)\"[^\n]*\.Methods\s*\([^)]*\"(?:POST|PUT|PATCH|DELETE)\"")
AUTH_USE = re.compile(r"(?i)\.Use\s*\([^)]*(?:auth|jwt|token|session|login|require|guard|oauth|keycloak|casbin)|"
                      r"\b(?:auth|jwt|requireAuth|authMiddleware|AuthRequired|RequireLogin|protected)\w*\s*\(")
OPEN_ROUTE = re.compile(r"(?i)log-?in|log-?out|sign-?in|sign-?up|register|forgot|reset|webhook|callback|/auth\b|/token\b|health|/public")


def _close(code: str, start: int, opening: str = "(", closing: str = ")") -> int:
    depth, i, quote = 0, start, ""
    while i < len(code):
        c = code[i]
        if quote:
            if c == "\\" and quote != "`":
                i += 1
            elif c == quote:
                quote = ""
        elif c in "\"'`":
            quote = c
        elif c == opening:
            depth += 1
        elif c == closing:
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return len(code)


def _args(code: str, m: re.Match) -> list[str]:
    """The arguments of the call the match ends in, split at top-level commas."""
    start = m.end() - 1
    inner = code[start + 1:_close(code, start) - 1]
    out, depth, cur, quote = [], 0, "", ""
    for c in inner:
        if quote:
            cur += c
            if c == quote:
                quote = ""
            continue
        if c in "\"'`":
            quote = c
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == "," and depth == 0:
            out.append(cur)
            cur = ""
            continue
        cur += c
    if cur.strip():
        out.append(cur)
    return out


def _built(expr: str) -> bool:
    return bool(re.search(r"\"[^\"\n]*\"\s*\+\s*[\w(]|[\w)\]]\s*\+\s*\"|`[^`]*`\s*\+|\bfmt\.Sprint(?:f|ln)?\s*\(|\bstrings\.Join\s*\(|\.WriteString\s*\(", expr))


class _Func:
    def __init__(self):
        self.tainted, self.built = set(), {}

    def dirty(self, expr: str) -> bool:
        if CLEANERS.match(expr):
            return False
        if SOURCE.search(expr):
            return True
        return any(re.search(rf"(?<![\w.]){re.escape(n)}\b", expr) for n in self.tainted)

    def walk(self, body: str) -> None:
        for stmt in re.split(r"\n|;|\{|\}", body):
            for m in BIND_INTO.finditer(stmt):
                if self.dirty(stmt) or re.search(r"\.Body\b|\bc\.\w*Bind|\.BodyParser", stmt):
                    self.tainted.add(m.group(1))
            m = re.match(r"\s*var\s+(\w+)(?:\s+[\w.\[\]*]+)?\s*(=)(?!=)\s*([\s\S]+)$", stmt) or \
                re.match(r"\s*(\w+(?:\s*,\s*\w+)*)\s*(:=|\+=|=)(?!=)\s*([\s\S]+)$", stmt)
            if not m:
                continue
            names = [n.strip() for n in m.group(1).split(",") if re.fullmatch(r"\s*\w+\s*", n) and n.strip() != "_"]
            op, expr = m.group(2), m.group(3)
            dirty = self.dirty(expr) or (op == "+=" and any(n in self.tainted for n in names))
            for name in names[:1] if CLEANERS.match(expr) else names:
                if dirty:
                    self.tainted.add(name)
                elif op != "+=":
                    self.tainted.discard(name)
                if _built(expr) or (op == "+=" and name in self.built):
                    self.built[name] = name in self.tainted
                elif op != "+=" and name in self.built:
                    del self.built[name]


def _funcs(code: str):
    for m in FUNC.finditer(code):
        brace = m.end() - 1
        yield m.group("name"), code[brace + 1:_close(code, brace, "{", "}") - 1], brace + 1


def check(label: str, path: str, code: str, add, sid: str, jp: list) -> None:
    """code: the file with comments blanked out (line numbers kept)."""
    hits: dict[tuple[str, str], list] = {}
    math_rand = bool(re.search(r"\"math/rand(?:/v2)?\"", code)) and not re.search(r"\bcrand\b|\"crypto/rand\"\s*\n[^)]*\"math/rand\"", code) or \
        bool(re.search(r"\bmrand\s+\"math/rand", code))

    def hit(rule: str, severity: str, at: int, what: str) -> None:
        hits.setdefault((rule, severity), []).append((code.count("\n", 0, at) + 1, what))

    for name, body, offset in _funcs(code):
        flow = _Func()
        flow.walk(body)

        def calls(rx):
            for m in rx.finditer(body):
                if m.group(0).rstrip().endswith("("):
                    yield m, _args(body, m)

        for m, a in calls(SQL):
            q = a[1] if m.group(0).strip(" .(").endswith("Context") and len(a) > 1 else (a[0] if a else "")
            plain = q.strip()
            name_built = re.fullmatch(r"\w+", plain) and plain in flow.built
            if _built(q) or name_built:
                if flow.dirty(q) or (name_built and flow.built[plain]):
                    hit("WEB-SQL-001", "High", offset + m.start(), f"{m.group(0).strip(' .(')}() with request data")
                elif not m.group(0).strip(" .(") in ("Get", "Select", "Group") or "SELECT" in q.upper():
                    hit("WEB-SQL-002", "Medium", offset + m.start(), f"{m.group(0).strip(' .(')}() with a query put together from text")
        for m, a in calls(COMMAND):
            parts = a[1:] if m.group(0).strip().startswith("exec.CommandContext") else a
            if not parts:
                continue
            program, rest = parts[0], parts[1:]
            shell = re.fullmatch(r"\s*\"(?:/bin/)?(?:ba|z)?sh\"\s*|\s*\"cmd(?:\.exe)?\"\s*|\s*\"powershell(?:\.exe)?\"\s*", program) and \
                any(re.fullmatch(r"\s*\"(?:-c|/c|-Command)\"\s*", r) for r in rest)
            if flow.dirty(program) or (shell and any(flow.dirty(r) for r in rest)):
                hit("WEB-BD-002", "High", offset + m.start(), "a command run with request data")
            elif shell and any(_built(r) or re.fullmatch(r"\s*\w+\s*", r) for r in rest if not re.fullmatch(r"\s*\"[^\"]*\"\s*", r)):
                hit("WEB-CODE-011", "Medium", offset + m.start(), "a shell command put together from text")
        for m, a in calls(OUTSIDE):
            target = a[1] if "NewRequest" in m.group(0) and "WithContext" not in m.group(0) and len(a) > 1 else \
                a[2] if "WithContext" in m.group(0) and len(a) > 2 else (a[0] if a else "")
            if flow.dirty(target):
                hit("WEB-API-004", "High", offset + m.start(), f"{m.group(0).strip(' .(')} to an address from the request")
        validated = bool(re.search(r"strings\.HasPrefix\s*\(\s*filepath\.Clean|filepath\.Rel\s*\(|filepath\.IsLocal\s*\(|\.\.\"\s*\)", body))
        for m, a in calls(FILES):
            target = a[2] if "ServeFile" in m.group(0) and len(a) > 2 else (a[0] if a else "")
            if flow.dirty(target) and not validated:
                hit("WEB-CODE-003", "High", offset + m.start(), f"{m.group(0).strip(' .(')}() with a path from the request")
        for m, a in calls(REDIRECT):
            target = a[2] if m.group(0).startswith("http.Redirect") and len(a) > 2 else (a[1] if len(a) > 1 else (a[0] if a else ""))
            if flow.dirty(target):
                hit("WEB-CODE-007", "Medium", offset + m.start(), "a redirect to an address from the request")
        for m, a in calls(HTML_OUT):
            text = ",".join(a)
            if (m.group(0).startswith("template.HTML") and flow.dirty(text)) or ("<" in text and flow.dirty(text)):
                hit("WEB-JS-002", "Medium", offset + m.start(), "request data written into the page without escaping")
        for m, a in calls(TEMPLATE_PARSE):
            if a and flow.dirty(a[0]):
                hit("WEB-BD-002", "High", offset + m.start(), "a template built from request data (template injection)")
        for m, a in calls(LOGGING):
            words = [w for w in re.findall(r"(?<![\"\w.])([A-Za-z_]\w*)\b(?![\"(])", re.sub(r"\"(?:\\.|[^\"\\])*\"|`[^`]*`", "\"\"", ",".join(a)))
                     if SECRET_NAME.search(w) and not NOT_SECRET.search(w)]
            if words:
                hit("WEB-CODE-008", "Medium", offset + m.start(), f"a log line includes {words[0]}")
        if math_rand:
            for m in re.finditer(r"\b(?:rand|mrand)\.(?:Int|Intn|Int63|Int31|Int31n|Int63n|Uint32|Uint64|Float64|Read|Perm|IntN|N)\s*\(", body):
                stmt = body[max(body.rfind("\n", 0, m.start()), 0):m.start()]
                target = re.search(r"(\w+)\s*(?:\[[^\]]*\])?\s*:?=\s*[^=]*$", stmt)
                if (target and TOKEN_WORD.search(target.group(1))) or re.search(r"(?i)(?:token|password|otp|code|secret|key)", name):
                    hit("WEB-CODE-006", "Medium", offset + m.start(), f"math/rand used for {target.group(1) if target else name + '()'}")

    for rx, rule, severity, what in (
            (TLS_OFF, "WEB-NET-002", "High", "certificate checking is turned off or an old TLS version is allowed"),
            (TOKEN_UNCHECKED, "WEB-API-002", "High", "a token is read without checking its signature"),
            (WEAK_CIPHER, "WEB-CODE-005", "Medium", "a weak cipher (DES, RC4 or Blowfish) is used"),
            (CORS_ANY, "WEB-CORS-001", "Medium", "every website is allowed to call the server"),
            (DEBUG, "WEB-CODE-004", "Medium", "debug mode or the pprof profiler is on")):
        for m in rx.finditer(code):
            hit(rule, severity, m.start(), what)
    if JWT_PARSE.search(code) and not re.search(r"\.Method\.\(\s*\*jwt\.SigningMethod|WithValidMethods|\.Alg\(\)\s*!=|SigningMethodHS256\s*!=|\.Method\s*!=", code):
        hit("WEB-API-002", "High", JWT_PARSE.search(code).start(), "jwt.Parse() is used without checking the signing method (algorithm confusion)")
    for m in WEAK_HASH.finditer(code):
        near = code[max(0, m.start() - 200):m.end() + 200]
        if re.search(r"(?i)pass(word|wd)?|pwd", near):
            hit("WEB-CODE-005", "Medium", m.start(), "a fast hash is used for a password (use bcrypt or argon2)")
    for m in FIXED_LOGIN.finditer(code):
        hit("WEB-BD-001", "High", m.start(), f"{m.group(1) or m.group(4)} compared with a fixed text")
    if not AUTH_USE.search(code):
        for m in WRITE_ROUTE.finditer(code):
            route = m.group(1) or m.group(2) or m.group(3) or ""
            line = code[code.rfind("\n", 0, m.start()) + 1:code.find("\n", m.end())]
            if not OPEN_ROUTE.search(route) and not re.search(r"(?i)auth|jwt|require|protect", line):
                hit("WEB-API-003", "Medium", m.start(), f"{m.group(0).split('(')[0].strip('.')} {route}".strip())

    titles = {"WEB-SQL-001": "Database query built from request input", "WEB-SQL-002": "Database query built by joining text",
              "WEB-BD-002": "Request input run as a command or code", "WEB-BD-001": "Possible hidden sign-in or bypass",
              "WEB-JS-002": "Unescaped HTML inserted into the page", "WEB-API-002": "Sign-in token not properly checked",
              "WEB-API-003": "API action with no visible sign-in check", "WEB-API-004": "Server calls an address chosen by the caller",
              "WEB-NET-002": "TLS certificate checking disabled", "WEB-CORS-001": "Any website allowed to call the server",
              "WEB-CODE-003": "File path taken from the request", "WEB-CODE-004": "Debug mode or unsafe framework setting",
              "WEB-CODE-005": "Weak hashing or encryption", "WEB-CODE-006": "Predictable random value used for a secret",
              "WEB-CODE-007": "Redirect to an address from the request", "WEB-CODE-008": "Secret written to a log",
              "WEB-CODE-011": "Shell command built from text"}
    for (rule, severity), found in sorted(hits.items()):
        found = sorted(set(found))
        lines = ", ".join(str(n) for n, _ in found[:6])
        whats = list(dict.fromkeys(w for _, w in found))
        add(severity, rule, titles[rule], f"{label}: {_listed(whats, 4)} (line{'s' if len(found) > 1 else ''} {lines}).", sid, [*jp, "go", rule, severity.lower()])
