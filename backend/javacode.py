"""Security checks of Java web code (Spring, Jakarta/Java EE servlets and plain Java) and Spring settings files.

Java cannot be parsed with Python's own tools, so the file (with comments removed) is split into methods by matching braces. In
each method, request data is marked: parameters annotated @RequestParam, @PathVariable, @RequestBody, @RequestHeader or
@CookieValue, and calls such as request.getParameter(). It is then followed through assignments to the calls where it is used.
Parsing numbers or file names (Integer.parseInt, FilenameUtils.getName...) ends the trace. Values passed between methods, files or
fields are not followed. Nothing is compiled, run or sent.
"""
import re

from modeldriven import _listed

JAVA_FILE = re.compile(r"(?i)\.java$")
SPRING_CONFIG = re.compile(r"(?i)(^|/)(application|bootstrap)(-[\w\-]+)?\.(properties|ya?ml)$")

SOURCE = re.compile(r"\b\w+\s*\.\s*(?:getParameter|getParameterValues|getParameterMap|getHeader|getHeaders|getQueryString|getRequestURI|"
                    r"getCookies|getInputStream|getReader|getPathInfo|getPart|getParts)\s*\(|\bSystem\.getenv\s*\(\s*\)|\bargs\s*\[")
PARAM_SOURCE = re.compile(r"@(?:RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue|ModelAttribute|RequestPart|MatrixVariable|"
                          r"QueryParam|PathParam|FormParam|HeaderParam)\b")
CLEANERS = re.compile(r"^\s*(?:Integer\.parseInt|Integer\.valueOf|Long\.parseLong|Long\.valueOf|Double\.parseDouble|UUID\.fromString|"
                      r"Boolean\.parseBoolean|FilenameUtils\.getName|HtmlUtils\.htmlEscape|StringEscapeUtils\.escape\w+|Encode\.for\w+|"
                      r"ESAPI\.encoder\(\)\.\w+|Jsoup\.clean)\s*\(")
METHOD = re.compile(r"(?P<annotations>(?:@[\w.]+(?:\s*\((?:[^()]|\([^()]*\))*\))?\s*)*)"
                    r"(?:(?:public|protected|private|static|final|synchronized|abstract|default)\s+)*"
                    r"(?:<[^<>]+>\s+)?[\w.<>\[\],?\s]+?\s+(?P<name>\w+)\s*\((?P<params>(?:[^()]|\([^()]*\))*)\)\s*(?:throws\s+[\w.,\s]+)?\{")
KEYWORDS = {"if", "for", "while", "switch", "catch", "synchronized", "return", "new", "else", "try", "do"}
WRITE_MAPPING = re.compile(r"@(?:PostMapping|PutMapping|PatchMapping|DeleteMapping)\b|@RequestMapping\s*\([^)]*RequestMethod\.(?:POST|PUT|PATCH|DELETE)|@(?:POST|PUT|DELETE|PATCH)\b")
ROUTE_MAPPING = re.compile(r"@(?:GetMapping|PostMapping|PutMapping|PatchMapping|DeleteMapping|RequestMapping|GET|POST|PUT|DELETE|PATCH|Path)\b")
GUARD = re.compile(r"@(?:PreAuthorize|PostAuthorize|Secured|RolesAllowed|DenyAll)\b|SecurityContextHolder|@AuthenticationPrincipal|Principal\s+\w+|"
                   r"isAuthenticated|hasRole|hasAuthority|getUserPrincipal|getRemoteUser|isUserInRole")
OPEN_ROUTE = re.compile(r"(?i)log-?in|log-?out|sign-?in|sign-?up|register|forgot|reset|webhook|callback|/auth\b|/token\b|health|/public")
SECRET_NAME = re.compile(r"(?i)(password|passwd|pwd|passphrase|secret|token|apikey|api_key|accesskey|privatekey|cardnumber|cvv|ssn)")
NOT_SECRET = re.compile(r"(?i)(id|ids|count|length|len|url|uri|type|name|field|label|hash|hashed|policy|expiry|expires|encoder|service|repository|header|param)$")

SQL_SINKS = re.compile(r"\.(?:executeQuery|executeUpdate|execute|addBatch|prepareStatement|prepareCall|createQuery|createNativeQuery|createSQLQuery|"
                       r"queryForObject|queryForList|queryForMap|queryForRowSet|query|update|batchUpdate)\s*\(")
COMMANDS = re.compile(r"\bRuntime\.getRuntime\(\)\s*\.\s*exec\s*\(|\bnew\s+ProcessBuilder\s*\(|\.command\s*\(")
SCRIPT = re.compile(r"\.eval\s*\(|\bnew\s+SpelExpressionParser\(\)\s*\.\s*parseExpression\s*\(|\.parseExpression\s*\(|\bOgnl\.getValue\s*\(|"
                    r"\bMVEL\.eval\s*\(|\bGroovyShell\(\)\s*\.\s*evaluate\s*\(")
DESERIALIZE = re.compile(r"\bnew\s+ObjectInputStream\s*\(|\.readObject\s*\(\s*\)|\bnew\s+XMLDecoder\s*\(|\.fromXML\s*\(|\benableDefaultTyping\s*\(|"
                         r"\bactivateDefaultTyping\s*\(|@JsonTypeInfo\s*\(\s*use\s*=\s*JsonTypeInfo\.Id\.CLASS|\bSerializationUtils\.deserialize\s*\(|"
                         r"\bnew\s+Yaml\s*\(\s*\)\s*\.\s*load\s*\(|\byaml\.load\s*\(|\bHessianInput\b|\bBurlapInput\b|\bKryo\(\)")
OUTSIDE = re.compile(r"\bnew\s+URL\s*\(|\bURI\.create\s*\(|\.(?:getForObject|getForEntity|postForObject|postForEntity|exchange|patchForObject|"
                     r"put|delete)\s*\(|\.uri\s*\(|\bJsoup\.connect\s*\(|\bHttpRequest\.newBuilder\s*\(|\bnew\s+HttpGet\s*\(|\bnew\s+HttpPost\s*\(")
FILES = re.compile(r"\bnew\s+(?:File|FileInputStream|FileOutputStream|FileReader|FileWriter|RandomAccessFile)\s*\(|\bPaths\.get\s*\(|\bPath\.of\s*\(|"
                   r"\bFiles\.(?:readAllBytes|readAllLines|readString|lines|newInputStream|newOutputStream|write|delete|copy|move)\s*\(|"
                   r"\bnew\s+(?:FileSystemResource|UrlResource)\s*\(|\.getResourceAsStream\s*\(")
REDIRECT = re.compile(r"\.sendRedirect\s*\(|\bnew\s+RedirectView\s*\(|\bResponseEntity\.status\(\s*HttpStatus\.FOUND\)|\"redirect:\"\s*\+")
WRITES_HTML = re.compile(r"\.getWriter\(\)\s*\.\s*(?:write|print|println|printf|append)\s*\(|\bout\.(?:print|println|write)\s*\(")
LOGGING = re.compile(r"\b(?:log|logger|LOG|LOGGER|Log)\s*\.\s*(?:trace|debug|info|warn|error|fatal)\s*\(|\bSystem\.(?:out|err)\.print(?:ln|f)?\s*\(")
TLS_OFF = re.compile(r"\bNoopHostnameVerifier\b|\bTrustAllStrategy\b|\bTrustSelfSignedStrategy\b|\bALLOW_ALL_HOSTNAME_VERIFIER\b|"
                     r"set(?:Default)?HostnameVerifier\s*\(\s*\(?\s*\w*\s*,?\s*\w*\s*\)?\s*->\s*true|"
                     r"verify\s*\(\s*String\s+\w+\s*,\s*SSLSession\s+\w+\s*\)\s*\{\s*return\s+true|"
                     r"checkServerTrusted\s*\([^)]*\)\s*(?:throws\s+[\w.,\s]+)?\{\s*\}|InsecureTrustManagerFactory")
TOKEN_UNCHECKED = re.compile(r"\bJWT\.decode\s*\(|\.parseClaimsJwt\s*\(|\bJwts\.parser\(\)(?:(?!setSigningKey|verifyWith|parseClaimsJws|parseSignedClaims).){0,200}?\.parse\s*\(|"
                             r"\bnew\s+JWSHeader\s*\(\s*JWSAlgorithm\.NONE|\bAlgorithm\.none\(\)|\.setSigningKey\s*\(\s*\"[^\"]{0,40}\"\s*\)")
WEAK_HASH = re.compile(r"\bMessageDigest\.getInstance\s*\(\s*\"(?:MD5|MD2|SHA-?1|SHA-?256|SHA-?512)\"|\bDigestUtils\.(?:md5|sha1|sha256|sha512)(?:Hex)?\s*\(|"
                       r"\bMd5PasswordEncoder\b|\bShaPasswordEncoder\b|\bNoOpPasswordEncoder\b|\bStandardPasswordEncoder\b")
WEAK_CIPHER = re.compile(r"\bCipher\.getInstance\s*\(\s*\"(?:(?:DES|DESede|TripleDES|3DES|RC2|RC4|ARCFOUR|Blowfish)(?:/[^\"]*)?|AES|[^\"]*/ECB/[^\"]*)\"")
PREDICTABLE = re.compile(r"\bnew\s+Random\s*\(|\bMath\.random\s*\(|\bThreadLocalRandom\.current\s*\(\)|\bRandomStringUtils\.random(?:Alphanumeric|Numeric|Alphabetic)?\s*\(")
TOKEN_WORD = re.compile(r"(?i)token|secret|password|passwd|otp|nonce|salt|session|apikey|reset|verification|code|key")
CSRF_OFF = re.compile(r"\.csrf\s*\(\s*\)\s*\.\s*disable\s*\(|\.csrf\s*\(\s*(?:AbstractHttpConfigurer::disable|\w+\s*->\s*\w+\.disable\s*\(\s*\))|\bCsrfConfigurer::disable")
PERMIT_ALL = re.compile(r"\.anyRequest\s*\(\s*\)\s*\.\s*permitAll\s*\(|\.(?:requestMatchers|antMatchers|mvcMatchers)\s*\(\s*\"/(?:\*\*|admin[^\"]*|api/\*\*)\"\s*\)\s*\.\s*permitAll|"
                        r"\.(?:requestMatchers|antMatchers)\s*\(\s*\"/\*\*\"\s*\)\s*\.\s*permitAll|web\.ignoring\s*\(\s*\)\s*\.\s*(?:antMatchers|requestMatchers)\s*\(\s*\"/\*\*\"")
CORS_ANY = re.compile(r"@CrossOrigin\b(?!\s*\(\s*(?:origins|value)\s*=\s*\"(?!\*)[^\"]+\")|\.allowedOrigins\s*\(\s*\"\*\"|\.addAllowedOrigin\s*\(\s*\"\*\"|"
                      r"setAllowedOrigins\s*\(\s*(?:List\.of|Arrays\.asList|Collections\.singletonList)\s*\(\s*\"\*\"|\.allowedOriginPatterns\s*\(\s*\"\*\"")
XML_FACTORY = re.compile(r"\b(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory|SchemaFactory|SAXReader|SAXBuilder|XMLReaderFactory)\b"
                         r"[\s\S]{0,60}?\.\s*(?:newInstance|newFactory|newDefaultFactory|createXMLReader)\s*\(|\bnew\s+(?:SAXReader|SAXBuilder)\s*\(")
XML_SAFE = re.compile(r"disallow-doctype-decl|FEATURE_SECURE_PROCESSING|ACCESS_EXTERNAL_DTD|SUPPORT_DTD\s*,\s*false|IS_SUPPORTING_EXTERNAL_ENTITIES\s*,\s*false|"
                      r"external-general-entities\"\s*,\s*false|setExpandEntityReferences\s*\(\s*false")
FIXED_LOGIN = re.compile(r"\b(\w*(?:password|passwd|pwd|secret|token|apiKey|apikey)\w*)\s*\.\s*equals(?:IgnoreCase)?\s*\(\s*\"([^\"\n]{3,200})\"\s*\)|"
                         r"\"([^\"\n]{3,200})\"\s*\.\s*equals(?:IgnoreCase)?\s*\(\s*(\w*(?:password|passwd|pwd|secret|token|apiKey|apikey)\w*)\s*\)", re.I)
CONFIG_RISKS = (
    (re.compile(r"(?im)^\s*server\.error\.include-(?:stacktrace|exception|message)\s*[=:]\s*(?:always|true|on_param)\b"), "error answers include stack traces"),
    (re.compile(r"(?im)^\s*spring\.h2\.console\.enabled\s*[=:]\s*true\b"), "the H2 database console is on"),
    (re.compile(r"(?im)^\s*management\.endpoints\.web\.exposure\.include\s*[=:]\s*[\"']?\*"), "every Actuator endpoint is exposed (heap dumps, environment, shutdown)"),
    (re.compile(r"(?im)^\s*management\.endpoint\.(?:env|heapdump|shutdown|threaddump)\.enabled\s*[=:]\s*true\b"), "a sensitive Actuator endpoint is turned on"),
    (re.compile(r"(?im)^\s*(?:debug|trace)\s*[=:]\s*true\b"), "debug or trace mode is on"),
    (re.compile(r"(?im)^\s*server\.servlet\.session\.cookie\.(?:secure|http-only)\s*[=:]\s*false\b"), "session cookies are not Secure or HttpOnly"),
    (re.compile(r"(?im)^\s*spring\.jpa\.show-sql\s*[=:]\s*true\b"), "every SQL statement is written to the log"),
)


def _close(code: str, start: int, opening: str = "(", closing: str = ")") -> int:
    """Index just after the bracket that closes the one at code[start]."""
    depth, i, quote = 0, start, ""
    while i < len(code):
        c = code[i]
        if quote:
            if c == "\\":
                i += 1
            elif c == quote:
                quote = ""
        elif c in "\"'":
            quote = c
        elif c == opening:
            depth += 1
        elif c == closing:
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return len(code)


def _args(code: str, m: re.Match) -> str:
    """The text between the brackets of the call that the match ends in."""
    start = m.end() - 1
    return code[start + 1:_close(code, start) - 1]


def _built(expr: str) -> bool:
    """Text put together at run time: "..." + value, String.format, .formatted() or a StringBuilder."""
    return bool(re.search(r"\"[^\"\n]*\"\s*\+\s*[\w(]|[\w)]\s*\+\s*\"|\bString\.format\s*\(|\.formatted\s*\(|\.append\s*\(", expr))


class _Method:
    def __init__(self, tainted: set[str], uses_request: bool):
        self.tainted, self.built = set(tainted), {}
        self.uses_request = uses_request

    def dirty(self, expr: str) -> bool:
        if CLEANERS.match(expr) or re.search(r"\.getFileName\(\)|FilenameUtils\.getName\s*\(", expr):
            return False
        if self.uses_request and SOURCE.search(expr):
            return True
        return any(re.search(rf"(?<![\w.]){re.escape(n)}\b", expr) for n in self.tainted)

    def walk(self, body: str):
        """Follow assignments statement by statement; yields nothing, updates self."""
        for stmt in re.split(r";|\{|\}", body):
            m = re.match(r"\s*(?:final\s+)?(?:[\w.<>\[\],?]+\s+)?(\w+)\s*(\+?=)(?!=)\s*([\s\S]+)$", stmt)
            if not m or m.group(1) in KEYWORDS:
                continue
            name, op, expr = m.groups()
            if self.dirty(expr) or (op == "+=" and name in self.tainted):
                self.tainted.add(name)
            elif op == "=":
                self.tainted.discard(name)
            if _built(expr) or (op == "+=" and name in self.built):
                self.built[name] = name in self.tainted
            elif op == "=" and name in self.built:
                del self.built[name]


def _methods(code: str):
    """(annotations, name, parameters, body, start) of every method in the file."""
    for m in METHOD.finditer(code):
        if m.group("name") in KEYWORDS:
            continue
        brace = m.end() - 1
        yield m.group("annotations") or "", m.group("name"), m.group("params"), code[brace + 1:_close(code, brace, "{", "}") - 1], m.start()


def _line(code: str, at: int) -> int:
    return code.count("\n", 0, at) + 1


def check(label: str, path: str, code: str, add, sid: str, jp: list) -> None:
    """code: the file with comments blanked out (line numbers kept)."""
    hits: dict[tuple[str, str], list] = {}

    def hit(rule: str, severity: str, at: int, what: str) -> None:
        hits.setdefault((rule, severity), []).append((_line(code, at), what))

    class_guarded = bool(re.search(r"@(?:PreAuthorize|Secured|RolesAllowed)\b[^{]*\bclass\b", code))
    for annotations, name, params, body, start in _methods(code):
        offset = code.find(body, start)
        tainted = {p.strip().split()[-1] for p in re.split(r",(?![^<>]*>)", params) if PARAM_SOURCE.search(p) and p.strip().split()}
        is_route = bool(ROUTE_MAPPING.search(annotations))
        if is_route:      # in a JAX-RS or Spring route, plain parameters of simple types also come from the request
            tainted |= {p.strip().split()[-1] for p in re.split(r",(?![^<>]*>)", params)
                        if re.match(r"\s*(?:final\s+)?(?:String|Integer|Long|int|long|Map<[^>]+>|List<String>)\s+\w+\s*$", p) and "@" not in p}
        flow = _Method(tainted, bool(re.search(r"\bHttpServletRequest\b|\bServerHttpRequest\b|\bString\s*\[\]\s*args\b", params)) or bool(SOURCE.search(body)))
        flow.walk(body)

        def args_of(rx):
            for m in rx.finditer(body):
                yield m, _args(body, m)

        if is_route and WRITE_MAPPING.search(annotations) and not class_guarded and not GUARD.search(annotations + params + body):
            route = re.search(r"Mapping\s*\(\s*(?:value\s*=\s*|path\s*=\s*)?\"([^\"]*)\"", annotations)
            if not (route and OPEN_ROUTE.search(route.group(1))) and not OPEN_ROUTE.search(name):
                hit("WEB-API-003", "Medium", start, f"{name}() {route.group(1) if route else ''}".strip())
        for m, a in args_of(SQL_SINKS):
            first = a.split(",")[0]
            name_built = re.fullmatch(r"\s*(\w+)\s*", first) and first.strip() in flow.built
            if _built(first) or name_built:
                if flow.dirty(first) or (name_built and flow.built[first.strip()]):
                    hit("WEB-SQL-001", "High", offset + m.start(), f"{m.group(0).strip(' .(')}() with request data")
                elif m.group(0).strip(" .(") not in ("update", "query", "put", "delete") or _built(first):
                    hit("WEB-SQL-002", "Medium", offset + m.start(), f"{m.group(0).strip(' .(')}() with a query put together from text")
        for m, a in args_of(COMMANDS):
            shell = re.search(r"\"(?:/bin/)?(?:ba)?sh\"\s*,\s*\"-c\"|\"cmd(?:\.exe)?\"\s*,\s*\"/c\"|\"powershell(?:\.exe)?\"", a)
            if "ProcessBuilder" in m.group(0) or m.group(0).startswith(".command"):
                # separate arguments with no shell cannot add commands; only a shell or one joined string can
                if not shell and not (_built(a) and "," not in a):
                    continue
            if flow.dirty(a):
                hit("WEB-BD-002", "High", offset + m.start(), "a command run with request data")
            elif _built(a) or re.search(r"\"(?:/bin/)?(?:ba)?sh\"\s*,\s*\"-c\"|\"cmd(?:\.exe)?\"\s*,\s*\"/c\"", a):
                hit("WEB-CODE-011", "Medium", offset + m.start(), "a command put together from text or run through a shell")
        for m, a in args_of(SCRIPT):
            if flow.dirty(a):
                hit("WEB-BD-002", "High", offset + m.start(), "request data run as an expression or script (expression injection)")
        for m, a in args_of(OUTSIDE):
            if flow.dirty(a.split(",")[0]):
                hit("WEB-API-004", "High", offset + m.start(), f"{m.group(0).strip(' .(')} to an address from the request")
        validated = bool(re.search(r"\.normalize\s*\(\s*\)[\s\S]{0,200}?\.startsWith\s*\(|\.startsWith\s*\([\s\S]{0,40}\)[\s\S]{0,80}?throw", body))
        for m, a in args_of(FILES):
            follows = body[m.end() - 1 + len(a) + 2:m.end() - 1 + len(a) + 20]
            if flow.dirty(a) and not validated and not follows.lstrip().startswith(".getFileName"):
                hit("WEB-CODE-003", "High", offset + m.start(), f"{m.group(0).strip(' .(').replace('new ', 'new ')} with a path from the request")
        for m in REDIRECT.finditer(body):
            a = _args(body, m) if m.group(0).endswith("(") else body[m.end():m.end() + 120].split(";")[0]
            if flow.dirty(a):
                hit("WEB-CODE-007", "Medium", offset + m.start(), "a redirect to an address from the request")
        for m, a in args_of(WRITES_HTML):
            if flow.dirty(a):
                hit("WEB-JS-002", "Medium", offset + m.start(), "request data written into the page without escaping")
        for m, a in args_of(LOGGING):
            words = [w for w in re.findall(r"(?<![\"\w])([A-Za-z_]\w*)\b(?![\"(])", re.sub(r"\"(?:\\.|[^\"\\])*\"", "\"\"", a))
                     if SECRET_NAME.search(w) and not NOT_SECRET.search(w)]
            if words:
                hit("WEB-CODE-008", "Medium", offset + m.start(), f"a log line includes {words[0]}")
        for m in PREDICTABLE.finditer(body):
            stmt = body[body.rfind(";", 0, m.start()) + 1:m.start()]
            target = re.search(r"(\w+)\s*=\s*[^=]*$", stmt)
            if target and TOKEN_WORD.search(target.group(1)) or re.search(r"(?i)generate\w*(?:token|password|otp|code|secret|key)", name):
                hit("WEB-CODE-006", "Medium", offset + m.start(), f"{m.group(0).strip(' (')} used for {target.group(1) if target else name}")

    # File-wide patterns
    for rx, rule, severity, what in (
            (DESERIALIZE, "WEB-CODE-001", "High", "object data is loaded in a way that can run code (unsafe deserialization)"),
            (TLS_OFF, "WEB-NET-002", "High", "certificate or host name checking is turned off"),
            (TOKEN_UNCHECKED, "WEB-API-002", "High", "a token is read without checking its signature, or with a fixed key"),
            (WEAK_CIPHER, "WEB-CODE-005", "Medium", "a weak cipher or ECB mode is used (\"AES\" alone means AES/ECB)"),
            (CSRF_OFF, "WEB-CODE-009", "Medium", "CSRF protection is turned off for the whole application"),
            (PERMIT_ALL, "WEB-API-003", "Medium", "Spring Security lets every request through for these addresses"),
            (CORS_ANY, "WEB-CORS-001", "Medium", "every website is allowed to call the server")):
        for m in rx.finditer(code):
            hit(rule, severity, m.start(), what)
    for m in WEAK_HASH.finditer(code):
        near = code[max(0, m.start() - 300):m.end() + 300]
        if re.search(r"(?i)pass(word|wd)?|pwd|PasswordEncoder", near):
            hit("WEB-CODE-005", "Medium", m.start(), "a fast hash or no hash is used for passwords (use BCrypt, SCrypt or Argon2)")
    for m in FIXED_LOGIN.finditer(code):
        hit("WEB-BD-001", "High", m.start(), f"{m.group(1) or m.group(4)} compared with a fixed text")
    if XML_FACTORY.search(code) and not XML_SAFE.search(code):
        hit("WEB-CODE-010", "Medium", XML_FACTORY.search(code).start(), "an XML parser is created without turning off external entities")

    titles = {"WEB-SQL-001": "Database query built from request input", "WEB-SQL-002": "Database query built by joining text",
              "WEB-BD-002": "Request input run as a command or code", "WEB-BD-001": "Possible hidden sign-in or bypass",
              "WEB-JS-002": "Unescaped HTML inserted into the page", "WEB-API-002": "Sign-in token not properly checked",
              "WEB-API-003": "API action with no visible sign-in check", "WEB-API-004": "Server calls an address chosen by the caller",
              "WEB-NET-002": "TLS certificate checking disabled", "WEB-CORS-001": "Any website allowed to call the server",
              "WEB-CODE-001": "Unsafe deserialization", "WEB-CODE-003": "File path taken from the request",
              "WEB-CODE-005": "Weak hashing or encryption", "WEB-CODE-006": "Predictable random value used for a secret",
              "WEB-CODE-007": "Redirect to an address from the request", "WEB-CODE-008": "Secret written to a log",
              "WEB-CODE-009": "CSRF protection turned off", "WEB-CODE-010": "Unsafe XML parsing", "WEB-CODE-011": "Shell command built from text"}
    for (rule, severity), found in sorted(hits.items()):
        found = sorted(set(found))
        lines = ", ".join(str(n) for n, _ in found[:6])
        whats = list(dict.fromkeys(w for _, w in found))
        add(severity, rule, titles[rule], f"{label}: {_listed(whats, 4)} (line{'s' if len(found) > 1 else ''} {lines}).", sid, [*jp, "java", rule, severity.lower()])


def check_config(label: str, text: str, add, sid: str, jp: list) -> None:
    """application.properties / application.yml: Spring Boot settings that expose too much."""
    found = []
    flat = text
    if label.lower().rstrip("'").endswith((".yml", ".yaml")):          # turn nested YAML keys into dotted ones, roughly, for the same patterns
        stack, lines = [], []
        for ln in text.split("\n"):
            m = re.match(r"^(\s*)([\w\-.]+)\s*:\s*(.*)$", ln)
            if not m:
                lines.append(ln)
                continue
            indent = len(m.group(1))
            stack = [(i, k) for i, k in stack if i < indent] + [(indent, m.group(2))]
            lines.append(".".join(k for _, k in stack) + ("=" + m.group(3) if m.group(3) else ""))
        flat = "\n".join(lines)
    for rx, why in CONFIG_RISKS:
        for m in rx.finditer(flat):
            found.append((flat.count("\n", 0, m.start()) + 1, why))
    if found:
        add("Medium", "WEB-CODE-004", "Debug mode or unsafe framework setting",
            f"{label}: {_listed(list(dict.fromkeys(w for _, w in found)), 4)} (line{'s' if len(found) > 1 else ''} {', '.join(str(n) for n, _ in found[:6])}).",
            sid, [*jp, "spring-config"])
