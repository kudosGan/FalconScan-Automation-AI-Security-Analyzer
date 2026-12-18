"""Security checks of PHP web code (plain PHP, Laravel, Symfony, WordPress plugins) and Blade templates.

The file (with comments removed) is split into functions by matching braces; the code outside functions is treated as one more
block, because much PHP runs from top to bottom. In each block, request data ($_GET, $_POST, $_REQUEST, $_COOKIE, $_FILES, php://input,
Laravel's $request->input() and request(), Symfony's $request->query->get()) is followed through assignments, including text
joined with "." and "$variables" inside double-quoted strings. intval(), htmlspecialchars(), basename(), escapeshellarg() and
similar calls end the trace. Nothing is run or sent.
"""
import re

from cloudconf import _without_comments
from modeldriven import _listed

PHP_FILE = re.compile(r"(?i)\.(php|phtml|php[3-8]|inc)$")
BLADE_FILE = re.compile(r"(?i)\.blade\.php$")
LARAVEL_ROUTES = re.compile(r"(?i)(^|/)routes/(web|api)\.php$")

SOURCE = re.compile(r"\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER\s*\[\s*['\"](?:HTTP_\w+|QUERY_STRING|REQUEST_URI|PHP_SELF|PATH_INFO)['\"])|"
                    r"php://input|\$request\s*->\s*(?:input|query|post|get|all|only|except|route|header|cookie|json|getContent|file|"
                    r"string|str|collect)\s*\(|\$request\s*->\s*(?:query|request|attributes|cookies|headers|files)\s*->\s*(?:get|all)\s*\(|"
                    r"(?<![\w>$])request\s*\(\s*['\"]|\bInput::(?:get|all)\s*\(|\$this\s*->\s*input\s*->\s*(?:get|post)\s*\(")
CLEANER = re.compile(r"^\s*(?:\(int\)|\(float\)|\(bool\)|intval|floatval|boolval|abs|count|strlen|htmlspecialchars|htmlentities|e|esc_html|esc_attr|"
                     r"esc_url|sanitize_text_field|sanitize_file_name|absint|basename|escapeshellarg|escapeshellcmd|filter_var\s*\([^,]+,\s*FILTER_VALIDATE_INT|"
                     r"ctype_digit|preg_quote|urlencode|rawurlencode|json_encode|md5|sha1|hash|password_hash|strip_tags|Str::slug)\b\s*\(?")
CLEAN_CALL = re.compile(r"(?:\((?:int|float|bool)\)\s*\$\w+(?:\[[^\]]*\])*)|\b(?:intval|floatval|boolval|abs|count|strlen|htmlspecialchars|htmlentities|e|esc_html|esc_attr|"
                        r"esc_url|esc_sql|sanitize_text_field|sanitize_file_name|absint|basename|escapeshellarg|escapeshellcmd|ctype_digit|preg_quote|"
                        r"urlencode|rawurlencode|json_encode|md5|sha1|hash|password_hash|password_verify|strip_tags|mysqli_real_escape_string|"
                        r"real_escape_string|quote)\s*\(")
FUNCTION = re.compile(r"\bfunction\s+&?\s*(?P<name>\w+)\s*\((?P<params>(?:[^()]|\([^()]*\))*)\)\s*(?::\s*\??[\w\\|]+\s*)?\{")
SQL_SINK = re.compile(r"\b(?:mysql_query|mysqli_query|mysqli_multi_query|pg_query|pg_send_query|sqlite_query|odbc_exec|db2_exec)\s*\(|"
                      r"->\s*(?:query|exec|prepare|multi_query|unprepared|statement|select|insert|update|delete|get_results|get_row|get_var|get_col)\s*\(|"
                      r"\bDB::(?:raw|select|statement|unprepared|insert|update|delete)\s*\(|->\s*(?:whereRaw|selectRaw|orderByRaw|havingRaw|groupByRaw|fromRaw)\s*\(")
COMMAND = re.compile(r"(?<![\w>$:])(?:system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\(")
CODE_RUN = re.compile(r"(?<![\w>$:])(?:eval|assert|create_function)\s*\(")
INCLUDE = re.compile(r"\b(?:include|include_once|require|require_once)\b\s*\(?")
FILE_SINK = re.compile(r"(?<![\w>$:])(?:file_get_contents|fopen|readfile|file|unlink|file_put_contents|copy|rename|move_uploaded_file|opendir|"
                       r"scandir|fpassthru|parse_ini_file|simplexml_load_file|highlight_file|show_source)\s*\(|\bStorage::(?:get|delete|download)\s*\(|"
                       r"->\s*download\s*\(")
OUTSIDE = re.compile(r"\bcurl_init\s*\(|\bcurl_setopt\s*\(\s*\$\w+\s*,\s*CURLOPT_URL\s*,|\bHttp::(?:get|post|put|patch|delete|send)\s*\(|"
                     r"->\s*request\s*\(\s*['\"]\w+['\"]\s*,|\bwp_remote_(?:get|post|request)\s*\(|->\s*(?:get|post)Async\s*\(")
REDIRECT = re.compile(r"\bheader\s*\(\s*['\"]Location\s*:|\bredirect\s*\(\s*(?!\))|->\s*away\s*\(|\bRedirect::(?:to|away)\s*\(|\bwp_redirect\s*\(|"
                      r"\bnew\s+RedirectResponse\s*\(")
ECHO = re.compile(r"(?<![\w>$])(?:echo|print)\b|<\?=")
UNSERIALIZE = re.compile(r"\bunserialize\s*\(")
LOG = re.compile(r"\b(?:error_log|syslog)\s*\(|\bLog::(?:debug|info|notice|warning|error|critical|alert|emergency)\s*\(|"
                 r"->\s*(?:debug|info|notice|warning|error|critical)\s*\(|\b(?:var_dump|print_r)\s*\(")
SECRET_VAR = re.compile(r"(?i)\$\w*(?:password|passwd|pwd|passphrase|secret|token|api_?key|access_?key|private_?key|card_?number|cvv)\w*")
NOT_SECRET = re.compile(r"(?i)(_id|_count|_length|_url|_type|_name|_field|_hash|_hashed|_expires|_at)$")
TOKEN_WORD = re.compile(r"(?i)token|secret|password|passwd|otp|nonce|salt|session|api_?key|reset|verification|code|key")
PREDICTABLE = re.compile(r"(?<![\w>$:])(?:rand|mt_rand|uniqid|lcg_value|str_shuffle|array_rand|shuffle)\s*\(")
WEAK_HASH = re.compile(r"(?<![\w>$:])(?:md5|sha1|crc32)\s*\(\s*\$\w*(?:pass|pwd)\w*|\bhash\s*\(\s*['\"](?:md5|sha1|sha256|sha512)['\"]\s*,\s*\$\w*(?:pass|pwd)\w*", re.I)
WEAK_CIPHER = re.compile(r"\bmcrypt_\w+\s*\(|\bopenssl_(?:en|de)crypt\s*\([^;]{0,200}['\"](?:des[\w-]*|rc4[\w-]*|bf-[\w-]*|[\w-]*-ecb)['\"]", re.I)
TLS_OFF = re.compile(r"CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)\b|CURLOPT_SSL_VERIFYHOST\s*,\s*(?:false|0)\b|['\"]verify_peer(?:_name)?['\"]\s*=>\s*(?:false|0)\b|"
                     r"['\"]verify['\"]\s*=>\s*(?:false|0)\b|->\s*withoutVerifying\s*\(", re.I)
DEBUG = re.compile(r"\bini_set\s*\(\s*['\"]display_errors['\"]\s*,\s*['\"]?(?:1|on|true|stdout)['\"]?\s*\)|\bphpinfo\s*\(\s*\)|"
                   r"\bini_set\s*\(\s*['\"]session\.cookie_(?:secure|httponly)['\"]\s*,\s*['\"]?(?:0|off|false)['\"]?\s*\)|"
                   r"\bWP_DEBUG_DISPLAY['\"]\s*,\s*true|\bdefine\s*\(\s*['\"]WP_DEBUG['\"]\s*,\s*true", re.I)
XXE = re.compile(r"\blibxml_disable_entity_loader\s*\(\s*false\s*\)|\bLIBXML_NOENT\b|\bLIBXML_DTDLOAD\b", re.I)
CSRF_OFF = re.compile(r"protected\s+\$except\s*=\s*\[\s*['\"](?:\*|/\*)['\"]|['\"]csrf_protection['\"]\s*=>\s*false|->\s*withoutMiddleware\s*\(\s*[\w\\]*VerifyCsrfToken", re.I)
CORS_ANY = re.compile(r"\bheader\s*\(\s*['\"]Access-Control-Allow-Origin\s*:\s*\*|['\"]allowed_origins['\"]\s*=>\s*\[\s*['\"]\*['\"]", re.I)
FIXED_LOGIN = re.compile(r"(\$\w*(?:password|passwd|pwd|secret|token|api_?key)\w*(?:\[[^\]]+\])?)\s*={2,3}\s*(['\"])([^'\"\n]{3,200})\2|"
                         r"(['\"])([^'\"\n]{3,200})\4\s*={2,3}\s*(\$\w*(?:password|passwd|pwd|secret|token|api_?key)\w*)|"
                         r"\bstrcmp\s*\(\s*(\$\w*(?:password|passwd|pwd)\w*)\s*,\s*['\"][^'\"\n]{3,200}['\"]\s*\)", re.I)
AUTH_MIDDLEWARE = re.compile(r"middleware\s*\(\s*\[?\s*['\"](?:auth|can:|role:|verified|signed)", re.I)
WRITE_ROUTE = re.compile(r"\bRoute::(?:post|put|patch|delete|resource|apiResource)\s*\(\s*['\"]([^'\"]*)['\"]")
OPEN_ROUTE = re.compile(r"(?i)log-?in|log-?out|sign-?in|sign-?up|register|forgot|reset|webhook|callback|/auth\b|/token\b|health|/public")


def _close(code: str, start: int, opening: str = "(", closing: str = ")") -> int:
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


def _call_args(code: str, m: re.Match) -> str:
    """The arguments of the call the match ends in (or, for include/echo without brackets, the rest of the statement)."""
    if m.group(0).rstrip().endswith("("):
        start = m.end() - 1
        return code[start + 1:_close(code, start) - 1]
    rest = code[m.end():m.end() + 400]
    end = min([i for i in (rest.find(";"), rest.find("?>")) if i >= 0] or [len(rest)])
    return rest[:end]


def _built(expr: str) -> bool:
    """Text put together at run time: joined with ".", a "$variable" inside double quotes, sprintf or heredoc."""
    return bool(re.search(r"['\"]\s*\.\s*[\w$(]|[\w)\]]\s*\.\s*['\"]|\"[^\"]*\$\w+[^\"]*\"|\"[^\"]*\{\$|\bsprintf\s*\(|\bvsprintf\s*\(|<<<", expr))


class _Block:
    def __init__(self, tainted: set[str]):
        self.tainted, self.built = set(tainted), {}

    def dirty(self, expr: str) -> bool:
        if CLEANER.match(expr):
            return False
        # PHP itself makes an upload's temporary path, size and error code; only its 'name' and 'type' come from the user
        expr = re.sub(r"\$_FILES\s*\[[^\]]*\]\s*\[\s*['\"](?:tmp_name|size|error)['\"]\s*\]", "0", expr)
        expr = self._neutral(expr)
        if SOURCE.search(expr):
            return True
        return any(re.search(rf"{re.escape(v)}(?!\w)", expr) for v in self.tainted)

    def _neutral(self, expr: str) -> str:
        """Blank out cleaned parts (escapeshellarg(...), (int)$x...) and allow-list lookups ($pages[$_GET['p']]), which stay safe."""
        out, i = [], 0
        while i < len(expr):
            m = CLEAN_CALL.match(expr, i)
            if m:
                end = _close(expr, m.end() - 1) if m.group(0).endswith("(") else m.end()
                out.append("0")
                i = end
                continue
            m = re.compile(r"\$(?!_)\w+\s*\[").match(expr, i)
            if m and m.group(0).split("[")[0].strip() not in self.tainted and not (i and expr[i - 1] in ">:"):
                end = _close(expr, m.end() - 1, "[", "]")
                out.append("0")
                i = end
                continue
            out.append(expr[i])
            i += 1
        return "".join(out)

    def walk(self, body: str) -> None:
        for stmt in re.split(r";|\{|\}", body):
            m = re.match(r"\s*(\$\w+)\s*(\.?=)(?![=>])\s*([\s\S]+)$", stmt)
            if not m:
                continue
            name, op, expr = m.groups()
            if self.dirty(expr) or (op == ".=" and name in self.tainted):
                self.tainted.add(name)
            elif op == "=":
                self.tainted.discard(name)
            if _built(expr) or (op == ".=" and name in self.built):
                self.built[name] = name in self.tainted
            elif op == "=" and name in self.built:
                del self.built[name]


def _blocks(code: str):
    """(name, parameters, body, offset) for each function, then ("", "", rest of the file, 0) for the code outside functions."""
    rest, spans = code, []
    for m in FUNCTION.finditer(code):
        brace = m.end() - 1
        end = _close(code, brace, "{", "}")
        spans.append((m.start(), end))
        yield m.group("name"), m.group("params"), code[brace + 1:end - 1], brace + 1
    outside = list(code)
    for a, b in spans:
        outside[a:b] = [" " if ch != "\n" else "\n" for ch in code[a:b]]
    yield "", "", "".join(outside), 0


def check(label: str, path: str, text: str, add, sid: str, jp: list) -> None:
    code = re.sub(r"<\?=", "echo", _without_comments(text))
    code = re.sub(r"<\?(?:php\b)?|\?>", lambda m: " " * len(m.group(0)), code, flags=re.I)   # tags blanked, lines kept
    hits: dict[tuple[str, str], list] = {}
    is_controller = bool(re.search(r"\bclass\s+\w+\s+extends\s+[\w\\]*Controller\b", code))

    def hit(rule: str, severity: str, at: int, what: str) -> None:
        hits.setdefault((rule, severity), []).append((code.count("\n", 0, at) + 1, what))

    for name, params, body, offset in _blocks(code):
        params_list = [p.strip() for p in re.split(r",(?![^()]*\))", params) if p.strip()]
        # Laravel and Symfony pass route parameters to controller methods: untyped or string parameters come from the caller.
        tainted = {re.search(r"\$\w+", p).group(0) for p in params_list
                   if is_controller and re.search(r"\$\w+", p) and re.match(r"^(?:\?\s*)?(?:string\s+)?\$", p)}
        flow = _Block(tainted)
        flow.walk(body)

        def calls(rx):
            for m in rx.finditer(body):
                yield m, _call_args(body, m)

        for m, a in calls(SQL_SINK):
            first = a.split(",")[0] if not re.match(r"\s*\$\w+\s*,", a) or "mysqli_query" not in m.group(0) else a.split(",", 1)[-1]
            plain = first.strip()
            name_built = re.fullmatch(r"\$\w+", plain) and plain in flow.built
            if _built(first) or name_built:
                if flow.dirty(first) or (name_built and flow.built[plain]):
                    hit("WEB-SQL-001", "High", offset + m.start(), f"{m.group(0).strip(' ->(')}() with request data")
                else:
                    hit("WEB-SQL-002", "Medium", offset + m.start(), f"{m.group(0).strip(' ->(')}() with a query put together from text")
            elif flow.dirty(first) and m.group(0).strip(" ->(") in ("query", "exec", "mysqli_query", "mysql_query", "pg_query", "DB::raw", "whereRaw", "unprepared"):
                hit("WEB-SQL-003", "Medium", offset + m.start(), f"{m.group(0).strip(' ->(')}() takes request data as the whole query")
        for m, a in calls(COMMAND):
            if flow.dirty(a):
                hit("WEB-BD-002", "High", offset + m.start(), f"{m.group(0).strip(' (')}() runs a command with request data")
            elif (_built(a) or re.search(r"^\s*\$\w+\s*$", a)) and not re.search(r"\bescapeshell(?:arg|cmd)\s*\(", a):
                hit("WEB-CODE-011", "Medium", offset + m.start(), f"{m.group(0).strip(' (')}() runs a command put together from text")
        for m in re.finditer(r"`([^`\n]*\$\w+[^`\n]*)`", body):
            if flow.dirty(m.group(1)):
                hit("WEB-BD-002", "High", offset + m.start(), "a backtick command runs request data")
        for m, a in calls(CODE_RUN):
            if flow.dirty(a):
                hit("WEB-BD-002", "High", offset + m.start(), f"{m.group(0).strip(' (')}() runs request data as code")
            elif not re.fullmatch(r"\s*['\"][^'\"]*['\"]\s*", a) and m.group(0).startswith(("eval", "create_function")):
                hit("WEB-JS-001", "Medium", offset + m.start(), f"{m.group(0).strip(' (')}() runs code put together at run time")
        for m, a in calls(INCLUDE):
            if flow.dirty(a):
                hit("WEB-BD-002", "High", offset + m.start(), f"{m.group(0).strip(' (')} of a file chosen by the request (file inclusion)")
        for m, a in calls(FILE_SINK):
            if re.fullmatch(r"\s*['\"]php://input['\"]\s*", a):
                continue                                        # reading the request body, not a file path
            if flow.dirty(a):
                hit("WEB-CODE-003", "High", offset + m.start(), f"{m.group(0).strip(' ->(')}() with a path or address from the request")
        for m, a in calls(OUTSIDE):
            target = a if "CURLOPT_URL" not in m.group(0) else a
            if flow.dirty(target if "request" not in m.group(0) else a.split(",", 1)[-1]):
                hit("WEB-API-004", "High", offset + m.start(), f"{m.group(0).strip(' ->(,')} to an address from the request")
        for m, a in calls(REDIRECT):
            if flow.dirty(a if m.group(0).rstrip().endswith("(") else body[m.end():m.end() + 200].split(";")[0]):
                hit("WEB-CODE-007", "Medium", offset + m.start(), "a redirect to an address from the request")
        for m, a in calls(ECHO):
            if re.match(r"\s*(?!sprintf|implode|join|trim|strtoupper|strtolower|ucfirst|nl2br|str_replace|substr)[\w\\]+\s*\(", a):
                continue                                        # echoing what a function returns (a command's output) is judged at that call
            if flow.dirty(a):
                hit("WEB-JS-002", "Medium", offset + m.start(), "request data written into the page without escaping")
        for m, a in calls(UNSERIALIZE):
            if re.search(r"allowed_classes['\"]\s*=>\s*false", a):
                continue
            hit("WEB-CODE-001", "High" if flow.dirty(a) else "Medium", offset + m.start(), "unserialize()" + (" on request data" if flow.dirty(a) else ""))
        for m, a in calls(LOG):
            secret = [v for v in SECRET_VAR.findall(re.sub(r"'[^']*'", "''", a)) if not NOT_SECRET.search(v)]
            if secret:
                hit("WEB-CODE-008", "Medium", offset + m.start(), f"a log line includes {secret[0]}")
        for m in PREDICTABLE.finditer(body):
            stmt = body[max(body.rfind(";", 0, m.start()), body.rfind("{", 0, m.start())) + 1:m.start()]
            target = re.search(r"(\$\w+)\s*\.?=\s*[^=]*$", stmt)
            if (target and TOKEN_WORD.search(target.group(1))) or re.search(r"(?i)(?:token|password|otp|code|secret|key)", name):
                hit("WEB-CODE-006", "Medium", offset + m.start(), f"{m.group(0).strip(' (')}() used for {target.group(1) if target else name + '()'}")

    for rx, rule, severity, what in (
            (TLS_OFF, "WEB-NET-002", "High", "certificate checking is turned off"),
            (WEAK_HASH, "WEB-CODE-005", "Medium", "a fast hash is used for a password (use password_hash)"),
            (WEAK_CIPHER, "WEB-CODE-005", "Medium", "a weak or removed cipher, or ECB mode, is used"),
            (DEBUG, "WEB-CODE-004", "Medium", "errors or PHP settings are shown to visitors, or session cookies are not protected"),
            (XXE, "WEB-CODE-010", "Medium", "XML is parsed with outside entities allowed"),
            (CSRF_OFF, "WEB-CODE-009", "Medium", "CSRF protection is turned off"),
            (CORS_ANY, "WEB-CORS-001", "Medium", "every website is allowed to call the server")):
        for m in rx.finditer(code):
            hit(rule, severity, m.start(), what)
    for m in FIXED_LOGIN.finditer(code):
        hit("WEB-BD-001", "High", m.start(), f"{m.group(1) or m.group(6) or m.group(7)} compared with a fixed text")
    if LARAVEL_ROUTES.search(path) and not AUTH_MIDDLEWARE.search(code):
        for m in WRITE_ROUTE.finditer(code):
            line = code[code.rfind("\n", 0, m.start()) + 1:code.find("\n", m.end())]
            if not OPEN_ROUTE.search(m.group(1)) and "middleware" not in line:
                hit("WEB-API-003", "Medium", m.start(), f"Route::{m.group(0).split('::')[1].split('(')[0]} '{m.group(1)}'")

    _report(label, hits, add, sid, jp)


def check_blade(label: str, text: str, add, sid: str, jp: list) -> None:
    """Blade templates: {!! !!} prints without escaping."""
    found = [(text.count("\n", 0, m.start()) + 1, f"{{!! {m.group(1).strip()[:40]} !!}}") for m in re.finditer(r"\{!!\s*(.+?)\s*!!\}", text)
             if not re.match(r"\s*(?:csrf_field|method_field|\$__env|config\(|trans\(|__\()", m.group(1))]
    if found:
        _report(label, {("WEB-JS-002", "Medium"): [(n, f"{w} prints without escaping") for n, w in found]}, add, sid, jp)


TITLES = {"WEB-SQL-001": "Database query built from request input", "WEB-SQL-002": "Database query built by joining text",
          "WEB-SQL-003": "Request data passed straight into a database query", "WEB-BD-002": "Request input run as a command or code",
          "WEB-BD-001": "Possible hidden sign-in or bypass", "WEB-JS-001": "Code built from text", "WEB-JS-002": "Unescaped HTML inserted into the page",
          "WEB-API-003": "API action with no visible sign-in check", "WEB-API-004": "Server calls an address chosen by the caller",
          "WEB-NET-002": "TLS certificate checking disabled", "WEB-CORS-001": "Any website allowed to call the server",
          "WEB-CODE-001": "Unsafe deserialization", "WEB-CODE-003": "File path taken from the request",
          "WEB-CODE-004": "Debug mode or unsafe framework setting", "WEB-CODE-005": "Weak hashing or encryption",
          "WEB-CODE-006": "Predictable random value used for a secret", "WEB-CODE-007": "Redirect to an address from the request",
          "WEB-CODE-008": "Secret written to a log", "WEB-CODE-009": "CSRF protection turned off", "WEB-CODE-010": "Unsafe XML parsing",
          "WEB-CODE-011": "Shell command built from text"}


def _report(label: str, hits: dict, add, sid: str, jp: list) -> None:
    for (rule, severity), found in sorted(hits.items()):
        found = sorted(set(found))
        lines = ", ".join(str(n) for n, _ in found[:6])
        whats = list(dict.fromkeys(w for _, w in found))
        add(severity, rule, TITLES[rule], f"{label}: {_listed(whats, 4)} (line{'s' if len(found) > 1 else ''} {lines}).", sid, [*jp, "php", rule, severity.lower()])
