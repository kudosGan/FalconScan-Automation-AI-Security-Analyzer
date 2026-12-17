"""Security checks of Python web code (Flask, Django, FastAPI and plain Python), using Python's own parser.

Unlike a line-by-line search, the file is read as a syntax tree, so data can be followed: a value taken from the request
(request.args, request.GET, a FastAPI route parameter...) is traced through assignments inside the function to the call where it
is used (a database query, a shell command, a file path, an outside address). Sanitising calls such as int() or
secure_filename() end the trace. Only one file at a time is followed; values passed between files or through objects are not.
Nothing is run, imported or sent.
"""
import ast
import re

from modeldriven import _listed

REQUEST_ATTRS = {"args", "form", "values", "json", "data", "files", "cookies", "headers", "GET", "POST", "body", "COOKIES", "META",
                 "FILES", "query_params", "path_params", "get_json", "get_data", "stream", "query_string", "view_args"}
CLEANERS = {"int", "float", "bool", "len", "abs", "round", "UUID", "secure_filename", "basename", "escape", "quote", "quote_plus",
            "slugify", "sha256", "hexdigest", "bleach", "clean", "html_escape", "conditional_escape", "IntegerField", "parse_int"}
SQL_CALLS = {"execute", "executemany", "executescript", "raw", "extra", "text", "from_statement", "read_sql", "read_sql_query", "mogrify"}
HTTP_CALLS = {"get", "post", "put", "patch", "delete", "head", "options", "request", "urlopen", "Request", "stream", "fetch"}
HTTP_MODULES = {"requests", "httpx", "urllib", "request", "urllib3", "session", "client", "aiohttp", "http"}
REDIRECTS = {"redirect", "HttpResponseRedirect", "HttpResponsePermanentRedirect", "RedirectResponse"}
FILE_CALLS = {"open", "send_file", "FileResponse", "FileSystemStorage", "remove", "unlink", "rmtree", "listdir", "makedirs"}
DESERIALIZE = {("pickle", "loads"), ("pickle", "load"), ("cPickle", "loads"), ("cPickle", "load"), ("dill", "loads"), ("dill", "load"),
               ("marshal", "loads"), ("marshal", "load"), ("shelve", "open"), ("jsonpickle", "decode"), ("yaml", "unsafe_load"),
               ("yaml", "full_load"), ("joblib", "load"), ("pandas", "read_pickle"), ("pd", "read_pickle"), ("torch", "load")}
XML_PARSERS = {"fromstring", "parse", "parseString", "XML", "iterparse", "XMLParser"}
SECRET_NAME = re.compile(r"(?i)(^|_)(password|passwd|pwd|passphrase|secret|token|api_?key|access_?key|private_?key|card_?number|cvv|pin_?code|ssn)(_|$)")
NOT_SECRET = re.compile(r"(?i)(_id|_ids|_count|_len|_length|_url|_uri|_type|_name|_field|_label|_hash|_hashed|_policy|_expiry|_expires|_at)$")
TOKEN_NAME = re.compile(r"(?i)(token|secret|password|passwd|otp|nonce|salt|session|api_?key|reset|verification|code|key)")
ADMIN_GUARD = re.compile(r"(?i)login|auth|permission|jwt|token|require|role|admin|staff|superuser|protected|verify|current_user|security|guard")
OPEN_ROUTE = re.compile(r"(?i)log-?in|log-?out|sign-?in|sign-?up|sign-?out|register|forgot|reset|webhook|callback|/auth\b|/token\b|health|/public")
ROUTE_DECORATORS = {"route", "get", "post", "put", "patch", "delete", "api_route", "websocket"}
WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def _name(node) -> str:
    """The dotted name of a call target or attribute chain, such as 'subprocess.run' or 'request.args.get'."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    elif isinstance(node, ast.Call):
        parts.append(_name(node.func) + "()")
    return ".".join(reversed(parts))


def _last(node) -> str:
    return _name(node).rsplit(".", 1)[-1]


def _kw(call: ast.Call, name: str):
    return next((k.value for k in call.keywords if k.arg == name), None)


def _const(node, value) -> bool:
    return isinstance(node, ast.Constant) and node.value == value


def _built(node) -> bool:
    """A string put together at run time: an f-string with values, %, + or .format()."""
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return any(isinstance(x, (ast.Constant, ast.JoinedStr)) and (not isinstance(x, ast.Constant) or isinstance(x.value, str))
                   for x in (node.left, node.right)) or _built(node.left) or _built(node.right)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return isinstance(node.func.value, (ast.Constant, ast.JoinedStr))
    return False


class _Function:
    """Follows request data through one function body (or the module body)."""

    def __init__(self, params: set[str]):
        self.tainted = set(params)
        self.built: dict[str, bool] = {}           # names holding a string put together at run time -> whether it holds request data

    def is_source(self, node) -> bool:
        if isinstance(node, ast.Attribute):
            chain = _name(node)
            head, _, rest = chain.partition(".")
            if head in ("request", "req", "self.request") and rest.split(".", 1)[0] in REQUEST_ATTRS:
                return True
            if chain in ("sys.argv",):
                return True
        if isinstance(node, ast.Call):
            target = _name(node.func)
            if target == "input" or target.startswith(("request.args.", "request.form.", "request.values.", "request.GET.", "request.POST.",
                                                       "request.headers.", "request.cookies.", "request.COOKIES.", "request.query_params.")):
                return True
            if target in ("request.get_json", "request.get_data", "request.json.get"):
                return True
        return False

    def tainted_expr(self, node) -> bool:
        if node is None:
            return False
        if isinstance(node, ast.Call) and _last(node.func) in CLEANERS:
            return False                                   # int(...), secure_filename(...) and the like end the trace
        for sub in ast.walk(node):
            if isinstance(sub, ast.Name) and sub.id in self.tainted:
                return True
            if self.is_source(sub):
                return True
        return False

    def assign(self, targets, value) -> None:
        dirty = self.tainted_expr(value)
        made = _built(value)
        for t in targets:
            for name in (n.id for n in ast.walk(t) if isinstance(n, ast.Name)):
                if dirty:
                    self.tainted.add(name)
                else:
                    self.tainted.discard(name)
                if made:
                    self.built[name] = dirty
                elif name in self.built and not isinstance(value, ast.Name):
                    del self.built[name]


def _route(fn: ast.FunctionDef) -> tuple[bool, set[str], str]:
    """(is a web route, HTTP methods, address) from Flask, FastAPI or Starlette style decorators."""
    for d in fn.decorator_list:
        call = d if isinstance(d, ast.Call) else None
        target = _last(call.func if call else d)
        if target not in ROUTE_DECORATORS:
            continue
        path = call.args[0].value if call and call.args and isinstance(call.args[0], ast.Constant) and isinstance(call.args[0].value, str) else ""
        if target == "route":
            methods = _kw(call, "methods") if call else None
            given = {m.value.upper() for m in getattr(methods, "elts", []) if isinstance(m, ast.Constant)} or {"GET"}
        elif target in ("api_route",):
            given = {"POST"}
        else:
            given = {target.upper()}
        return True, given, path
    return False, set(), ""


def check(label: str, path: str, text: str, add, sid: str, jp: list) -> None:
    try:
        tree = ast.parse(text, filename=path)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        add("Medium", "WEB-COV-001", "Part of the application was not scanned",
            f"{label} could not be read as Python 3 code, so it was not checked.", sid, [*jp, "python"])
        return
    hits: dict[tuple[str, str], list] = {}
    settings_file = bool(re.search(r"(?i)(^|/)settings[\w.\-]*\.py$|(^|/)config\.py$", path))

    def hit(rule: str, severity: str, node, what: str) -> None:
        hits.setdefault((rule, severity), []).append((getattr(node, "lineno", 0), what))

    def scan_body(body: list, flow: _Function, route: tuple | None) -> None:
        for stmt in body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                scan_function(stmt)
                continue
            if isinstance(stmt, ast.ClassDef):
                scan_body(stmt.body, _Function(set()), None)
                continue
            if isinstance(stmt, ast.Assign):
                flow.assign(stmt.targets, stmt.value)
                check_settings(stmt)
            elif isinstance(stmt, (ast.AnnAssign, ast.AugAssign)) and stmt.value is not None:
                flow.assign([stmt.target], stmt.value if not isinstance(stmt, ast.AugAssign) else ast.BinOp(stmt.target, ast.Add(), stmt.value))
            elif isinstance(stmt, (ast.For, ast.AsyncFor)) and flow.tainted_expr(stmt.iter):
                flow.assign([stmt.target], stmt.iter)
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                for item in stmt.items:
                    if item.optional_vars is not None:
                        flow.assign([item.optional_vars], item.context_expr)
            elif isinstance(stmt, ast.Return) and stmt.value is not None and route:
                check_html(stmt.value, flow)
            for node in _own_nodes(stmt):
                if isinstance(node, ast.Call):
                    check_call(node, flow)
                elif isinstance(node, ast.Compare):
                    check_compare(node)
            for inner in ("body", "orelse", "finalbody", "handlers"):
                block = getattr(stmt, inner, None)
                if isinstance(block, list) and block and not isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    scan_body([b for b in block if isinstance(b, ast.stmt)] + [s for h in block if isinstance(h, ast.ExceptHandler) for s in h.body],
                              flow, route)

    def scan_function(fn) -> None:
        is_route, methods, address = _route(fn)
        params = {a.arg for a in fn.args.args + fn.args.kwonlyargs if a.arg not in ("self", "cls", "request", "req", "db", "session")}
        # In a route every parameter comes from the caller (path, query or body), except dependencies such as Depends(...).
        deps = {a.arg for a, d in zip(fn.args.args[len(fn.args.args) - len(fn.args.defaults):], fn.args.defaults)
                if isinstance(d, ast.Call) and _last(d.func) in ("Depends", "Security")}
        flow = _Function(params - deps if is_route else set())
        if is_route and methods & WRITE_METHODS and not OPEN_ROUTE.search(address):
            guards = [_name(d.func if isinstance(d, ast.Call) else d) for d in fn.decorator_list] + \
                     [_name(d.args[0]) if isinstance(d, ast.Call) and d.args else _name(getattr(d, "func", d)) for d in fn.args.defaults + fn.args.kw_defaults if d]
            if not any(ADMIN_GUARD.search(g) for g in guards):
                body = ast.unparse(fn)
                if not re.search(r"(?i)current_user|login_required|is_authenticated|request\.user|get_jwt_identity|verify_jwt|check_permission|abort\(\s*40[13]", body):
                    hit("WEB-API-003", "Medium", fn, f"{_listed(sorted(methods & WRITE_METHODS))} {address or fn.name}")
        scan_body(fn.body, flow, (methods, address) if is_route else None)

    def check_settings(stmt: ast.Assign) -> None:
        for t in stmt.targets:
            name = _name(t) if not isinstance(t, ast.Subscript) else _name(t.value) + "[" + (t.slice.value if isinstance(t.slice, ast.Constant) else "") + "]"
            v = stmt.value
            if name in ("DEBUG", "app.debug", "app.config[DEBUG]") and _const(v, True) and (settings_file or name != "DEBUG"):
                hit("WEB-CODE-004", "Medium", stmt, f"{name} = True")
            if name == "ALLOWED_HOSTS" and isinstance(v, (ast.List, ast.Tuple)) and any(_const(e, "*") for e in v.elts):
                hit("WEB-CODE-004", "Medium", stmt, "ALLOWED_HOSTS allows any host")
            if name in ("CORS_ALLOW_ALL_ORIGINS", "CORS_ORIGIN_ALLOW_ALL") and _const(v, True):
                hit("WEB-CORS-001", "Medium", stmt, name)
            if name in ("WTF_CSRF_ENABLED", "app.config[WTF_CSRF_ENABLED]", "CSRF_ENABLED") and _const(v, False):
                hit("WEB-CODE-009", "Medium", stmt, f"{name} = False")
            if name in ("SESSION_COOKIE_SECURE", "CSRF_COOKIE_SECURE", "SESSION_COOKIE_HTTPONLY") and _const(v, False) and settings_file:
                hit("WEB-CODE-004", "Medium", stmt, f"{name} = False")
            # A secret made with the random module, which is predictable (directly, or joined from random choices)
            randoms = [n for n in ast.walk(v) if isinstance(n, ast.Call) and _name(n.func).startswith("random.")]
            if randoms and TOKEN_NAME.search(name.rsplit(".", 1)[-1]):
                hit("WEB-CODE-006", "Medium", stmt, f"{name} from {_name(randoms[0].func)}")

    def check_compare(node: ast.Compare) -> None:
        sides = [node.left, *node.comparators]
        named = [s for s in sides if isinstance(s, (ast.Name, ast.Attribute, ast.Subscript)) and SECRET_NAME.search(_name(s).rsplit(".", 1)[-1] or "")]
        literal = [s for s in sides if isinstance(s, ast.Constant) and isinstance(s.value, str) and len(s.value) >= 3]
        if named and literal and any(isinstance(op, (ast.Eq, ast.NotEq)) for op in node.ops):
            hit("WEB-BD-001", "High", node, f"{_name(named[0])} compared with a fixed text")

    def check_html(value, flow: _Function) -> None:
        if (_built(value) or isinstance(value, ast.JoinedStr)) and flow.tainted_expr(value) and "<" in ast.unparse(value):
            hit("WEB-JS-002", "Medium", value, "HTML answer built from request data")

    def check_call(call: ast.Call, flow: _Function) -> None:
        target, last = _name(call.func), _last(call.func)
        first = call.args[0] if call.args else None
        dirty_first = flow.tainted_expr(first)
        # SQL
        if last in SQL_CALLS and first is not None and not (last == "text" and not target.startswith(("sqlalchemy", "text", "sa."))):
            name_built = isinstance(first, ast.Name) and first.id in flow.built
            if _built(first) or name_built:
                if dirty_first or (name_built and flow.built[first.id]):
                    hit("WEB-SQL-001", "High", call, f"{target}() with request data")
                else:
                    hit("WEB-SQL-002", "Medium", call, f"{target}() with a query put together from text")
            elif dirty_first and last != "text":
                hit("WEB-SQL-003", "Medium", call, f"{target}() takes request data as the whole query")
        # Commands and code
        shell = _kw(call, "shell")
        if target in ("os.system", "os.popen", "commands.getoutput", "subprocess.getoutput", "subprocess.getstatusoutput") or \
                (target.startswith("subprocess.") and _const(shell, True)):
            if first is not None and not isinstance(first, ast.Constant):
                if dirty_first:
                    hit("WEB-BD-002", "High", call, f"{target}() runs a command with request data")
                elif _built(first) or isinstance(first, ast.Name):
                    hit("WEB-CODE-011", "Medium", call, f"{target}() runs a command put together from text")
        if target in ("eval", "exec", "compile", "builtins.eval") and first is not None and not isinstance(first, ast.Constant):
            if dirty_first:
                hit("WEB-BD-002", "High", call, f"{target}() runs request data as code")
            else:
                hit("WEB-JS-001", "Medium", call, f"{target}() runs code put together at run time")
        if last in ("render_template_string", "Template", "from_string") and first is not None and dirty_first:
            hit("WEB-BD-002", "High", call, f"{target}() builds a template from request data (template injection)")
        # Deserialization
        parts = target.split(".")
        if len(parts) >= 2 and (parts[-2], parts[-1]) in DESERIALIZE:
            hit("WEB-CODE-001", "High" if dirty_first else "Medium", call, f"{target}()" + (" on request data" if dirty_first else ""))
        if target.endswith("yaml.load"):
            loader = _kw(call, "Loader") or (call.args[1] if len(call.args) > 1 else None)
            if loader is None or _last(loader) in ("Loader", "FullLoader", "UnsafeLoader"):
                hit("WEB-CODE-001", "High" if dirty_first else "Medium", call, "yaml.load() without SafeLoader")
        # XML
        if last in XML_PARSERS and re.search(r"(?i)\b(etree|lxml|minidom|sax|ElementTree|ET|xml)\b", target) and "defused" not in target:
            if last == "XMLParser" and (_const(_kw(call, "resolve_entities"), True) or _const(_kw(call, "no_network"), False)):
                hit("WEB-CODE-010", "Medium", call, f"{target}() resolves outside entities")
            elif dirty_first:
                hit("WEB-CODE-010", "Medium", call, f"{target}() parses request data without defusedxml")
        # SSRF
        module = parts[0] if parts else ""
        if last in HTTP_CALLS and (module in HTTP_MODULES or "session" in target.lower() or "client" in target.lower()):
            url = _kw(call, "url") or first
            if flow.tainted_expr(url):
                hit("WEB-API-004", "High", call, f"{target}() to an address from the request")
        # TLS
        if _const(_kw(call, "verify"), False) or target in ("ssl._create_unverified_context",) or _const(_kw(call, "check_hostname"), False) \
                or (last in ("wrap_socket", "SSLContext") and isinstance(_kw(call, "cert_reqs"), ast.Attribute) and _kw(call, "cert_reqs").attr == "CERT_NONE"):
            hit("WEB-NET-002", "High", call, f"{target}() with certificate checking off")
        # Tokens
        if target.endswith("jwt.decode"):
            options = _kw(call, "options")
            no_check = _const(_kw(call, "verify"), False) or (isinstance(options, ast.Dict) and any(
                _const(k, "verify_signature") and _const(v, False) for k, v in zip(options.keys, options.values)))
            algorithms = _kw(call, "algorithms")
            none_allowed = algorithms is not None and "none" in ast.unparse(algorithms).lower()
            if no_check or none_allowed:
                hit("WEB-API-002", "High", call, "jwt.decode() without checking the signature")
        # Files
        if last in FILE_CALLS and first is not None and dirty_first and target not in ("send_from_directory",):
            hit("WEB-CODE-003", "High", call, f"{target}() with a path from the request")
        # Redirects
        if last in REDIRECTS and first is not None and dirty_first:
            hit("WEB-CODE-007", "Medium", call, f"{target}() to an address from the request")
        # Unescaped HTML
        if last in ("Markup", "mark_safe", "SafeString") and first is not None and dirty_first:
            hit("WEB-JS-002", "Medium", call, f"{target}() marks request data as safe HTML")
        # CORS and CSRF
        if last == "CORS" and not _kw(call, "origins") and not _kw(call, "resources") or \
                (last in ("CORS", "add_middleware", "CORSMiddleware") and "'*'" in ast.unparse(_kw(call, "origins") or _kw(call, "allow_origins") or ast.Constant(""))):
            hit("WEB-CORS-001", "Medium", call, f"{target}() allows every website")
        if last == "run" and _const(_kw(call, "debug"), True) and target.split(".")[0] in ("app", "application", "server", "socketio"):
            hit("WEB-CODE-004", "Medium", call, f"{target}(debug=True)")
        # Weak crypto and password storage
        if target in ("hashlib.md5", "hashlib.sha1", "hashlib.sha256", "hashlib.sha512", "hashlib.new", "md5", "sha1") and call.args:
            text_arg = ast.unparse(call.args[-1] if target != "hashlib.new" else (call.args[1] if len(call.args) > 1 else call.args[0]))
            if re.search(r"(?i)pass(word|wd)?|pwd", text_arg):
                hit("WEB-CODE-005", "Medium", call, f"{target}() used for a password (a fast hash, not a password hash)")
        if re.search(r"\b(DES|DES3|ARC4|ARC2|Blowfish)\.new$", target) or (last == "new" and "MODE_ECB" in ast.unparse(call)) or \
                (target.endswith("modes.ECB")):
            hit("WEB-CODE-005", "Medium", call, f"{target}() is a weak cipher or mode")
        # Secrets in logs
        if (target.startswith(("logging.", "logger.", "log.", "app.logger.", "current_app.logger.")) or target == "print") and \
                last in ("debug", "info", "warning", "warn", "error", "critical", "exception", "log", "print"):
            for arg in list(call.args) + [k.value for k in call.keywords]:
                for n in ast.walk(arg):
                    nm = n.id if isinstance(n, ast.Name) else n.attr if isinstance(n, ast.Attribute) else ""
                    if nm and SECRET_NAME.search(nm) and not NOT_SECRET.search(nm):
                        hit("WEB-CODE-008", "Medium", call, f"{target}() writes {nm}")
                        break
                else:
                    continue
                break

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for d in node.decorator_list:
                if _last(d.func if isinstance(d, ast.Call) else d) in ("csrf_exempt", "exempt"):
                    hit("WEB-CODE-009", "Medium", node, f"{node.name} is exempt from CSRF protection")
    scan_body(tree.body, _Function(set()), None)

    titles = {"WEB-SQL-001": "Database query built from request input", "WEB-SQL-002": "Database query built by joining text",
              "WEB-SQL-003": "Request data passed straight into a database query", "WEB-BD-002": "Request input run as a command or code",
              "WEB-BD-001": "Possible hidden sign-in or bypass", "WEB-JS-001": "Code built from text", "WEB-JS-002": "Unescaped HTML inserted into the page",
              "WEB-API-002": "Sign-in token not properly checked", "WEB-API-003": "API action with no visible sign-in check",
              "WEB-API-004": "Server calls an address chosen by the caller", "WEB-NET-002": "TLS certificate checking disabled",
              "WEB-CORS-001": "Any website allowed to call the server", "WEB-CODE-001": "Unsafe deserialization",
              "WEB-CODE-003": "File path taken from the request", "WEB-CODE-004": "Debug mode or unsafe framework setting",
              "WEB-CODE-005": "Weak hashing or encryption", "WEB-CODE-006": "Predictable random value used for a secret",
              "WEB-CODE-007": "Redirect to an address from the request", "WEB-CODE-008": "Secret written to a log",
              "WEB-CODE-009": "CSRF protection turned off", "WEB-CODE-010": "Unsafe XML parsing", "WEB-CODE-011": "Shell command built from text"}
    for (rule, severity), found in sorted(hits.items()):
        found = sorted(set(found))
        lines = ", ".join(str(n) for n, _ in found[:6])
        add(severity, rule, titles[rule], f"{label}: {_listed([w for _, w in found], 4)} (line{'s' if len(found) > 1 else ''} {lines}).",
            sid, [*jp, "py", rule, severity.lower()])


def _own_nodes(stmt):
    """The expressions of one statement, without descending into nested statement blocks (they are scanned on their own)."""
    todo = [v for k, v in ast.iter_fields(stmt) if k not in ("body", "orelse", "finalbody", "handlers")]
    while todo:
        item = todo.pop()
        if isinstance(item, list):
            todo.extend(item)
        elif isinstance(item, ast.AST) and not isinstance(item, ast.stmt):
            yield item
            todo.extend(v for _, v in ast.iter_fields(item))
