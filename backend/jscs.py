"""The checks that Python, Java, PHP and Go already had, for JavaScript/TypeScript (Node, Express, Next.js) and C# (ASP.NET).

Called by codesec.check() with the names that hold request data (followed several steps now, see codesec._tainted) and a function
that says whether an expression comes from the request. Covers OWASP A01 (path traversal, open redirects, CSRF), A02 (weak
hashing and ciphers, predictable tokens), A05 (debug settings), A08 (unsafe deserialization), A09 (secrets in logs) and
A03 (XML entities, shell commands put together from text). Nothing is run or sent.
"""
import re

from gocode import _args
from modeldriven import _listed

TOKEN_WORD = re.compile(r"(?i)token|secret|password|passwd|otp|nonce|salt|session|apikey|api_key|reset|verification|code|key|guid|uuid|id$")
TOKEN_STRICT = re.compile(r"(?i)token|secret|password|passwd|otp|nonce|salt|session|apikey|api_key|reset|verification|key")
SECRET_NAME = re.compile(r"(?i)(password|passwd|pwd|passphrase|secret|token|apikey|api_key|accesskey|privatekey|cardnumber|cvv|ssn)")
NOT_SECRET = re.compile(r"(?i)(id|ids|count|length|len|url|uri|type|name|field|label|hash|hashed|policy|expiry|expires|header|hint|prompt)$")
PASSWORD_NEAR = re.compile(r"(?i)pass(word|wd)?|pwd")
PRIVATE = {"cs": re.compile(r"(?i)\.(cs|cshtml)$")}

# ---- JavaScript / TypeScript ---------------------------------------------------------------------------------------------
JS_FILE_SINK = re.compile(r"\bfs(?:\.promises)?\.(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|appendFile|appendFileSync|unlink|unlinkSync|"
                          r"readdir|readdirSync|rm|rmSync|rmdir|stat|statSync|access|open|createWriteStream|copyFile|rename)\s*\(|\bres\.(?:sendFile|download)\s*\(|"
                          r"\b(?:readFile|readFileSync|createReadStream|writeFile|unlink)\s*\(")
JS_FILE_SAFE = re.compile(r"\.startsWith\s*\(\s*(?:base|root|dir|upload|public|static|safe)\w*|\bpath\.relative\s*\(|\.includes\s*\(\s*['\"]\.\.|"
                          r"\bresolve\s*\([^)]*\)\s*\.startsWith\s*\(|\bsanitize-filename\b|\bsanitizeFilename\s*\(")
JS_BASENAME = re.compile(r"\bpath\.basename\s*\(")
JS_DESERIALIZE = re.compile(r"\b(?:serialize|nodeSerialize|node_serialize)\.unserialize\s*\(|require\s*\(\s*['\"]node-serialize['\"]\s*\)|"
                            r"from\s+['\"]node-serialize['\"]|\bv8\.deserialize\s*\(")
JS_DEBUG = re.compile(r"\bapp\.use\s*\(\s*errorhandler\s*\(|\bapp\.set\s*\(\s*['\"]env['\"]\s*,\s*['\"]development['\"]|"
                      r"\bexpress\.static\s*\(\s*(?:__dirname|process\.cwd\s*\(\s*\)|['\"]\.{1,2}/?['\"]|['\"]/['\"])\s*[,)]|\bserveIndex\s*\(|"
                      r"\bapp\.use\s*\(\s*['\"]/?(?:debug|swagger-ui|api-docs|graphiql)['\"]|\bgraphiql\s*:\s*true|\bintrospection\s*:\s*true|"
                      r"\bplayground\s*:\s*true|\bapp\.listen\s*\([^)]*['\"]0\.0\.0\.0['\"]\s*\)\s*;?\s*//\s*debug")
JS_WEAK_HASH = re.compile(r"\bcreateHash\s*\(\s*['\"](?:md5|sha1|sha-1|md4|ripemd160)['\"]\s*\)", re.I)
JS_WEAK_CIPHER = re.compile(r"\bcrypto\.createCipher(?:iv)?\s*\(\s*['\"](?:des[\w-]*|rc2[\w-]*|rc4[\w-]*|bf[\w-]*|blowfish|aes-\d+-ecb|[\w-]*ecb)['\"]|"
                            r"\bcrypto\.create(?:Cipher|Decipher)\s*\(\s*['\"]aes|\bcrypto\.createCipher\s*\(", re.I)
JS_LOW_BCRYPT = re.compile(r"\bbcrypt(?:js)?\.(?:hash|hashSync|genSalt|genSaltSync)\s*\((?:[^,()]+,\s*)?([0-9])\s*[,)]")
JS_RANDOM = re.compile(r"\bMath\.random\s*\(")
JS_REDIRECT = re.compile(r"\bres\.redirect\s*\(|\bNextResponse\.redirect\s*\(|\bredirect\s*\(\s*(?=req|request|params|query)|\b(?:ctx|reply)\.redirect\s*\(")
JS_REDIRECT_SAFE = re.compile(r"startsWith\s*\(\s*['\"]/(?!/)|isSafeRedirect|isLocalUrl|allowedHosts|allowedRedirects|whitelist|allowlist|new\s+URL\s*\([^)]*\)\.(?:origin|host|hostname)", re.I)
JS_LOGGING = re.compile(r"\bconsole\.(?:log|info|debug|warn|error|trace)\s*\(|\b(?:logger|log|winston|pino|bunyan|Log)\.(?:log|info|debug|warn|error|fatal|trace|verbose)\s*\(")
JS_CSRF_OFF = re.compile(r"\bcsrf\s*:\s*false\b|\bcsurf\s*\([^)]*ignoreMethods\s*:\s*\[[^\]]*['\"]POST['\"]|\bcheckOrigin\s*:\s*false|\bcheckCsrf\s*:\s*false", re.I)
JS_XML = re.compile(r"\bnoent\s*:\s*true|\bexpand_entities\s*:\s*true|\bprocessExternalEntities\s*:\s*true|\bresolveExternalEntities\s*:\s*true")
JS_EXEC = re.compile(r"(?<![\w$.])(?:exec|execSync)\s*\(|\b(?:child_process|cp|childProcess)\.(?:exec|execSync)\s*\(")
JS_BUILT = re.compile(r"`[^`]*\$\{|\"[^\"\n]*\"\s*\+\s*[\w(]|'[^'\n]*'\s*\+\s*[\w(]|\b[\w)\]]\s*\+\s*[\"'`]")

# ---- C# ------------------------------------------------------------------------------------------------------------------
CS_FILE_SINK = re.compile(r"\bFile\.(?:ReadAllText|ReadAllBytes|ReadAllLines|ReadLines|OpenRead|OpenText|Open|Create|WriteAllText|WriteAllBytes|AppendAllText|"
                          r"Delete|Copy|Move|Exists)(?:Async)?\s*\(|\bnew\s+(?:FileStream|StreamReader|StreamWriter)\s*\(|\bPhysicalFile\s*\(|"
                          r"\bDirectory\.(?:GetFiles|GetDirectories|EnumerateFiles|Delete|CreateDirectory)\s*\(|\bFile\s*\(\s*System\.IO\.File\.|"
                          r"\bFileInfo\s*\(|\bResults\.File\s*\(|\bFileProvider\.GetFileInfo\s*\(")
CS_FILE_SAFE = re.compile(r"\bPath\.GetFullPath\s*\([^)]*\)\s*\.StartsWith\s*\(|\.StartsWith\s*\(\s*(?:baseDir|root|BaseDirectory|uploadRoot|safeRoot)\w*|"
                          r"\bPath\.IsPathRooted\s*\(|\.Contains\s*\(\s*\"\.\.\"")
CS_BASENAME = re.compile(r"\bPath\.GetFileName\s*\(")
CS_DESERIALIZE = re.compile(r"\bnew\s+(?:BinaryFormatter|NetDataContractSerializer|SoapFormatter|LosFormatter|ObjectStateFormatter)\s*\(|"
                            r"\bTypeNameHandling\s*=\s*TypeNameHandling\.(?:All|Auto|Objects|Arrays)\b|\bTypeNameHandling\.(?:All|Auto|Objects|Arrays)\b|"
                            r"\bnew\s+JavaScriptSerializer\s*\(\s*new\s+SimpleTypeResolver|\bnew\s+DataContractJsonSerializer\s*\([^)]*Type\.GetType\s*\(|"
                            r"\bXmlSerializer\s*\(\s*Type\.GetType\s*\(")
CS_WEAK_HASH = re.compile(r"\b(?:MD5|SHA1)\.Create\s*\(|\bnew\s+(?:MD5|SHA1)(?:CryptoServiceProvider|Managed|Cng)\s*\(|\bHashAlgorithm\.Create\s*\(\s*\"(?:MD5|SHA1|SHA-1)\"|"
                          r"\b(?:MD5|SHA1)\.HashData\s*\(")
CS_WEAK_CIPHER = re.compile(r"\bnew\s+(?:DES|TripleDES|RC2)(?:CryptoServiceProvider|Cng)?\s*\(|\b(?:DES|TripleDES|RC2)\.Create\s*\(|\bCipherMode\.ECB\b|"
                            r"\bMode\s*=\s*CipherMode\.ECB")
CS_PBKDF = re.compile(r"\bnew\s+Rfc2898DeriveBytes\s*\(")
CS_RANDOM = re.compile(r"\bnew\s+Random\s*\(|\bRandom\.Shared\b")
CS_REDIRECT = re.compile(r"(?<![\w.])Redirect(?:Permanent)?\s*\(|\bResponse\.Redirect\s*\(|\bResults\.Redirect\s*\(|\bnew\s+RedirectResult\s*\(")
CS_REDIRECT_SAFE = re.compile(r"\bIsLocalUrl\s*\(|\bLocalRedirect\s*\(|\bUri\.TryCreate[^;]*\bHost\b|AllowedRedirect|allowedHosts", re.I)
CS_LOGGING = re.compile(r"\b_?[lL]og(?:ger)?\.(?:Log|LogTrace|LogDebug|LogInformation|LogWarning|LogError|LogCritical|Trace|Debug|Information|Warning|Error|Fatal|Verbose)\s*\(|"
                        r"\bConsole\.Write(?:Line)?\s*\(|\b(?:Debug|Trace)\.Write(?:Line)?\s*\(|\bLog\.(?:Debug|Information|Warning|Error|Fatal|Verbose)\s*\(")
CS_CSRF_OFF = re.compile(r"\[IgnoreAntiforgeryToken\b|\.DisableAntiforgery\s*\(|\bnew\s+IgnoreAntiforgeryTokenAttribute\s*\(|AutoValidateAntiforgeryToken\s*=\s*false")
CS_XML = re.compile(r"\bDtdProcessing\s*=\s*DtdProcessing\.Parse\b|\bnew\s+XmlUrlResolver\s*\(|\bProhibitDtd\s*=\s*false\b|\bXmlResolver\s*=\s*new\s+XmlUrlResolver")
CS_XMLTEXT = re.compile(r"\bnew\s+XmlTextReader\s*\(")
CS_PROCESS = re.compile(r"\bArguments\s*=\s*(?:\$@?\"[^\"\n]*\{|@?\"[^\"\n]*\"\s*\+)|\bProcess\.Start\s*\(\s*\"(?:cmd|powershell|bash|sh)(?:\.exe)?\"\s*,\s*(?:\$\"[^\"\n]*\{|\"[^\"\n]*\"\s*\+)")
CS_SHELL = re.compile(r"\bFileName\s*=\s*@?\"(?:cmd|powershell|pwsh|/bin/(?:ba)?sh|bash|sh)(?:\.exe)?\"|\bProcess\.Start\s*\(\s*\"(?:cmd|powershell|bash|sh)(?:\.exe)?\"")

TITLES = {"WEB-CODE-001": "Unsafe deserialization", "WEB-CODE-003": "File path taken from the request", "WEB-CODE-004": "Debug mode or unsafe framework setting",
          "WEB-CODE-005": "Weak hashing or encryption", "WEB-CODE-006": "Predictable random value used for a secret",
          "WEB-CODE-007": "Redirect to an address from the request", "WEB-CODE-008": "Secret written to a log", "WEB-CODE-009": "CSRF protection turned off",
          "WEB-CODE-010": "Unsafe XML parsing", "WEB-CODE-011": "Shell command built from text"}


def _enclosing(code: str, at: int) -> str:
    """The name of the function or method that holds position 'at', judged by the nearest declaration above it."""
    name = ""
    for m in re.finditer(r"\bfunction\s+(\w+)|\b(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?(?:function\b|\([^)]*\)\s*=>)|"
                         r"(?:public|private|protected|internal|static|async)\s[\w<>\[\],.?\s]*?\b(\w+)\s*\([^)]*\)\s*\{|\b(\w+)\s*\([^)]*\)\s*\{", code[:at]):
        name = next(g for g in m.groups() if g)
    return name


def check(label: str, path: str, code: str, add, sid: str, jp: list, tainted: set, from_request) -> None:
    """code: the file with comments blanked out (line numbers kept). from_request(expr, tainted) says whether an expression holds request data."""
    csharp = bool(PRIVATE["cs"].search(path))
    hits: dict[tuple[str, str], list] = {}

    def hit(rule: str, severity: str, at: int, what: str) -> None:
        hits.setdefault((rule, severity), []).append((code.count("\n", 0, at) + 1, what))

    def calls(rx):
        for m in rx.finditer(code):
            if m.group(0).rstrip().endswith("("):
                yield m, _args(code, m)

    # ---- A08 unsafe deserialization
    for m in (CS_DESERIALIZE if csharp else JS_DESERIALIZE).finditer(code):
        hit("WEB-CODE-001", "High", m.start(), m.group(0).strip(" (")[:60] + " loads data in a way that can run code")
    # ---- A01 path traversal
    sink, safe, basename = (CS_FILE_SINK, CS_FILE_SAFE, CS_BASENAME) if csharp else (JS_FILE_SINK, JS_FILE_SAFE, JS_BASENAME)
    validated = bool(safe.search(code))
    for m, a in calls(sink):
        first = a[0] if a else ""
        if (m.group(0).startswith("res.sendFile") or m.group(0).startswith("res.download")) and len(a) > 1 and "root" in a[1]:
            continue                                            # Express refuses '..' when a root folder is given
        if basename.search(first) or validated:
            continue
        if from_request(first, tainted):
            hit("WEB-CODE-003", "High", m.start(), f"{m.group(0).strip(' (')}() with a path from the request")
    # ---- A02 weak hashing and ciphers, predictable tokens
    for m in (CS_WEAK_HASH if csharp else JS_WEAK_HASH).finditer(code):
        if PASSWORD_NEAR.search(code[max(0, m.start() - 300):m.end() + 300]):
            hit("WEB-CODE-005", "Medium", m.start(), "a fast hash is used for a password (use bcrypt, scrypt or Argon2)")
    for m in (CS_WEAK_CIPHER if csharp else JS_WEAK_CIPHER).finditer(code):
        hit("WEB-CODE-005", "Medium", m.start(), "a weak cipher, ECB mode or a cipher with no IV is used")
    if csharp:
        for m in CS_PBKDF.finditer(code):
            parts = [x for x in _args(code, m) if x.strip()]
            iterations = re.fullmatch(r"\s*(\d[\d_]*)\s*", parts[2]) if len(parts) >= 3 else None
            if len(parts) < 3 or (iterations and int(iterations.group(1).replace("_", "")) < 100000):
                hit("WEB-CODE-005", "Medium", m.start(), "Rfc2898DeriveBytes with the old default of 1000 iterations or fewer than 100,000")
    else:
        for m in JS_LOW_BCRYPT.finditer(code):
            if int(m.group(1)) < 10:
                hit("WEB-CODE-005", "Medium", m.start(), f"bcrypt cost {m.group(1)} is too low (use 10 or more)")
    for m in (CS_RANDOM if csharp else JS_RANDOM).finditer(code):
        stmt = code[max(code.rfind(";", 0, m.start()), code.rfind("{", 0, m.start()), code.rfind("\n", 0, m.start())) + 1:m.start()]
        target = re.search(r"([\w$]+)\s*(?:\[[^\]]*\])?\s*[:=]\s*[^=]*$", stmt)
        name = _enclosing(code, m.start())
        if (target and TOKEN_STRICT.search(target.group(1))) or re.search(r"(?i)(?:token|password|otp|secret|apikey|generate(?:Id|Code|Key))", name):
            hit("WEB-CODE-006", "Medium", m.start(), f"{'Random' if csharp else 'Math.random'} used for {target.group(1) if target else name + '()'}")
    # ---- open redirects
    redirect, redirect_safe = (CS_REDIRECT, CS_REDIRECT_SAFE) if csharp else (JS_REDIRECT, JS_REDIRECT_SAFE)
    if not redirect_safe.search(code):
        for m, a in calls(redirect):
            target = a[-1] if m.group(0).startswith(("res.redirect", "ctx.redirect", "reply.redirect")) and a else (a[0] if a else "")
            if from_request(target, tainted):
                hit("WEB-CODE-007", "Medium", m.start(), "a redirect to an address from the request")
    # ---- A09 secrets in logs
    for m, a in calls(CS_LOGGING if csharp else JS_LOGGING):
        text = ",".join(a)
        if not csharp:      # values inside a template literal: `user ${token}` holds the name token
            text = re.sub(r"`((?:[^`\\]|\\.)*)`", lambda m: " , ".join(re.findall(r"\$\{([^}]*)\}", m.group(1))), text)
        words = [w for w in re.findall(r"(?<![\"\w.])([A-Za-z_$][\w$]*)\b(?![\"(])", re.sub(r"\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|`[^`]*`", "\"\"", text))
                 if SECRET_NAME.search(w) and not NOT_SECRET.search(w)]
        words += [w for w in re.findall(r"\.([A-Za-z_$][\w$]*)\b(?!\()", re.sub(r"\"(?:\\.|[^\"\\])*\"", "\"\"", text)) if SECRET_NAME.search(w) and not NOT_SECRET.search(w)]
        if csharp:
            words += [w for w in re.findall(r"\{@?([A-Za-z_]\w*)[,:}]", " ".join(re.findall(r"\$?@?\"(?:\\.|[^\"\\])*\"", text))) if SECRET_NAME.search(w) and not NOT_SECRET.search(w)]
        if words:
            hit("WEB-CODE-008", "Medium", m.start(), f"a log line includes {words[0]}")
    # ---- A01 / A03 / A05 settings that weaken protection
    for m in (CS_CSRF_OFF if csharp else JS_CSRF_OFF).finditer(code):
        hit("WEB-CODE-009", "Medium", m.start(), "CSRF protection is turned off")
    for m in (CS_XML if csharp else JS_XML).finditer(code):
        hit("WEB-CODE-010", "Medium", m.start(), "XML is parsed with outside entities or DTDs allowed")
    if csharp and CS_XMLTEXT.search(code) and not re.search(r"DtdProcessing\s*=\s*DtdProcessing\.(?:Prohibit|Ignore)|ProhibitDtd\s*=\s*true", code):
        hit("WEB-CODE-010", "Medium", CS_XMLTEXT.search(code).start(), "XmlTextReader is used without turning off DTD processing")
    if not csharp:
        for m in JS_DEBUG.finditer(code):
            hit("WEB-CODE-004", "Medium", m.start(), "a debug helper, an open API explorer or the whole project folder is served to visitors")
        for m, a in calls(JS_EXEC):
            if a and JS_BUILT.search(a[0]) and not from_request(a[0], tainted):
                hit("WEB-CODE-011", "Medium", m.start(), "a command put together from text runs through a shell")
    elif CS_SHELL.search(code):
        for m in CS_PROCESS.finditer(code):
            hit("WEB-CODE-011", "Medium", m.start(), "a command line put together from text is run through a shell")

    for (rule, severity), found in sorted(hits.items()):
        found = sorted(set(found))
        lines = ", ".join(str(n) for n, _ in found[:6])
        whats = list(dict.fromkeys(w for _, w in found))
        add(severity, rule, TITLES[rule], f"{label}: {_listed(whats, 4)} (line{'s' if len(found) > 1 else ''} {lines}).", sid, [*jp, "cs" if csharp else "js", rule, severity.lower()])


CONFIG_RISKS = (
    (re.compile(r"(?is)<compilation\b[^>]*\bdebug\s*=\s*[\"']true[\"']"), "Medium", "compiled in debug mode"),
    (re.compile(r"(?is)<customErrors\b[^>]*\bmode\s*=\s*[\"']Off[\"']"), "Medium", "full error pages are shown to everyone (customErrors Off)"),
    (re.compile(r"(?is)<trace\b[^>]*\benabled\s*=\s*[\"']true[\"']"), "Medium", "page tracing is on"),
    (re.compile(r"(?is)<httpCookies\b[^>]*\b(?:requireSSL|httpOnlyCookies)\s*=\s*[\"']false[\"']"), "Medium", "cookies are not Secure or HttpOnly"),
    (re.compile(r"(?is)<forms\b[^>]*\brequireSSL\s*=\s*[\"']false[\"']"), "Medium", "the sign-in cookie is sent without HTTPS"),
    (re.compile(r"\"DetailedErrors\"\s*:\s*true", re.I), "Medium", "detailed error pages are on"),
    (re.compile(r"\"AllowedHosts\"\s*:\s*\"\*\""), "Low", "every host name is accepted (AllowedHosts is *)"),
)


def check_config(label: str, text: str, add, sid: str, jp: list) -> None:
    """web.config and appsettings.json: ASP.NET settings that expose too much."""
    for severity in ("Medium", "Low"):
        found = [(text.count("\n", 0, m.start()) + 1, why) for rx, sev, why in CONFIG_RISKS if sev == severity for m in rx.finditer(text)]
        if found:
            add(severity, "WEB-CODE-004", TITLES["WEB-CODE-004"],
                f"{label}: {_listed(list(dict.fromkeys(w for _, w in found)), 4)} (line{'s' if len(found) > 1 else ''} {', '.join(str(n) for n, _ in found[:6])}).",
                sid, [*jp, "cs-config", severity.lower()])
