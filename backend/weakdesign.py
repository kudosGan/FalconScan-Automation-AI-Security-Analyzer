"""Design and authentication weaknesses that look alike in every language (OWASP Top 10 2021: A04, A07, A08, A09).

One table per language (JavaScript/TypeScript, C#, Python, Java, PHP, Go) for the same seven checks:
  WEB-CODE-012 session or sign-in cookies without Secure or HttpOnly
  WEB-CODE-013 no limit on sign-in attempts (checked across the whole project)
  WEB-CODE-014 sign-in tokens that never expire
  WEB-CODE-015 error details or stack traces sent back to the user
  WEB-CODE-016 errors silently ignored
  WEB-CODE-017 request data saved straight into a record (mass assignment)
  WEB-CODE-018 file uploads with no check of type or size
They work on the file with comments removed and look for patterns, so they point at code to review rather than prove a flaw.
"""
import re

from modeldriven import _listed

LANGS = {"js": re.compile(r"(?i)\.(js|jsx|ts|tsx|mjs|cjs|vue|svelte)$"), "cs": re.compile(r"(?i)\.(cs|cshtml)$"), "py": re.compile(r"(?i)\.py$"),
         "java": re.compile(r"(?i)\.java$"), "php": re.compile(r"(?i)\.(php|phtml)$"), "go": re.compile(r"(?i)\.go$")}

COOKIES = {
    "js": r"\b(?:secure|httpOnly)\s*:\s*false\b|\bsameSite\s*:\s*['\"]none['\"](?![^}]*secure\s*:\s*true)",
    "cs": r"\b(?:HttpOnly|Secure)\s*=\s*false\b|\bSecurePolicy\s*=\s*CookieSecurePolicy\.None\b|\bCookieSecurePolicy\.None\b",
    "py": r"\bset_cookie\s*\([^)]*\b(?:httponly|secure)\s*=\s*False\b",
    "java": r"\.set(?:HttpOnly|Secure)\s*\(\s*false\s*\)|\.(?:httpOnly|secure)\s*\(\s*false\s*\)",
    "php": r"['\"](?:httponly|secure)['\"]\s*=>\s*false\b|\bsetcookie\s*\(\s*['\"](?:\w*(?:sess|token|auth|remember)\w*)['\"]\s*,(?:[^,()]|\([^()]*\))*(?:,(?:[^,()]|\([^()]*\))*)?\)",
    "go": r"\b(?:HttpOnly|Secure)\s*:\s*false\b",
}
TOKEN_MADE = {
    "js": (r"\bjwt\.sign\s*\(", r"expiresIn|\bexp\s*:|\bmaxAge\b"),
    "cs": (r"\bnew\s+JwtSecurityToken\s*\(|\bSecurityTokenDescriptor\b", r"\bexpires\s*:|\bExpires\s*="),
    "py": (r"\bjwt\.encode\s*\(", r"['\"]exp['\"]|\bexp\s*=|timedelta"),
    "java": (r"\bJwts\.builder\s*\(|\bJWT\.create\s*\(", r"setExpiration|\.expiration\s*\(|withExpiresAt"),
    "php": (r"\bJWT::encode\s*\(", r"['\"]exp['\"]"),
    "go": (r"\bjwt\.NewWithClaims\s*\(|\bjwt\.New\s*\(", r"ExpiresAt|\"exp\""),
}
ERROR_OUT = {
    "js": r"\bres\.\w+\s*\([^;\n]*\b(?:err|e|error|ex)\.stack\b",
    "cs": r"\bapp\.UseDeveloperExceptionPage\s*\(|\b(?:Ok|BadRequest|Content|StatusCode|Problem)\s*\([^;\n]*\b(?:ex|e|exception)\.(?:StackTrace|ToString\s*\(\))",
    "py": r"\b(?:return|jsonify|HttpResponse|JsonResponse|Response|make_response)\b[^\n]*\btraceback\.format_exc\s*\(|\bDEBUG_PROPAGATE_EXCEPTIONS\s*=\s*True",
    "java": r"\.printStackTrace\s*\(\s*(?:response\.getWriter|out|writer|new\s+PrintWriter)|\bExceptionUtils\.getStackTrace\s*\([^)]*\)[^;\n]*(?:ResponseEntity|body|write)|"
            r"(?:ResponseEntity|body)\s*\([^;\n]*\b(?:e|ex|exception)\.(?:getStackTrace|toString)\s*\(|(?:ResponseEntity|\.body|write)[^;\n]*\bExceptionUtils\.getStackTrace\s*\(",
    "php": r"\b(?:echo|print|die|exit)\b[^;\n]*(?:->getMessage\s*\(\)|->getTraceAsString\s*\(\)|\bmysqli?_error\s*\(|->error\b)|\bor\s+die\s*\([^)]*_error",
    "go": r"\bhttp\.Error\s*\(\s*w\s*,\s*err\.Error\s*\(\s*\)",
}
IGNORED = {
    "js": r"\bcatch\s*(?:\(\s*\w*\s*\))?\s*\{\s*\}|\.catch\s*\(\s*\(\s*\w*\s*\)\s*=>\s*\{\s*\}\s*\)",
    "cs": r"\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}",
    "py": r"\bexcept\b[^:\n]*:\s*\n\s*pass\b|\bexcept\b[^:\n]*:\s*pass\b",
    "java": r"\bcatch\s*\([^)]*\)\s*\{\s*\}",
    "php": r"\bcatch\s*\([^)]*\)\s*\{\s*\}",
    "go": r"\bif\s+err\s*!=\s*nil\s*\{\s*\}",
}
MASS_ASSIGN = {
    "js": r"\.(?:create|update|updateOne|updateMany|insertOne|findByIdAndUpdate|findOneAndUpdate|build|upsert|merge)\s*\(\s*(?:[^,()]+,\s*)?(?:\{\s*\.\.\.)?req\.body\s*\}?\s*[,)]|"
          r"\bObject\.assign\s*\(\s*\w+\s*,\s*req\.body\s*\)|\bnew\s+[A-Z]\w*\s*\(\s*req\.body\s*\)",
    "cs": r"\bTryUpdateModel(?:Async)?\s*\(\s*\w+\s*\)",
    "py": r"\b[A-Z]\w*(?:\.objects\.(?:create|update|update_or_create))?\s*\(\s*\*\*\s*request\.(?:json|data|POST|form|get_json\(\))|"
          r"\bfields\s*=\s*['\"]__all__['\"]",
    "java": r"\bBeanUtils\.copyProperties\s*\(\s*\w*(?:[Rr]equest|[Dd]to|[Ff]orm|body)\w*\s*,|\.readerForUpdating\s*\(",
    "php": r"::(?:create|forceCreate|firstOrCreate|updateOrCreate)\s*\(\s*\$request->all\s*\(\s*\)|->(?:update|fill|forceFill)\s*\(\s*\$request->all\s*\(\s*\)|"
           r"\bprotected\s+\$guarded\s*=\s*\[\s*\]",
    "go": r"\.(?:Updates|Create|Save)\s*\(\s*&?\w*(?:[Ii]nput|[Rr]eq|[Bb]ody|[Pp]ayload)\w*\s*\)",
}
UPLOAD = {
    "js": (r"\bmulter\s*\(|\bfileUpload\s*\(", r"fileFilter|limits\s*:|fileSize|mimetype"),
    "cs": (r"\bIFormFile\b[\s\S]{0,400}?\.CopyTo(?:Async)?\s*\(", r"\.Length\s*[<>]|\.ContentType|GetExtension|RequestSizeLimit|MaxRequestBodySize|AllowedExtensions"),
    "py": (r"\brequest\.files\b[\s\S]{0,400}?\.save\s*\(|\bFileField\b|\bUploadFile\b", r"allowed_file|ALLOWED_EXTENSIONS|mimetype|content_type|MAX_CONTENT_LENGTH|FileExtensionValidator|\.size\s*[<>]"),
    "java": (r"\bMultipartFile\b[\s\S]{0,400}?\.(?:transferTo|getBytes|getInputStream)\s*\(", r"getContentType|endsWith|getSize\s*\(\s*\)\s*[<>]|max-file-size|ALLOWED"),
    "php": (r"\bmove_uploaded_file\s*\(|->store(?:As)?\s*\(", r"PATHINFO_EXTENSION|finfo|mime_content_type|getClientOriginalExtension|['\"]mimes:|['\"]max:|\$_FILES\[[^\]]+\]\[['\"]size"),
    "go": (r"\.FormFile\s*\(", r"MaxBytesReader|ParseMultipartForm\s*\(\s*\d|DetectContentType|\.Size\s*[<>]|filepath\.Ext"),
}
LOGIN = re.compile(r"""["'`/](?:api/)?(?:v\d+/)?(?:auth/|account/|users?/)?(?:log-?in|sign-?in|token|authenticate)["'`/?]""", re.I)
LIMITER = re.compile(r"express-rate-limit|rate-limiter-flexible|@nestjs/throttler|express-slow-down|\brateLimit\s*\(|flask_limiter|\bLimiter\s*\(|"
                     r"django_ratelimit|\bratelimit\b|AddRateLimiter|UseRateLimiter|EnableRateLimiting|\bRateLimiter\b|bucket4j|Bucket4j|resilience4j|"
                     r"throttle:|ThrottleRequests|RateLimiter::|golang\.org/x/time/rate|tollbooth|ulule/limiter|httprate|\blimiter\.New|"
                     r"failed_?attempts|failedAttempts|AccessFailedCount|LockoutEnabled|MaxFailedAccessAttempts|lockout|login_attempts|loginAttempts", re.I)

TITLES = {"WEB-CODE-012": "Sign-in cookie without Secure or HttpOnly", "WEB-CODE-013": "No limit on sign-in attempts",
          "WEB-CODE-014": "Sign-in token that never expires", "WEB-CODE-015": "Error details sent to the user",
          "WEB-CODE-016": "Error silently ignored", "WEB-CODE-017": "Request data saved straight into a record",
          "WEB-CODE-018": "File upload without type or size checks"}


def language(path: str) -> str | None:
    return next((k for k, rx in LANGS.items() if rx.search(path)), None)


def check(label: str, path: str, code: str, add, sid: str, jp: list) -> None:
    """code: the file with comments blanked out (line numbers kept)."""
    lang = language(path)
    if not lang:
        return
    line = lambda at: code.count("\n", 0, at) + 1
    found: dict[tuple[str, str], list[int]] = {}

    def note(rule: str, severity: str, at: int) -> None:
        found.setdefault((rule, severity), []).append(line(at))

    for rule, severity, table in (("WEB-CODE-012", "Medium", COOKIES), ("WEB-CODE-015", "Medium", ERROR_OUT),
                                  ("WEB-CODE-016", "Low", IGNORED), ("WEB-CODE-017", "Medium", MASS_ASSIGN)):
        for m in re.finditer(table[lang], code):
            note(rule, severity if not (rule == "WEB-CODE-015" and lang == "go") else "Low", m.start())
    if lang == "cs" and "WEB-CODE-015" in {r for r, _ in found} and re.search(r"\bIsDevelopment\s*\(\s*\)", code):
        # UseDeveloperExceptionPage inside an IsDevelopment() check is the safe, standard pattern
        hits = [m.start() for m in re.finditer(ERROR_OUT["cs"], code) if "UseDeveloperExceptionPage" not in m.group(0)]
        found.pop(("WEB-CODE-015", "Medium"), None)
        for at in hits:
            note("WEB-CODE-015", "Medium", at)
    made, expiry = TOKEN_MADE[lang]
    if re.search(made, code) and not re.search(expiry, code, re.I):
        note("WEB-CODE-014", "Medium", re.search(made, code).start())
    upload, checks = UPLOAD[lang]
    if re.search(upload, code) and not re.search(checks, code):
        note("WEB-CODE-018", "Medium", re.search(upload, code).start())

    why = {"WEB-CODE-012": "sets a cookie that scripts can read or that is sent without HTTPS",
           "WEB-CODE-014": "creates sign-in tokens with no expiry, so a stolen token works for ever",
           "WEB-CODE-015": "sends error details or a stack trace to the user, which shows how the server works",
           "WEB-CODE-016": "catches errors and does nothing, so failures and attacks leave no trace",
           "WEB-CODE-017": "saves the whole request into a record, so a caller can set fields such as role or owner",
           "WEB-CODE-018": "accepts uploaded files with no visible check of their type or size"}
    for (rule, severity), lines in sorted(found.items()):
        lines = sorted(set(lines))
        add(severity, rule, TITLES[rule], f"{label} {why[rule]} (line{'s' if len(lines) > 1 else ''} {', '.join(map(str, lines[:6]))}).",
            sid, [*jp, "design", rule])


def project(files: list, add) -> None:
    """No limit on sign-in attempts: the project has a sign-in route but no rate limiter or lock-out anywhere (OWASP A07)."""
    code_files = [f for f in files if language(str(f.get("path", ""))) or str(f.get("path", "")).lower().endswith(
        ("package.json", "requirements.txt", "pyproject.toml", "pom.xml", "build.gradle", "composer.json", "go.mod", ".csproj", "appsettings.json"))]
    sign_in = [str(f["path"]) for f in code_files if language(str(f.get("path", ""))) and LOGIN.search(f.get("text") or "")]
    if sign_in and not any(LIMITER.search(f.get("text") or "") for f in code_files):
        add("Medium", "WEB-CODE-013", TITLES["WEB-CODE-013"],
            f"The project has a sign-in or token address ({_listed(sign_in, 3)}) but no rate limiter or account lock-out anywhere, so passwords "
            "can be guessed without limit. If a gateway or the identity provider limits attempts, keep that as evidence.", "flow", ["design", "WEB-CODE-013"])


FIXES = {
    "WEB-CODE-012": ["Set Secure, HttpOnly and SameSite=Lax (or Strict) on session and sign-in cookies."],
    "WEB-CODE-013": ["Limit sign-in attempts per account and per address (for example 5 a minute), and lock or slow down after repeated failures."],
    "WEB-CODE-014": ["Give every token an expiry (15 to 60 minutes for access tokens) and use refresh tokens that can be revoked."],
    "WEB-CODE-015": ["Return a short message and an error number; write the details to the server log only.",
                     "Use the developer error page only when the environment is Development."],
    "WEB-CODE-016": ["Log the error with enough context, and handle it or pass it on. Never leave a catch or except block empty."],
    "WEB-CODE-017": ["Copy only the allowed fields from the request (an allow-list or a separate input model), and set roles, owners and prices on the server.",
                     "In Laravel, list $fillable; in Django forms and serializers, list the fields."],
    "WEB-CODE-018": ["Check the file type against an allow-list (by content, not only the name), limit the size, store uploads outside the web folder "
                     "under a generated name, and scan them if possible."],
}
ALTERNATIVES = {
    "WEB-CODE-012": ("Framework session defaults", "Use the framework's session settings, which can set safe cookie flags for the whole app."),
    "WEB-CODE-013": ("Gateway or identity provider", "Let the API gateway or identity provider limit sign-in attempts and detect attacks."),
    "WEB-CODE-014": ("Managed identity provider", "Let an identity provider issue short-lived tokens."),
    "WEB-CODE-015": ("Central error handler", "Use one error handler that maps every error to a safe answer."),
    "WEB-CODE-016": ("Error monitoring", "Send unexpected errors to a monitoring service so none go unseen."),
    "WEB-CODE-017": ("Separate input models", "Bind requests to input models that only have the fields a caller may set."),
    "WEB-CODE-018": ("Object storage with scanning", "Upload straight to object storage with size limits and malware scanning."),
}
