"""Desktop applications in C#, Java and C/C++: which outside addresses, services and libraries are built into the source.

Read from source only. An address put together while the program runs, or one inside a compiled library, cannot be seen,
so "nothing found" never means the program makes no connection. Watching the running program is needed to show that.
"""
from __future__ import annotations

import ipaddress
import re

SOURCE = re.compile(r"(?i)\.(cs|xaml|java|c|cc|cpp|cxx|h|hpp|hxx)$")
NATIVE = re.compile(r"(?i)\.(c|cc|cpp|cxx|h|hpp|hxx)$")
PROJECT = re.compile(r"(?i)(^|/)([^/]+\.(csproj|vbproj|fsproj|vcxproj)|packages\.config|pom\.xml|build\.gradle(\.kts)?|vcpkg\.json|conanfile\.(txt|py)|cmakelists\.txt)$|\.manifest$")
SETTINGS = re.compile(r"(?i)(\.(config|properties|ini)|(^|/)appsettings(\.[\w\-]+)?\.json)$")
BINARY = re.compile(r"(?i)\.(dll|jar|so|dylib|lib|a|exe|ocx)$")
DESKTOP_MARK = re.compile(r"\bSystem\.Windows\b|\bMicrosoft\.UI\.Xaml\b|\bAvalonia\b|<UseWPF>\s*true|<UseWindowsForms>\s*true|<OutputType>\s*WinExe|"
                          r"\bimport\s+(?:javax\.swing|javafx|java\.awt|org\.eclipse\.swt)\b", re.I)

ADDRESS = re.compile(r"""\b(?:https?|wss?|ftps?|sftp|smtps?|ldaps?|tcp|mqtts?|amqps?)://(?:[^\s"'<>/@]*@)?([A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+)""", re.I)
IP_TEXT = re.compile(r"""["'](\d{1,3}(?:\.\d{1,3}){3})(?::\d{1,5})?["']""")
SERVER_SETTING = re.compile(r"""(?i)\b(?:server|data source|host|smtpserver|smtphost)\s*=\s*(?:tcp:)?([A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+)""")
HOST_ARGUMENT = re.compile(r"""\b(?:TcpClient|UdpClient|Socket|SmtpClient|InetSocketAddress|getByName|gethostbyname|getaddrinfo)\s*\(\s*["']([A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+)["']""")
# Addresses that name a format or a licence and are never fetched.
NAME_ONLY = ("w3.org", "schemas.microsoft.com", "schemas.xmlsoap.org", "schemas.openxmlformats.org", "schemas.android.com", "json-schema.org",
             "purl.org", "apache.org", "maven.apache.org", "example.com", "example.org", "xmlns.com", "ns.adobe.com", "java.sun.com", "xmlns.jcp.org", "openjfx.io")

USES_NETWORK = re.compile(r"\b(?:HttpClient|WebClient|HttpWebRequest|WebRequest\.Create|RestClient|TcpClient|UdpClient|ClientWebSocket|SmtpClient|FtpWebRequest|"
                          r"HttpURLConnection|openConnection\s*\(|openStream\s*\(|new\s+Socket\s*\(|OkHttpClient|DatagramSocket|curl_easy_\w+|WinHttp\w+|Internet(?:Open|Connect)\w*|"
                          r"URLDownloadToFile\w*|WSAStartup|boost::asio|QNetworkAccessManager)|\bconnect\s*\(\s*\w*sock")
LISTENS = re.compile(r"\b(?:TcpListener|HttpListener|ServerSocket|HttpServer\.create|QTcpServer)\b|\blisten\s*\(\s*\w*(?:sock|server|fd)\w*\s*,|UseKestrel|WebApplication\.CreateBuilder")

# Third-party services, recognised by the namespace, package, header or library name that brings them in.
SERVICES = {
    "Sentry error reporting": r"\bSentry(?=[.;\"\s])|io\.sentry|sentry\.h|sentry-native",
    "Google Analytics or Firebase": r"Google\.Analytics|Firebase|com\.google\.firebase|com\.google\.analytics|firebase/",
    "Google Cloud or Google APIs": r"Google\.Cloud|Google\.Apis|com\.google\.cloud|com\.google\.api\b|google/cloud/|google-cloud",
    "Amazon Web Services": r"\bAWSSDK|\bAmazon\.(?:S3|Lambda|SQS|SNS|DynamoDB|Runtime)|software\.amazon\.awssdk|com\.amazonaws|aws/core/|aws-sdk",
    "Microsoft Azure services": r"\bAzure\.(?:Storage|Identity|Messaging|Security|AI)|Microsoft\.Azure|com\.azure|com\.microsoft\.azure|azure/storage",
    "Application Insights telemetry": r"ApplicationInsights|applicationinsights",
    "Other usage analytics": r"\bMixpanel|\bAmplitude|Segment\.Analytics|com\.segment|\bAppCenter|com\.microsoft\.appcenter|Bugsnag|bugsnag|Datadog|com\.datadoghq|NewRelic|com\.newrelic",
    "Payment services": r"\bStripe\b|com\.stripe|Braintree|PayPal",
    "Messaging or email services": r"\bTwilio|com\.twilio|\bSendGrid|com\.sendgrid|SlackNet|com\.slack|Discord\.Net|net\.dv8tion|Telegram\.Bot",
    "File sharing services": r"Dropbox|Box\.V2|com\.box\.sdk|Google\.Apis\.Drive",
    "AI services": r"\bOpenAI|com\.openai|Azure\.AI\.OpenAI|\bAnthropic|com\.anthropic",
}
SERVICES = {name: re.compile(rx) for name, rx in SERVICES.items()}
IMPORT_LINE = re.compile(r"^\s*(?:using\s|import\s|#\s*include\s|<PackageReference\b|<package\b|<groupId>|<artifactId>|implementation\b|api\b|compile\b|\"name\"|\"dependencies\"|find_package|target_link_libraries|[\w\-]+/\d)", re.I)

SYSTEM_DLL = {"kernel32", "user32", "gdi32", "advapi32", "shell32", "ole32", "oleaut32", "comdlg32", "comctl32", "ntdll", "ws2_32", "crypt32",
              "bcrypt", "version", "winmm", "shlwapi", "uxtheme", "dwmapi", "psapi", "iphlpapi", "secur32", "netapi32", "wtsapi32", "setupapi",
              "winspool", "msvcrt", "userenv", "powrprof", "c", "m", "libc", "rpcrt4", "imm32", "opengl32"}
DLL_IMPORT = re.compile(r"""\b(?:DllImport|LibraryImport)\s*\(\s*"([^"]+)\"""")
LOAD_NATIVE = re.compile(r"""\b(?:LoadLibrary(?:Ex)?[AW]?|dlopen|System\.loadLibrary|System\.load|NativeLibrary\.Load)\s*\(\s*(?:TEXT\(|_T\(|L)?\s*(?:"([^"]*)")?""")
LOAD_CODE = re.compile(r"\b(?:Assembly\.(?:LoadFrom|LoadFile|Load)\s*\(|URLClassLoader\b|Class\.forName\s*\(\s*(?![\"']))")

PACKAGE = (
    re.compile(r"""<PackageReference\b[^>]*?\bInclude\s*=\s*"([^"]+)"(?:[^>]*?\bVersion\s*=\s*"([^"]+)")?"""),
    re.compile(r"""<package\b[^>]*?\bid\s*=\s*"([^"]+)"[^>]*?\bversion\s*=\s*"([^"]+)\""""),
    re.compile(r"""<dependency>\s*<groupId>\s*([^<\s]+)\s*</groupId>\s*<artifactId>\s*([^<\s]+)"""),
    re.compile(r"""\b(?:implementation|api|compile|runtimeOnly)\s*\(?\s*["']([\w.\-]+:[\w.\-]+)(?::([\w.\-+]+))?["']"""),
)
FIND_PACKAGE = re.compile(r"(?i)\bfind_package\s*\(\s*([\w\-]+)")
DLL_REFERENCE = re.compile(r"<HintPath>\s*([^<]+?\.dll)\s*</HintPath>|<systemPath>\s*([^<]+?\.jar)\s*</systemPath>|<AdditionalDependencies>\s*([^<]+)</AdditionalDependencies>", re.I)
LINK_PRAGMA = re.compile(r'#\s*pragma\s+comment\s*\(\s*lib\s*,\s*"([^"]+)"')


# ---- OWASP Desktop App Security Top 10 --------------------------------------------------------------------------------
TYPED = r"(?:\.Text\b|\.getText\s*\(\)|\bargs\s*\[|\bargv\s*\[|Console\.ReadLine\s*\(|\.FileName\b|\bgetPassword\s*\(\))"
TYPED_INTO = re.compile(r"\b([A-Za-z_]\w*)\s*=\s*[^=;\n]*" + TYPED)
TYPED_HERE = re.compile(TYPED)
RUNS = re.compile(r"\b(?:Process\.Start|ProcessStartInfo|ProcessBuilder|\.exec|ShellExecute[AW]?|WinExec|CreateProcess[AW]?|system|popen|execl[pe]?|execv[pe]?)\s*\(([^;\n]*)")
OPENS = re.compile(r"\b(?:File\.(?:Open\w*|Read\w*|Write\w*|Delete|Append\w*)|new\s+(?:FileStream|StreamReader|StreamWriter|File|FileInputStream|FileOutputStream)|fopen)\s*\(([^;\n]*)")
SECRET_NAME = r"(?i:password|passwd|pwd|secret|token|api_?key)"
C_QUERY = re.compile(r"""(?is)\b(?:sprintf|snprintf|format)\s*\([^;]{0,200}"[^"]*\b(?:select|insert|update|delete)\b[^"]*%s|"\s*(?:select|insert|update|delete)\b[^"\n]*"\s*\+""")
C_COMMAND = re.compile(r"""\b(?:system|popen|_popen|WinExec)\s*\(\s*(?!\s*(?:"[^"\n]*"\s*[,)]|L"|\)))[A-Za-z_]""")
FIXED_PASSWORD = re.compile(rf"""\w*{SECRET_NAME}\w*(?:\.Text|\.getText\(\))?\s*[=!]=\s*"[^"\n]{{3,}}"|\w*{SECRET_NAME}\w*(?:\.Text|\.getText\(\))?\.(?:equals|Equals)\s*\(\s*"[^"\n]{{3,}}"|"""
                            rf""""[^"\n]{{3,}}"\.(?:equals|Equals)\s*\(\s*\w*{SECRET_NAME}|\bstrn?cmp\s*\(\s*\w*{SECRET_NAME}\w*\s*,\s*"[^"\n]{{3,}}\"""")
SAVES_PASSWORD = re.compile(r"""(?i)(?:Settings\.Default\.\w*(?:password|pwd)\w*\s*=(?!=)|\b(?:SetValue|put|setProperty|WritePrivateProfileString[AW]?)\s*\([^;\n]*["']\w*(?:password|passwd|pwd)\w*["']|"""
                            r"""RegSetValueEx[AW]?\s*\([^;\n]*(?:password|pwd))""")
LEAKS = re.compile(rf"\b(?:Clipboard\.Set\w+|setContents|SetClipboardData|File\.(?:Write|Append)\w*|Files\.write\w*|fprintf|fputs)\s*\([^;\n]*\b\w*{SECRET_NAME}\w*\b(?!\s*\()")
WEAK_C = re.compile(r"\b(?:MD5(?:_Init|_Update)?|SHA1(?:_Init)?|DES_\w+|RC4(?:_set_key)?|EVP_(?:md5|sha1|des\w*|rc4)|CALG_(?:MD5|SHA1|DES|RC4))\b\s*[(,)]|"
                    r"(?i:key|token|passw\w*|secret|nonce|salt)\w*(?:\[[^\]]*\])?\s*=\s*[^;\n]*\brand\s*\(\)")
ADMIN = re.compile(r"""level\s*=\s*["'](?:requireAdministrator|highestAvailable)["']|Verb\s*=\s*"runas"|\bsetuid\s*\(\s*0\s*\)|<UACExecutionLevel>\s*(?:RequireAdministrator|HighestAvailable)""")
OPEN_TO_ALL = re.compile(r"""WorldSid[^;]*(?:FullControl|Modify|Write)|FileSystemAccessRule\s*\(\s*"Everyone"|\bchmod\s*\([^;\n]*,\s*0?777\s*\)|set(?:Writable|Executable)\s*\(\s*true\s*,\s*false\s*\)|"""
                         r"""PosixFilePermissions\.fromString\s*\(\s*"rwxrwxrwx"|SetSecurityDescriptorDacl\s*\([^;\n]*,\s*TRUE\s*,\s*NULL""")
WEAK_BUILD = re.compile(r"(?i)<(?:RandomizedBaseAddress|DataExecutionPrevention|BufferSecurityCheck|ControlFlowGuard|ImageHasSafeExceptionHandlers)>\s*false|"
                        r"/(?:DYNAMICBASE|NXCOMPAT|GUARD):NO\b|(?<![\w-])/GS-(?!\w)|-fno-stack-protector|-z\s*,?\s*execstack|-no-pie\b")
OLD_TLS = re.compile(r"""SecurityProtocolType\.(?:Ssl3|Tls11|Tls)\b|SslProtocols\.(?:Ssl2|Ssl3|Tls11|Tls)\b|SSLContext\.getInstance\s*\(\s*"(?:SSL|SSLv3|TLSv1|TLSv1\.1)"|"""
                     r"""CURLOPT_SSL_VERIFY(?:PEER|HOST)\s*,\s*(?:0L?|false)\b|CURL_SSLVERSION_(?:SSLv3|TLSv1_0|TLSv1_1)\b|SSLv3_(?:client_)?method\s*\(|TLSv1(?:_1)?_(?:client_)?method\s*\(""")
UNSAFE_C = re.compile(r"""(?<![\w.:>])(?:gets|strcpy|strcat|sprintf|vsprintf|lstrcpy[AW]?|wcscpy|wcscat)\s*\(|\bscanf\s*\(\s*"[^"\n]*%s|(?<![\w.])printf\s*\(\s*[A-Za-z_]\w*\s*\)""")
UNSAFE_NET = re.compile(r"<AllowUnsafeBlocks>\s*true", re.I)
SIGNS_IN = re.compile(r"(?i)\bPasswordBox\b|\bJPasswordField\b|UseSystemPasswordChar|PasswordChar|\b(?:btn)?(?:login|signin|log_in|sign_in|authenticate)\w*(?:_Click)?\s*\(")
KEEPS_LOG = re.compile(r"(?i)\b(?:log(?:ger)?|_log(?:ger)?|LOG|Trace|EventLog|Serilog|NLog|spdlog|syslog)\s*(?:\.|->|::)\s*\w+\s*\(|\b(?:ReportEvent[AW]?|syslog|OutputDebugString[AW]?)\s*\(")


def _lines(code: str, hits) -> str:
    nums = sorted({code.count("\n", 0, m.start()) + 1 for m in hits})
    return f"line{'s' if len(nums) > 1 else ''} {', '.join(map(str, nums[:5]))}"


def _from_screen(code: str, rx) -> list:
    """Calls whose arguments come from a text box, the command line or a chosen file, directly or through one variable."""
    held = {m.group(1) for m in TYPED_INTO.finditer(code)}
    names = re.compile(r"\b(?:" + "|".join(map(re.escape, sorted(held))) + r")\b") if held else None
    return [m for m in rx.finditer(code) if TYPED_HERE.search(m.group(1)) or (names and names.search(re.sub(r'"[^"\n]*"', '""', m.group(1))))]


def _weaknesses(label: str, path: str, code: str, source: bool, add, sid: str, jp: list) -> None:
    native = bool(NATIVE.search(path))

    def report(sev, rule, title, hits, why, key):
        if hits:
            add(sev, rule, title, f"{label} {why} ({_lines(code, hits)}).", sid, [*jp, key])

    def all_of(rx):
        return list(rx.finditer(code))

    if source:
        report("High", "DSK-INJ-001", "Command or file path built from what a user typed or chose",
               _from_screen(code, RUNS) + _from_screen(code, OPENS), "passes screen, command-line or file input to a command or file call", "input")
        report("High", "DSK-AUTH-001", "Password compared with a value written in the code", all_of(FIXED_PASSWORD),
               "decides access with a password anyone can read from the program", "fixed")
        report("High", "DSK-AUTH-002", "Password saved on the computer", all_of(SAVES_PASSWORD),
               "stores a password in settings, the registry or a preferences file", "saved")
        report("Medium", "DSK-DATA-001", "Secret copied to the clipboard or written to a file", all_of(LEAKS),
               "puts a password or key where other programs can read it", "leak")
    if native:
        report("High", "DSK-INJ-002", "Command or query built from text in C or C++", all_of(C_QUERY) + all_of(C_COMMAND),
               "builds a command or database query from a value", "c-inject")
        report("Medium", "DSK-CRY-001", "Weak encryption, hashing or random numbers in C or C++", all_of(WEAK_C),
               "uses a broken algorithm, or rand() for a secret", "crypto")
        report("High", "DSK-CODE-001", "Unsafe C functions", all_of(UNSAFE_C),
               "uses functions that can write past the end of memory", "unsafe")
    report("Medium", "DSK-CODE-001", "Unsafe C functions", all_of(UNSAFE_NET), "allows unchecked memory access", "unsafe-blocks")
    report("Medium", "DSK-AUTHZ-001", "Application asks for administrator rights", all_of(ADMIN), "runs with more rights than a user has", "admin")
    report("Medium", "DSK-AUTHZ-002", "Files or objects open to every user", all_of(OPEN_TO_ALL), "lets any user on the computer change them", "everyone")
    report("Medium", "DSK-CFG-001", "Build protections switched off", all_of(WEAK_BUILD), "turns off protections against memory attacks", "build")
    report("High", "DSK-TLS-001", "Old or unchecked encryption for connections", all_of(OLD_TLS),
           "allows an outdated protocol or skips the certificate check", "tls")


def is_desktop(files: list) -> bool:
    """C or C++ source, or a window toolkit in the C# or Java source or project file."""
    return any(NATIVE.search(f["path"]) or ((SOURCE.search(f["path"]) or PROJECT.search(f["path"])) and DESKTOP_MARK.search(f.get("text") or ""))
               for f in files)


def _outside(host: str) -> bool:
    h = host.lower().rstrip(".")
    try:
        ip = ipaddress.ip_address(h)
        return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast or h.startswith("255."))
    except ValueError:
        if "." not in h or h.endswith((".local", ".localhost", ".internal", ".lan")) or re.fullmatch(r"[\d.]+", h):
            return False
        return not any(h == x or h.endswith("." + x) for x in NAME_ONLY)


def _some(values, limit: int = 8) -> str:
    values = sorted(set(values))
    return ", ".join(values[:limit]) + (f" and {len(values) - limit} more" if len(values) > limit else "")


def _packages(path: str, text: str) -> list[str]:
    low = path.lower().rsplit("/", 1)[-1]
    found = []
    for rx in PACKAGE:
        for m in rx.finditer(text):
            name, extra = m.group(1), m.group(2) if rx.groups > 1 else None
            found.append(f"{name}:{extra}" if rx is PACKAGE[2] else f"{name} {extra}" if extra else name)
    if low == "cmakelists.txt":
        found += [m.group(1) for m in FIND_PACKAGE.finditer(text)]
    if low == "vcpkg.json":
        block = re.search(r'"dependencies"\s*:\s*\[(.*?)\]', text, re.S)
        found += re.findall(r'(?:^|[\[,{])\s*(?:"name"\s*:\s*)?"([\w\-]+)"(?=\s*[,}\]]|\s*$)', block.group(1), re.M) if block else []
    if low == "conanfile.txt":
        found += [m.group(1) for m in re.finditer(r"(?m)^\s*([\w\-]+)/[\w.\-]+", text)]
    return found


def clean_approved(value) -> list[str]:
    """The names a reviewer allows: hosts or domains, library names, built file names and service names."""
    entries = (str(x).strip().lower().removeprefix("*.").rstrip(".") for x in value) if isinstance(value, list) else ()
    return sorted({e[:200] for e in entries if e})[:500]


def _allowed(name: str, approved: list[str]) -> bool:
    n = name.lower().rstrip(".")
    # A domain covers the names under it. An entry without a dot must match exactly, so "io" never approves every .io address.
    return any(n == a or ("." in a and n.endswith("." + a)) for a in approved)


def check(files: list, binaries: list, add, strip, approved: list | None = None) -> dict:
    """Adds findings for a desktop project and returns what it is built with and talks to, for the scan details."""
    hosts, services, packages, built, native = set(), set(), set(), set(), set()
    cpp = 0
    signs_in: list[str] = []
    logs = False
    approved = clean_approved(approved or [])
    passed: set[str] = set()

    def unapproved(names: set) -> set:
        ok = {n for n in names if _allowed(n, approved)}
        passed.update(ok)
        return names - ok
    for f in files:
        path, raw = f["path"], f.get("text") or ""
        source, project = bool(SOURCE.search(path)), bool(PROJECT.search(path))
        if not (source or project or SETTINGS.search(path)):
            continue
        cpp += bool(NATIVE.search(path))
        code = strip(raw) if source else re.sub(r"<!--.*?-->", "", raw, flags=re.S)
        if path.lower().endswith((".txt", ".properties", ".ini", ".py")):
            code = "\n".join("" if ln.lstrip().startswith(("#", ";")) else ln for ln in raw.split("\n"))
        label, sid, jp = f"'{path}'", f"file:{path}", ["files", path]
        _weaknesses(label, path, code, source, add, sid, jp)
        if source or path.lower().endswith(".xaml"):
            if SIGNS_IN.search(code):
                signs_in.append(path)
            logs = logs or bool(KEEPS_LOG.search(code))

        here = {h for rx in (ADDRESS, IP_TEXT, SERVER_SETTING, HOST_ARGUMENT) for h in rx.findall(code) if _outside(h)}
        if project:                                              # project files name package sources, which the program does not call
            here = set()
        hosts |= here
        flagged = unapproved(here)
        if flagged:
            add("Medium", "DSK-NET-001", "Application connects to an outside address",
                f"{label} names: {_some(flagged)}. Confirm that each one is approved, and remove the others.", sid, [*jp, "outside"])
        elif not here and source and USES_NETWORK.search(code) and not any(_outside(h) or h for h in ADDRESS.findall(code)):
            add("Medium", "DSK-NET-002", "Network destination is decided while the program runs",
                f"{label} makes network connections but names no destination, so where it connects cannot be read from the code. "
                "Find where the address comes from and check it.", sid, [*jp, "runtime"])
        if source and LISTENS.search(code):
            add("Low", "DSK-NET-003", "Application accepts incoming connections",
                f"{label} opens a listener. A desktop application seldom needs one; confirm it is meant to and listens on this computer only.", sid, [*jp, "listen"])

        brought = code if project else "\n".join(ln for ln in code.split("\n") if IMPORT_LINE.search(ln))
        used = {name for name, rx in SERVICES.items() if rx.search(brought)}
        services |= used
        used = unapproved(used)
        if used:
            add("Medium", "DSK-API-001", "Third-party service built into the application",
                f"{label} brings in: {_some(used)}. Data may leave your organisation through it. Confirm it is approved.", sid, [*jp, "service"])

        if project:
            packages |= set(_packages(path, code))
            refs = [r.strip() for m in DLL_REFERENCE.finditer(code) for g in m.groups() if g for r in g.split(";")]
            refs = {r.replace("\\", "/").rsplit("/", 1)[-1] for r in refs if r and not r.startswith(("%", "$")) and r.rsplit(".", 1)[0].lower() not in SYSTEM_DLL}
            built |= refs
            refs = unapproved(refs)
            if refs:
                add("Medium", "DSK-LIB-001", "Library added as a built file",
                    f"{label} links: {_some(refs)}. No package record shows where these came from or which version they are.", sid, [*jp, "built"])
        if source:
            linked = {n for n in LINK_PRAGMA.findall(code) if n.rsplit(".", 1)[0].lower() not in SYSTEM_DLL}
            built |= linked
            linked = unapproved(linked)
            if linked:
                add("Medium", "DSK-LIB-001", "Library added as a built file",
                    f"{label} links: {_some(linked)}. No package record shows where these came from or which version they are.", sid, [*jp, "linked"])
            imports = {n for n in DLL_IMPORT.findall(code) if re.sub(r"(?i)\.(dll|so|dylib)$", "", n).lower() not in SYSTEM_DLL}
            loads = [m.group(1) for m in LOAD_NATIVE.finditer(code)]
            named = {n for n in loads if n and re.sub(r"(?i)\.(dll|so|dylib)$", "", n).lower() not in SYSTEM_DLL}
            unknown = None in loads or bool(LOAD_CODE.search(code))
            native |= imports | named
            imports, named = unapproved(imports), unapproved(named)
            if imports or named or unknown:
                add("Medium", "DSK-LIB-002", "Application loads other code while running",
                    f"{label} " + (f"loads: {_some(imports | named)}. " if imports | named else "loads code chosen while it runs. ")
                    + "Code loaded this way can be replaced by a planted file. Load from a full path inside the install folder and check its signature.",
                    sid, [*jp, "load"])
    if signs_in and not logs:
        add("Medium", "DSK-LOG-001", "Sign-in with no record of activity",
            f"The application signs users in ({_some(signs_in, 4)}) but no logging call was found, so misuse would leave no trace.", "flow", ["logging"])
    files_built = {b.rsplit("/", 1)[-1] for b in binaries}
    flagged = unapproved(files_built)
    binaries = [b for b in binaries if b.rsplit("/", 1)[-1] in flagged]
    if binaries:
        add("Medium", "DSK-LIB-001", "Library added as a built file",
            f"The project holds {len(set(binaries))} compiled file(s): {_some(binaries, 6)}. Their contents were not read, so any connection they make is unknown.",
            "flow", ["binaries"])
    if cpp:
        add("Medium", "WEB-COV-001", "Part of the application was not scanned",
            f"{cpp} C or C++ file(s) were checked with patterns only. Most memory safety faults, such as buffer overflows, need a compiler-based analyser.",
            "flow", ["cpp"])
    nothing = "None seen in the source"
    return {"Outside addresses built in": _some(hosts, 30) or nothing, "Third-party services": _some(services, 20) or nothing,
            "Libraries from packages": _some(packages, 40) or nothing, "Libraries added as built files": _some(built | files_built, 30) or nothing,
            "Native code loaded": _some(native, 20) or nothing,
            "Approved, so not flagged": _some(passed, 30) or ("Nothing matched the approved list" if approved else "No approved list given"),
            "Limit of this check": "Source only. Run the application and watch its network traffic to confirm what it contacts."}


FIXES = {
    "DSK-INJ-001": ["Check the value against what is allowed, and pass it as a separate argument, never inside a command line."],
    "DSK-INJ-002": ["Use prepared statements (sqlite3_prepare and bind) and start programs with an argument list."],
    "DSK-AUTH-001": ["Check passwords on a server, or against a salted slow hash kept outside the program."],
    "DSK-AUTH-002": ["Do not keep the password. Keep a short-lived token in the operating system's protected store."],
    "DSK-DATA-001": ["Do not put secrets on the clipboard or in plain files. Clear them from memory when done."],
    "DSK-CRY-001": ["Use AES-GCM, SHA-256 or better, and the system's secure random generator."],
    "DSK-AUTHZ-001": ["Run as the normal user (asInvoker) and move any task that needs rights into a small separate step."],
    "DSK-AUTHZ-002": ["Give access only to the user or service that needs it."],
    "DSK-CFG-001": ["Turn on address randomisation, data execution prevention, stack checks and control flow guard."],
    "DSK-TLS-001": ["Require TLS 1.2 or later and keep certificate checking on."],
    "DSK-CODE-001": ["Use length-limited functions or std::string, and run a memory analyser on the build."],
    "DSK-LOG-001": ["Record sign-ins, failures and important actions with time and user, without secrets."],
    "DSK-NET-001": ["List the destinations the application is allowed to reach, and remove or replace every other one.",
                    "Keep approved addresses in one settings file, and block the rest with the computer's or network's outbound firewall."],
    "DSK-NET-002": ["Trace where the address comes from (settings file, database, user input) and allow only approved hosts before connecting."],
    "DSK-NET-003": ["Remove the listener if it is not needed. Otherwise bind it to 127.0.0.1 and require the caller to prove who it is."],
    "DSK-API-001": ["Confirm the service is approved, what data it receives and who holds the contract.", "Remove the library if it is not needed."],
    "DSK-LIB-001": ["Take the library from a package manager with a fixed version and a lock file.",
                    "If it must be a file, record its source, version and hash, and check its signature."],
    "DSK-LIB-002": ["Load by a full path inside the installation folder, never by a bare name.", "Verify the file's signature before loading it."],
}
ALTERNATIVES = {
    "DSK-INJ-001": ("Offer a list", "Let the user pick from fixed choices."),
    "DSK-INJ-002": ("Avoid the shell", "Call the library function instead of a command."),
    "DSK-AUTH-001": ("Use the system sign-in", "Rely on the Windows or directory account."),
    "DSK-AUTH-002": ("Use the protected store", "Windows Credential Manager or DPAPI."),
    "DSK-DATA-001": ("Show it once", "Let the user read it without copying it."),
    "DSK-CRY-001": ("Use the system library", "Let Windows CNG or libsodium choose the settings."),
    "DSK-AUTHZ-001": ("Install once", "Do the privileged setup in the installer."),
    "DSK-AUTHZ-002": ("Use the user's folder", "Keep the files in the user's own profile."),
    "DSK-CFG-001": ("Use the defaults", "Remove the override so the compiler's safe defaults apply."),
    "DSK-TLS-001": ("Let the system choose", "Do not set a protocol; use the operating system's default."),
    "DSK-CODE-001": ("Use safer types", "std::string and std::vector track their own length."),
    "DSK-LOG-001": ("Use the system log", "Write to the Windows Event Log."),
    "DSK-NET-002": ("Fix the list of hosts", "Check every address against a short list of approved hosts just before connecting."),
    "DSK-NET-003": ("Use local messaging", "Use a named pipe or local socket limited to the signed-in user instead of a network port."),
    "DSK-LIB-001": ("Build it yourself", "Build the library from reviewed source as part of your own build."),
    "DSK-LIB-002": ("Link it in", "Reference the library when the program is built, so nothing is chosen while it runs."),
    "DSK-NET-001": ("Go through your own server", "Let the application call only your server, and let the server call outside services."),
    "DSK-API-001": ("Make it optional", "Turn the service off by default and let the organisation switch it on."),
}
