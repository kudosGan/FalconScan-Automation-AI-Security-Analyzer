"""Checks of an API description file (OpenAPI 3 or Swagger 2, as JSON or YAML) found in the uploaded code.

It reads what the description says. The running API may be protected in ways the file does not mention (a gateway, for
example), or may not do what the file says. Nothing is called and nothing is sent.

The rules cover each of the ten risks of the OWASP API Security Top 10 (2023); rules.OWASP_API lists which rule answers which risk.
Some risks (object and function level access, business flows) can only be pointed at from a description: the finding says
what to confirm in the code or by testing.
"""
import json
import re

import yaml

import codesec
from modeldriven import _listed

SPEC_FILE = re.compile(r"(?i)\.(json|ya?ml)$")
# The line that says "this file is an API description", as YAML or as JSON on one line or many.
SPEC_MARK = re.compile(r"""(?m)(?:^|[{,])[ \t]*["']?(?:openapi|swagger)["']?[ \t]*:[ \t]*["']?[23]\.""")
METHODS = ("get", "put", "post", "delete", "patch")
WRITES = ("put", "post", "delete", "patch")
SECRET_NAME = re.compile(r"(?i)^(pass(word|wd)?|pwd|secret|client_?secret|api_?key|access_?token|auth_?token|token|session_?id)$")
LOCAL = re.compile(r"(?i)^http://(localhost|127\.0\.0\.1|\[::1\])([:/]|$)")
OBJECT_ID = re.compile(r"(?i)\{[^}]*(id|uuid|guid|key|number|num|no|slug|name|code)\}")
ADMIN_ROUTE = re.compile(r"(?i)(^|/)(admin|administration|internal|manage|management|sys|system|debug|ops|superuser|root|backoffice|staff)(/|$|\{)")
SENSITIVE_FLOW = re.compile(r"(?i)log-?in|sign-?in|sign-?up|register|password|reset|forgot|otp|mfa|2fa|verif|checkout|purchase|payment|"
                            r"transfer|coupon|voucher|redeem|vote|invit|refund|withdraw")
RATE_LIMIT_NOTE = re.compile(r"(?i)^x-(rate-?limit|ratelimit|throttl|quota)")
PROTECTED_FIELD = re.compile(r"(?i)^(is_?admin|admin|is_?super_?user|role|roles|permissions?|scopes?|privileges?|groups?|is_?verified|verified|"
                             r"email_?verified|owner|owner_?id|tenant_?id|organi[sz]ation_?id|balance|credits?|price|unit_?price|discount|"
                             r"approved|is_?approved|is_?staff|account_?type|plan|tier|subscription_?level)$")
SECRET_FIELD = re.compile(r"(?i)^(password|password_?hash|hashed_?password|pass_?hash|pwd|secret|client_?secret|private_?key|api_?key|"
                          r"secret_?key|mfa_?secret|totp_?secret|otp_?secret|ssn|sin|social_?insurance_?number|card_?number|credit_?card|"
                          r"cvv|cvc|pin)$")
ADDRESS_INPUT = re.compile(r"(?i)^(url|uri|link|href|callback|callback_?url|webhook|webhook_?url|redirect|redirect_?(url|uri)|return_?(url|to)|"
                           r"next|target|target_?url|endpoint|host|image_?url|avatar_?url|feed|feed_?url|source_?url|fetch_?url|proxy)$")
PAGE_SIZE = re.compile(r"(?i)^(limit|size|page_?size|per_?page|top|count|max|max_?results|take|first|last)$")
ERROR_FIELD = re.compile(r"(?i)^(stack|stack_?trace|trace|traceback|exception|exception_?type|inner_?exception|debug|debug_?info|sql|query|file|line)$")
NOT_LIVE_LABEL = re.compile(r"(?i)(dev|develop|development|test|testing|qa|uat|stage|staging|sandbox|demo|preprod|internal|local)(\d+|-.*)?")
VERSION_PREFIX = re.compile(r"(?i)^/?(v\d+)(/|$)")
LIMITED_FORMATS = {"date", "date-time", "time", "uuid", "email", "uri", "url", "ipv4", "ipv6", "byte", "int32", "int64", "boolean", "hostname"}


class _NoAliases(yaml.SafeLoader):
    """YAML aliases can make a small file expand without limit, and API descriptions use $ref instead."""

    def compose_node(self, parent, index):
        if self.check_event(yaml.events.AliasEvent):
            raise yaml.YAMLError("YAML aliases are not read")
        return super().compose_node(parent, index)


def is_description(path: str, text: str) -> bool:
    return bool(SPEC_FILE.search(path) and SPEC_MARK.search(text))


def _load(text: str) -> dict | None:
    text = text.replace("***redacted***", "REDACTED")          # hidden secrets must not look like a YAML alias
    try:
        data = json.loads(text) if text.lstrip().startswith("{") else yaml.load(text, Loader=_NoAliases)
    except (ValueError, yaml.YAMLError, RecursionError, TypeError, KeyError, OverflowError):
        return None
    return data if isinstance(data, dict) and isinstance(data.get("paths"), dict) else None


def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _list(value) -> list:
    return value if isinstance(value, list) else []


def _no_sign_in(security) -> bool:
    """No requirement at all, or one of the choices is empty, which means signing in is optional."""
    choices = _list(security)
    return not choices or any(c == {} for c in choices)


def _resolver(spec: dict):
    """Follows local $ref links (#/components/schemas/X, #/definitions/X), with a depth limit so a loop cannot hang the scan."""
    def resolve(node, depth: int = 0):
        while isinstance(node, dict) and isinstance(node.get("$ref"), str) and depth < 20:
            ref = node["$ref"]
            if not ref.startswith("#/"):
                return {}                                        # a link to another file is not followed
            target = spec
            for part in ref[2:].split("/"):
                target = _dict(target).get(part.replace("~1", "/").replace("~0", "~"))
            node, depth = target, depth + 1
        return _dict(node)
    return resolve


def _fields(schema, resolve, depth: int = 0, seen=None):
    """(name, field schema) for every property of a schema, through allOf/oneOf/anyOf, arrays and nested objects."""
    seen = set() if seen is None else seen
    schema = resolve(schema)
    if depth > 6 or id(schema) in seen:
        return
    seen.add(id(schema))
    for key in ("allOf", "oneOf", "anyOf"):
        for part in _list(schema.get(key)):
            yield from _fields(part, resolve, depth + 1, seen)
    if schema.get("type") == "array" or "items" in schema:
        yield from _fields(schema.get("items"), resolve, depth + 1, seen)
    for name, field in _dict(schema.get("properties")).items():
        field = resolve(field)
        yield str(name), field
        yield from _fields(field, resolve, depth + 1, seen)


def _bodies(action: dict, resolve) -> list:
    """Request body schemas: OpenAPI 3 requestBody, or a Swagger 2 'in: body' parameter."""
    out = [_dict(c).get("schema") for c in _dict(resolve(action.get("requestBody")).get("content")).values()]
    out += [p.get("schema") for p in map(resolve, _list(action.get("parameters"))) if p.get("in") in ("body", "formData") and p.get("schema")]
    return [x for x in out if x]


def _responses(action: dict, resolve, kind: str) -> list:
    """Response schemas: kind 'ok' for 2xx, 'error' for 4xx, 5xx and default."""
    out = []
    for code, answer in _dict(action.get("responses")).items():
        code = str(code)
        wanted = code.startswith("2") if kind == "ok" else (code[:1] in ("4", "5") or code == "default")
        if not wanted:
            continue
        answer = resolve(answer)
        out += [_dict(c).get("schema") for c in _dict(answer.get("content")).values()]
        if answer.get("schema"):
            out.append(answer["schema"])                         # Swagger 2
    return [x for x in out if x]


def _not_live(url: str) -> bool:
    """A server whose host name has a part such as dev, test or staging (staging.shop.example, test-api.shop.example)."""
    host = re.sub(r"(?i)^[a-z]+://", "", url).split("/")[0].split(":")[0]
    return any(NOT_LIVE_LABEL.fullmatch(label) for label in host.split("."))


def _unlimited(name: str, schema: dict) -> bool:
    """An input with no upper bound on its size or amount. Fields the server sets (readOnly) are not inputs."""
    kind = schema.get("type")
    if schema.get("readOnly") is True:
        return False
    if schema.get("enum") or schema.get("const") is not None or str(schema.get("format", "")).lower() in LIMITED_FORMATS:
        return False
    if kind == "string":
        return "maxLength" not in schema and "pattern" not in schema
    if kind == "array":
        return "maxItems" not in schema
    if kind in ("integer", "number") and PAGE_SIZE.match(name):
        return "maximum" not in schema
    return False


def _scopes(requirement, schemes: dict) -> bool:
    """True when the sign-in requirement names roles or scopes, not just 'any signed-in caller'."""
    return any(_list(scopes) for choice in _list(requirement) for scopes in _dict(choice).values())


def check(label: str, path: str, text: str, add, sid: str, jp: list) -> None:
    spec = _load(text)
    if spec is None:
        add("Medium", "WEB-COV-001", "Part of the application was not scanned",
            f"{label} looks like an API description but could not be read, so its actions were not checked.", sid, [*jp, "api"])
        return
    schemes = _dict(_dict(spec.get("components")).get("securitySchemes")) or _dict(spec.get("securityDefinitions"))
    everywhere = spec.get("security")
    open_writes, open_reads, in_address, total, declared = [], [], set(), 0, bool(everywhere)

    resolve = _resolver(spec)
    by_object, admin, mass, leaks, unlimited, flows, addresses, errors, deprecated, versions = [], [], [], [], [], [], [], [], [], set()
    rate_noted = any(RATE_LIMIT_NOTE.match(str(k)) for k in spec)

    for route, item in spec["paths"].items():
        item = resolve(item)
        shared = _list(item.get("parameters"))
        route = str(route)
        version = VERSION_PREFIX.match(route)
        if version:
            versions.add(version.group(1).lower())
        for method in METHODS:
            action = item.get(method)
            if not isinstance(action, dict):
                continue
            total += 1
            declared = declared or bool(action.get("security"))
            shown = f"{method.upper()} {route[:80]}"
            requirement = action["security"] if "security" in action else everywhere
            is_open = _no_sign_in(requirement)
            if is_open and not codesec.OPEN_ROUTE.search(route):
                (open_writes if method in WRITES else open_reads).append(shown)
            params = [resolve(p) for p in shared + _list(action.get("parameters"))]
            for p in params:
                if p.get("in") == "query" and SECRET_NAME.match(str(p.get("name", ""))):
                    in_address.add(str(p["name"])[:40])
            if action.get("deprecated") is True:
                deprecated.append(shown)
            # API1 object level: a record chosen by an ID in the address
            if not is_open and OBJECT_ID.search(route) and not _scopes(requirement, schemes):
                by_object.append(shown)
            # API5 function level: an admin action open to any signed-in caller
            if not is_open and ADMIN_ROUTE.search(route) and not _scopes(requirement, schemes):
                admin.append(shown)
            # Inputs: the parameters, and the body fields of an action that sends data
            inputs = [(str(p.get("name", "")), resolve(p.get("schema")) or p) for p in params if p.get("in") in ("query", "path", "header", "cookie", "formData")]
            if method in WRITES:
                fields = [f for body in _bodies(action, resolve) for f in _fields(body, resolve)]
                inputs += fields
                # API3 property level: a caller can set a field that should be decided by the server
                set_by_caller = sorted({n for n, f in fields if PROTECTED_FIELD.match(n) and f.get("readOnly") is not True})
                if set_by_caller:
                    mass.append(f"{shown} ({_listed(set_by_caller, 4)})")
                # API6 business flows: sign-up, reset, payment... with no visible limit on repeated use
                responses = {str(c) for c in _dict(action.get("responses"))}
                if (SENSITIVE_FLOW.search(route) and "429" not in responses and not rate_noted
                        and not any(RATE_LIMIT_NOTE.match(str(k)) for k in action)):
                    flows.append(shown)
            # API3 property level: secret fields sent back to the caller
            secret_out = sorted({n for body in _responses(action, resolve, "ok") for n, f in _fields(body, resolve)
                                 if SECRET_FIELD.match(n) and f.get("writeOnly") is not True})
            if secret_out:
                leaks.append(f"{shown} ({_listed(secret_out, 4)})")
            # API8: error answers that describe the inside of the server
            inside = sorted({n for body in _responses(action, resolve, "error") for n, _ in _fields(body, resolve) if ERROR_FIELD.match(n)})
            if inside:
                errors.append(f"{shown} ({_listed(inside, 4)})")
            # API4 resource use: inputs with no upper size or amount
            loose = sorted({n for n, f in inputs if n and _unlimited(n, f)})
            if loose:
                unlimited.append(f"{shown} ({_listed(loose, 4)})")
            # API7 SSRF: an input that is an address the server may fetch or send people to
            targets = sorted({n for n, f in inputs if n and (ADDRESS_INPUT.match(n) or str(f.get("format", "")).lower() in ("uri", "url"))})
            if targets:
                addresses.append(f"{shown} ({_listed(targets, 4)})")
    in_address |= {str(s.get("name"))[:40] for s in map(_dict, schemes.values()) if s.get("type") == "apiKey" and s.get("in") == "query"}

    if total and not declared:
        add("Medium", "WEB-APIDOC-002", "API description names no sign-in at all",
            f"{label} describes {total} action(s) and none of them asks for sign-in. If a gateway or the code checks the caller, "
            "say so in the description.", sid, [*jp, "no-sign-in"])
    else:
        if open_writes:
            add("Medium", "WEB-APIDOC-001", "API action that needs no sign-in",
                f"{label} says these change data without sign-in: {_listed(open_writes, 8)}.", sid, [*jp, "open-writes"])
        if open_reads:
            add("Low", "WEB-APIDOC-001", "API action that needs no sign-in",
                f"{label} says these can be read without sign-in: {_listed(open_reads, 8)}. Confirm they are meant to be public.", sid, [*jp, "open-reads"])
    if in_address:
        add("Medium", "WEB-APIDOC-003", "API takes a key or password in the address",
            f"{label} puts {_listed(sorted(in_address))} in the address, where servers and browsers record it.", sid, [*jp, "in-address"])
    plain = [str(s.get("url")) for s in map(_dict, _list(spec.get("servers"))) if str(s.get("url", "")).lower().startswith("http://") and not LOCAL.match(str(s.get("url")))]
    if "http" in [str(x).lower() for x in _list(spec.get("schemes"))]:
        plain.append("the 'schemes' list includes http")
    if plain:
        add("Medium", "WEB-APIDOC-004", "API offered without encryption",
            f"{label} offers the API over plain HTTP: {_listed([p[:120] for p in plain], 4)}.", sid, [*jp, "plain-http"])

    # API2: sign-in methods that are weak or no longer advised
    weak = []
    for name, scheme in schemes.items():
        scheme = _dict(scheme)
        kind, how = str(scheme.get("type", "")).lower(), str(scheme.get("scheme", "")).lower()
        if kind == "basic" or (kind == "http" and how == "basic"):
            weak.append(f"{name}: Basic sign-in sends the password with every request")
        flows_given = set(_dict(scheme.get("flows"))) | ({str(scheme.get("flow"))} if scheme.get("flow") else set())
        for flow in sorted(flows_given & {"implicit", "password"}):
            weak.append(f"{name}: the OAuth '{flow}' flow is no longer advised")
    if weak:
        add("Medium", "WEB-APIDOC-006", "Weak or outdated sign-in method", f"{label}: {_listed(weak, 4)}.", sid, [*jp, "weak-sign-in"])
    if by_object:
        add("Low", "WEB-APIDOC-005", "Record chosen by an ID in the address",
            f"{label}: {_listed(by_object, 8)} pick a record by its ID, and the description names no role or scope. Confirm in the code or "
            "by testing that the server checks the signed-in caller may use that record (try another user's ID).", sid, [*jp, "object-ids"])
    if admin:
        add("Medium", "WEB-APIDOC-010", "Admin action open to any signed-in caller",
            f"{label}: {_listed(admin, 8)} look like administration, but the description asks only for sign-in, with no role or scope.",
            sid, [*jp, "admin"])
    if mass:
        add("Medium", "WEB-APIDOC-007", "Caller can set fields the server should decide",
            f"{label}: {_listed(mass, 6)}. Unless the server ignores them, a caller could raise their own rights or change prices.",
            sid, [*jp, "mass-assignment"])
    if leaks:
        add("High", "WEB-APIDOC-008", "Secret or personal fields sent back to the caller",
            f"{label}: {_listed(leaks, 6)} in a successful answer.", sid, [*jp, "secret-fields"])
    if unlimited:
        add("Low", "WEB-APIDOC-009", "No limit on input size or amount",
            f"{label}: {_listed(unlimited, 6)} have no maximum length, number of items or page size.", sid, [*jp, "limits"])
    if flows:
        add("Low", "WEB-APIDOC-011", "Sensitive action with no visible limit on repeats",
            f"{label}: {_listed(flows, 8)} can be abused by repeating them (guessing codes, creating accounts, using offers), and the "
            "description shows no rate limit (no 429 answer or x-rate-limit note).", sid, [*jp, "business-flows"])
    if addresses:
        add("Medium", "WEB-APIDOC-012", "API takes an address it may call or send people to",
            f"{label}: {_listed(addresses, 6)}. A server that fetches or redirects to a caller's address can reach internal systems or "
            "send people to a fake site.", sid, [*jp, "addresses"])
    if errors:
        add("Low", "WEB-APIDOC-013", "Error answers describe the inside of the server",
            f"{label}: {_listed(errors, 6)} in error answers.", sid, [*jp, "error-details"])
    # API9 inventory: test servers, old versions and deprecated actions still offered
    stale = [f"server {u[:80]}" for u in (str(_dict(x).get("url", "")) for x in _list(spec.get("servers"))) if _not_live(u) or LOCAL.match(u)]
    if spec.get("host") and _not_live(str(spec["host"])):
        stale.append(f"host {str(spec['host'])[:80]}")
    if len(versions) > 1:
        stale.append(f"versions {_listed(sorted(versions))} side by side")
    if deprecated:
        stale.append(f"deprecated {_listed(deprecated, 4)}")
    if stale:
        add("Low", "WEB-APIDOC-014", "Old, test or duplicate API versions listed",
            f"{label}: {_listed(stale, 6)}. Keep an inventory, and retire what is not needed.", sid, [*jp, "inventory"])
    # API10: calls this API receives from other services (callbacks, webhooks)
    incoming = []
    for route, item in _dict(spec.get("webhooks")).items():
        for method, action in _dict(resolve(item)).items():
            if method in METHODS and _no_sign_in(_dict(action).get("security", everywhere)):
                incoming.append(f"webhook {route} ({method.upper()}) has no sign-in")
    for route, item in spec["paths"].items():
        for method in METHODS:
            for name, callback in _dict(_dict(_dict(resolve(item)).get(method)).get("callbacks")).items():
                for target in _dict(resolve(callback)):
                    if str(target).lower().startswith("http://"):
                        incoming.append(f"callback {name} uses plain HTTP")
                    elif "{$request" in str(target):
                        incoming.append(f"callback {name} goes to an address the caller chose")
    if incoming:
        add("Medium", "WEB-APIDOC-015", "Data from other services not checked",
            f"{label}: {_listed(sorted(set(incoming)), 6)}. Check the sender's signature and treat what arrives as untrusted.",
            sid, [*jp, "incoming"])


FIXES = {
    "WEB-APIDOC-001": ["Require sign-in for the action on the server, and add the requirement to the description.",
                       "If it is meant to be public, record why and check that it cannot be misused."],
    "WEB-APIDOC-002": ["Add the sign-in method under securitySchemes and require it for the whole API.",
                       "Check on the server that the requirement is really enforced."],
    "WEB-APIDOC-003": ["Send keys and passwords in a header or in the request body, never in the address.", "Change any value already used that way."],
    "WEB-APIDOC-004": ["Serve the API with https:// only and list only https:// addresses."],
    "WEB-APIDOC-005": ["On every action that takes an ID, load the record and check that the signed-in caller owns it or may use it.",
                       "Prefer IDs that cannot be guessed (random), but never rely on that alone.",
                       "Test with two accounts: user A must not read or change user B's record."],
    "WEB-APIDOC-006": ["Use bearer tokens from an identity provider (OAuth 2 authorization code with PKCE, or client credentials).",
                       "Remove Basic sign-in, and the implicit and password flows, from the API."],
    "WEB-APIDOC-007": ["Accept only the fields a caller may change (an allow list), and set roles, prices and owners on the server.",
                       "Mark server-decided fields readOnly in the description."],
    "WEB-APIDOC-008": ["Never return passwords, keys or secrets. Return personal numbers only when needed, partly hidden.",
                       "Use a separate answer model with only the fields the caller needs."],
    "WEB-APIDOC-009": ["Give every text input a maxLength, every list a maxItems and every page size a maximum.",
                       "Enforce the same limits on the server, plus request size and rate limits at the gateway."],
    "WEB-APIDOC-010": ["Require a role or scope for administration actions, and check it on the server.",
                       "Move administration to a separate API that only staff can reach."],
    "WEB-APIDOC-011": ["Limit how often each person and address can use these actions, and answer 429 when the limit is reached.",
                       "Add CAPTCHA or step-up checks where abuse is likely, and describe the limit in the file."],
    "WEB-APIDOC-012": ["Do not fetch or redirect to addresses from callers. Map an allowed name to a fixed address instead.",
                       "If you must, allow only approved hosts, block private addresses, and do not follow redirects."],
    "WEB-APIDOC-013": ["Return a short message and an error number only. Write the details to the server log."],
    "WEB-APIDOC-014": ["Remove test and development servers from the published description, and retire old versions with a date.",
                       "Keep a list of every API, version and server, with an owner."],
    "WEB-APIDOC-015": ["Verify the sender of each webhook (signature or mutual TLS), use HTTPS only, and check what arrives.",
                       "Send callbacks only to addresses registered in advance, not ones taken from the request."],
}
EXAMPLES = {
    "WEB-APIDOC-002": {"before": "openapi: 3.0.3\npaths: ...", "after": "openapi: 3.0.3\nsecurity:\n  - bearer: []\ncomponents:\n  securitySchemes:\n    bearer: { type: http, scheme: bearer }\npaths: ..."},
}
ALTERNATIVES = {
    "WEB-APIDOC-001": ("Protect by default", "Require sign-in for the whole API, and mark only the few public actions with an empty requirement."),
    "WEB-APIDOC-002": ("Use an API gateway", "Let a gateway require sign-in for every action, and describe it in the file."),
    "WEB-APIDOC-003": ("Use short-lived tokens", "Send a token that expires quickly in the Authorization header."),
    "WEB-APIDOC-004": ("Terminate TLS at a gateway", "Put the API behind a gateway that accepts HTTPS only."),
    "WEB-APIDOC-005": ("Scope the data by user", "Look records up through the signed-in user (their orders), not by a bare ID."),
    "WEB-APIDOC-006": ("Use a managed identity provider", "Let a central sign-in service issue short-lived tokens."),
    "WEB-APIDOC-007": ("Separate input models", "Use one model for what callers send and another for what is stored."),
    "WEB-APIDOC-008": ("Filter answers at the gateway", "Let a gateway remove sensitive fields from every answer."),
    "WEB-APIDOC-009": ("Set limits at the gateway", "Let an API gateway refuse large requests and too many calls."),
    "WEB-APIDOC-010": ("Separate admin API", "Offer administration on its own address, reachable only from the staff network."),
    "WEB-APIDOC-011": ("Bot protection service", "Put sign-up, sign-in and payment behind bot and abuse protection."),
    "WEB-APIDOC-012": ("Outbound proxy", "Send all outside calls through a proxy that allows only approved destinations."),
    "WEB-APIDOC-013": ("Standard error format", "Use the Problem Details format (RFC 9457) with no internal details."),
    "WEB-APIDOC-014": ("API catalogue", "Publish APIs through a catalogue or gateway that shows only live, owned versions."),
    "WEB-APIDOC-015": ("Signed events", "Accept events only from a broker or a sender that signs each message."),
}
