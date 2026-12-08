"""Checks of an API description file (OpenAPI 3 or Swagger 2, as JSON or YAML) found in the uploaded code.

It reads what the description says. The running API may be protected in ways the file does not mention (a gateway, for
example), or may not do what the file says. Nothing is called and nothing is sent.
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


def check(label: str, path: str, text: str, add, sid: str, jp: list) -> None:
    spec = _load(text)
    if spec is None:
        add("Medium", "WEB-COV-001", "Part of the application was not scanned",
            f"{label} looks like an API description but could not be read, so its actions were not checked.", sid, [*jp, "api"])
        return
    schemes = _dict(_dict(spec.get("components")).get("securitySchemes")) or _dict(spec.get("securityDefinitions"))
    everywhere = spec.get("security")
    open_writes, open_reads, in_address, total, declared = [], [], set(), 0, bool(everywhere)

    for route, item in spec["paths"].items():
        item = _dict(item)
        shared = _list(item.get("parameters"))
        for method in METHODS:
            action = item.get(method)
            if not isinstance(action, dict):
                continue
            total += 1
            declared = declared or bool(action.get("security"))
            shown = f"{method.upper()} {str(route)[:80]}"
            if _no_sign_in(action["security"] if "security" in action else everywhere) and not codesec.OPEN_ROUTE.search(str(route)):
                (open_writes if method in WRITES else open_reads).append(shown)
            for p in shared + _list(action.get("parameters")):
                p = _dict(p)
                if p.get("in") == "query" and SECRET_NAME.match(str(p.get("name", ""))):
                    in_address.add(str(p["name"])[:40])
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


FIXES = {
    "WEB-APIDOC-001": ["Require sign-in for the action on the server, and add the requirement to the description.",
                       "If it is meant to be public, record why and check that it cannot be misused."],
    "WEB-APIDOC-002": ["Add the sign-in method under securitySchemes and require it for the whole API.",
                       "Check on the server that the requirement is really enforced."],
    "WEB-APIDOC-003": ["Send keys and passwords in a header or in the request body, never in the address.", "Change any value already used that way."],
    "WEB-APIDOC-004": ["Serve the API with https:// only and list only https:// addresses."],
}
EXAMPLES = {
    "WEB-APIDOC-002": {"before": "openapi: 3.0.3\npaths: ...", "after": "openapi: 3.0.3\nsecurity:\n  - bearer: []\ncomponents:\n  securitySchemes:\n    bearer: { type: http, scheme: bearer }\npaths: ..."},
}
ALTERNATIVES = {
    "WEB-APIDOC-001": ("Protect by default", "Require sign-in for the whole API, and mark only the few public actions with an empty requirement."),
    "WEB-APIDOC-002": ("Use an API gateway", "Let a gateway require sign-in for every action, and describe it in the file."),
    "WEB-APIDOC-003": ("Use short-lived tokens", "Send a token that expires quickly in the Authorization header."),
    "WEB-APIDOC-004": ("Terminate TLS at a gateway", "Put the API behind a gateway that accepts HTTPS only."),
}
