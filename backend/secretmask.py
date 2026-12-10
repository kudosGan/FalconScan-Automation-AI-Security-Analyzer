"""Masks typed-in secrets before files and scan results are saved or sent back.

A secret is replaced by a stand-in of the same length and the same kinds of characters (lower case, upper case, digits; other
characters kept), and a known public prefix such as "ghp_" or "AKIA" is kept. So the stand-in still looks like a secret to every
check, a later scan of the saved file still reports it, and the finding is not wrongly shown as fixed. The real value is never
stored. Two different secrets of the same shape give the same stand-in, which is fine: findings name the place, not the value.

Source code from a .zip is handled by webscan, which hides secrets its own way (format "web-code").
"""
import re

VERSION = 1          # raise when masking learns new kinds of secret, so saved data is masked again at start-up

from agentscan import BENIGN, PLACEHOLDER, SECRET_KEY, TOKEN_RES, URL_SECRET
from rpascan import CONNSTR_PW, IDENT_SECRET
from scanner import SECRET_KEYS

# Kept as they are, because checks recognise a secret by them.
PREFIXES = re.compile(r"^(?:github_pat_|ghp_|gho_|ghu_|ghs_|ghr_|glpat-|xox[abposr]-|sk-(?:proj-|ant-)?|hf_|AKIA|ASIA|AIza|eyJ|SG\.|sk_live_|rk_live_)")
SCHEMES = re.compile(r"(?i)^((?:bearer|basic|token|apikey)\s+)")
EXPRESSION = re.compile(r"^\s*(@|=)|@\{|\{\{|\$\{|\$\(|%\w+%")
NAMES = (SECRET_KEY, SECRET_KEYS, IDENT_SECRET)
GENERIC = {"value", "string", "text", "val", "content", "data", "expression", "literal", "defaultvalue", "default"}
SKIP_FORMATS = {"web-code", "web-site"}


def stand_in(secret: str) -> str:
    """Same length, same kinds of characters, public prefix kept."""
    keep = PREFIXES.match(secret)
    head = keep.group(0) if keep else ""
    body = secret[len(head):]
    return head + "".join("q" if c.islower() else "Q" if c.isupper() else "7" if c.isdigit() else c for c in body)


def _secret_name(name: str) -> bool:
    return bool(name) and any(n.search(name) for n in NAMES)


def _maskable(value: str) -> bool:
    v = value.strip()
    return (len(v) >= 4 and not EXPRESSION.search(v) and not PLACEHOLDER.match(v) and v.lower() not in BENIGN
            and not re.match(r"(?i)^https?://", v) and not v.startswith("***"))


def mask_text(text: str) -> str:
    """Token shapes, keys in addresses and passwords in connection strings, anywhere in free text."""
    for rx in TOKEN_RES:
        text = rx.sub(lambda m: stand_in(m.group(0)), text)
    text = URL_SECRET.sub(lambda m: m.group(0).replace(m.group(3), stand_in(m.group(3)))
                          if m.group(3) and _maskable(m.group(3)) else _userinfo(m.group(0)), text)
    text = CONNSTR_PW.sub(lambda m: m.group(0).replace(m.group(2), stand_in(m.group(2))) if _maskable(m.group(2)) else m.group(0), text)
    return text


def _userinfo(part: str) -> str:
    """'://user:password@' keeps the user name and masks the password."""
    m = re.match(r"(://[^/\s:@]+:)([^/\s@]+)(@)", part)
    return m.group(1) + stand_in(m.group(2)) + m.group(3) if m and _maskable(m.group(2)) else part


def _whole(value: str) -> str:
    scheme = SCHEMES.match(value)
    lead = scheme.group(1) if scheme else ""
    return lead + stand_in(value[len(lead):])


def mask_json(obj, key: str = "", context: str = ""):
    """A copy of obj with secrets masked. key is the name the value sits under; context is a sibling "name" (name/value pairs)."""
    if isinstance(obj, dict):
        named = obj.get("name") if isinstance(obj.get("name"), str) else obj.get("key") if isinstance(obj.get("key"), str) else ""
        return {k: mask_json(v, k, named) for k, v in obj.items()}
    if isinstance(obj, list):
        return [mask_json(v, key, context) for v in obj]
    if not isinstance(obj, str):
        return obj
    label = context if key.lower() in GENERIC and context else key
    if _secret_name(label) and _maskable(obj):
        return _whole(obj)
    return mask_text(obj)


_ATTR = re.compile(r"""(?P<name>[\w:.\-]+)\s*=\s*(?P<q>["'])(?P<v>[^"'\n]{4,400})(?P=q)""")
_ELEMENT = re.compile(r"<(?P<tag>[\w:.\-]+)>(?P<v>[^<\n]{4,400})</(?P=tag)>")


_BP_PASSWORD = re.compile(r"(?is)(<stage\b(?:(?!</stage>).)*?<datatype>\s*password\s*</datatype>(?:(?!</stage>).)*?<initialvalue>)([^<]+)(</initialvalue>)")


def mask_markup(text: str) -> str:
    """XAML, Blue Prism XML and similar: secret-named attributes and elements, then free text."""
    text = _BP_PASSWORD.sub(lambda m: m.group(1) + stand_in(m.group(2)) + m.group(3) if _maskable(m.group(2)) else m.group(0), text)
    text = _ATTR.sub(lambda m: m.group(0).replace(m.group("v"), _whole(m.group("v")))
                     if _secret_name(m.group("name")) and _maskable(m.group("v")) else m.group(0), text)
    text = _ELEMENT.sub(lambda m: m.group(0).replace(m.group("v"), _whole(m.group("v")))
                        if _secret_name(m.group("tag")) and _maskable(m.group("v")) else m.group(0), text)
    return mask_text(text)


def mask_content(content):
    """A file as the app holds it: JSON, or an RPA text file wrapped as {"format": "rpa-file", "text": ...}."""
    if isinstance(content, dict) and content.get("format") in SKIP_FORMATS:
        return content
    if isinstance(content, dict) and isinstance(content.get("text"), str) and content.get("format") == "rpa-file":
        return {**content, "text": mask_markup(content["text"]) if content["text"].lstrip().startswith("<") else _text_file(content["text"])}
    return mask_json(content)


def _text_file(text: str) -> str:
    """A text file that may be JSON (an Automation Anywhere bot) or plain text."""
    import json
    try:
        parsed = json.loads(text)
    except ValueError:
        return mask_markup(text)
    masked = mask_json(parsed)
    return text if masked == parsed else json.dumps(masked, indent=2)
