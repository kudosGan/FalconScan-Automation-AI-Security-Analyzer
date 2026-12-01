"""Sign-in with Active Directory or another LDAP directory, one or several at once.

FALCON_DIRECTORIES names a JSON file on the server (see deploy/directories.example.json). The password of each directory's
read-only service account is NOT in the file: the file names an environment variable that holds it.

How a sign-in works:
  1. The service account finds exactly one entry for the typed name.
  2. The person's own password is checked by binding as that entry. An empty password is refused first, because directories
     accept an empty password as an anonymous sign-in.
  3. The account must be enabled, and the person's groups must match at least one group rule. The rules, written with each
     group's full distinguished name (DN), give the role. No matching group means no access.
Connections must be encrypted and the certificate checked (ldaps:// or StartTLS). "allowInsecure" exists for a lab only.
Referrals are not followed, so a password is never sent to a server the file does not name.

Accounts are created in Falcon Scan at first sign-in and updated at each one. sync() (run on a timer and from the screen)
ends the sessions of people who were disabled, removed or taken out of every group, and applies role changes. A directory that
cannot be reached changes nothing; sessions still end at their normal time limit.
"""
import json
import os
import pathlib
import re
import ssl
from datetime import datetime, timezone
from urllib.parse import urlsplit

import ldap3
from ldap3.core.exceptions import LDAPException
from ldap3.utils.conv import escape_filter_chars

ROLE_ORDER = ("viewer", "assessor", "admin")
NAME = re.compile(r"^[a-z0-9][a-z0-9\-]{0,30}$")
LOGIN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]{0,63}(@[A-Za-z0-9.\-]{1,100})?$")
TIMEOUT = 8
AD_FILTER = "(&(objectCategory=person)(objectClass=user)(|(sAMAccountName={name})(userPrincipalName={name})))"
LDAP_FILTER = "(uid={name})"
AD_DISABLED = 0x2


class DirectoryError(Exception):
    """The directory is not usable: wrong settings, unreachable, or the service account was refused."""


class Denied(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _check(d: dict, seen: set) -> dict:
    name = str(d.get("name", "")).lower()
    if not NAME.match(name) or name in seen:
        raise DirectoryError("Each directory needs its own short name of lower-case letters, digits and dashes.")
    kind = d.get("type", "ad")
    if kind not in ("ad", "ldap"):
        raise DirectoryError(f"{name}: type must be 'ad' or 'ldap'.")
    url = urlsplit(str(d.get("url", "")))
    if url.scheme not in ("ldap", "ldaps") or not url.hostname:
        raise DirectoryError(f"{name}: url must start with ldaps:// or ldap://")
    insecure = d.get("allowInsecure") is True
    if url.scheme == "ldap" and not d.get("startTls") and not insecure:
        raise DirectoryError(f"{name}: use ldaps://, or ldap:// with startTls, so passwords are encrypted.")
    for key in ("baseDn", "bindDn", "bindPasswordEnv"):
        if not str(d.get(key, "")).strip():
            raise DirectoryError(f"{name}: {key} is missing.")
    if "bindPassword" in d:
        raise DirectoryError(f"{name}: do not put the password in the file; name an environment variable in bindPasswordEnv.")
    rules = d.get("groupRoles")
    if not isinstance(rules, dict) or not rules or any(r not in ROLE_ORDER for r in rules.values()) or any("=" not in g for g in rules):
        raise DirectoryError(f"{name}: groupRoles maps each group's full DN to viewer, assessor or admin.")
    user_filter = d.get("userFilter") or (AD_FILTER if kind == "ad" else LDAP_FILTER)
    if "{name}" not in user_filter:
        raise DirectoryError(f"{name}: userFilter must contain {{name}}.")
    return {**d, "name": name, "type": kind, "userFilter": user_filter, "groupRoles": {g.lower(): r for g, r in rules.items()},
            "insecure": insecure, "nestedGroups": d.get("nestedGroups", kind == "ad") is True}


def load() -> list[dict]:
    """The configured directories; an empty list when none are set up. DirectoryError when the file is wrong."""
    path = os.environ.get("FALCON_DIRECTORIES", "").strip()
    if not path:
        return []
    try:
        data = json.loads(pathlib.Path(path).read_text(encoding="utf-8-sig"))
        items = data["directories"]
        assert isinstance(items, list)
    except (OSError, ValueError, KeyError, TypeError, AssertionError):
        raise DirectoryError("FALCON_DIRECTORIES could not be read as a JSON file with a 'directories' list.")
    seen: set = set()
    out = []
    for d in items:
        out.append(_check(d if isinstance(d, dict) else {}, seen))
        seen.add(out[-1]["name"])
    return out


def configured() -> bool:
    return bool(os.environ.get("FALCON_DIRECTORIES", "").strip())


def _open(cfg: dict, user: str, password: str) -> ldap3.Connection:
    """A connection that has not signed in yet. Tests replace this with ldap3's built-in pretend server."""
    url = urlsplit(cfg["url"])
    tls = ldap3.Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=cfg.get("caFile") or None, version=ssl.PROTOCOL_TLS_CLIENT)
    server = ldap3.Server(url.hostname, port=url.port or (636 if url.scheme == "ldaps" else 389), use_ssl=url.scheme == "ldaps",
                          tls=tls, connect_timeout=TIMEOUT, get_info=ldap3.NONE)
    return ldap3.Connection(server, user=user, password=password, auto_referrals=False, receive_timeout=TIMEOUT, raise_exceptions=False)


def _bind(cfg: dict, user: str, password: str) -> ldap3.Connection | None:
    """A signed-in connection, or None when the name or password was refused."""
    if not password:
        return None
    try:
        c = _open(cfg, user, password)
        if cfg.get("startTls") and urlsplit(cfg["url"]).scheme == "ldap":
            c.open()
            if not c.start_tls():
                raise DirectoryError(f"{cfg['name']}: the server did not start encryption.")
        return c if c.bind() else None
    except LDAPException as e:
        raise DirectoryError(f"{cfg['name']}: could not connect ({type(e).__name__}).")


def _service(cfg: dict) -> ldap3.Connection:
    password = os.environ.get(cfg["bindPasswordEnv"], "")
    if not password:
        raise DirectoryError(f"{cfg['name']}: the environment variable {cfg['bindPasswordEnv']} is not set.")
    c = _bind(cfg, cfg["bindDn"], password)
    if c is None:
        raise DirectoryError(f"{cfg['name']}: the service account was refused.")
    return c


def _search(cfg: dict, c: ldap3.Connection, query: str, attributes: list[str]) -> list[dict]:
    try:
        c.search(cfg["baseDn"], query, attributes=attributes, size_limit=1000, time_limit=TIMEOUT)
    except LDAPException as e:
        raise DirectoryError(f"{cfg['name']}: the search failed ({type(e).__name__}).")
    return [{"dn": r["dn"], "attributes": r.get("attributes", {})} for r in c.response or [] if r.get("type") == "searchResEntry"]


def _one(value):
    if isinstance(value, (list, tuple)):
        return value[0] if value else None
    return value


def _attributes(cfg: dict) -> list[str]:
    return ["displayName", "cn", "userAccountControl", "accountExpires", "objectGUID"] if cfg["type"] == "ad" else ["displayName", "cn", "entryUUID"]


def _disabled(cfg: dict, a: dict) -> bool:
    if cfg["type"] != "ad":
        return False
    try:
        if int(_one(a.get("userAccountControl")) or 0) & AD_DISABLED:
            return True
    except (TypeError, ValueError):
        return True
    expires = _one(a.get("accountExpires"))
    if isinstance(expires, datetime):
        return 1601 < expires.year < 9999 and expires.replace(tzinfo=expires.tzinfo or timezone.utc) < datetime.now(timezone.utc)
    try:                                             # a raw Windows time: 100-nanosecond steps since 1601; 0 or the largest value mean "never"
        ticks = int(expires or 0)
    except (TypeError, ValueError):
        return False
    return 0 < ticks < 0x7FFFFFFFFFFFFFFF and ticks / 1e7 - 11644473600 < datetime.now(timezone.utc).timestamp()


def _groups(cfg: dict, c: ldap3.Connection, dn: str, uid: str) -> list[str]:
    """The DNs of the groups the person is in. On Active Directory this includes groups inside groups, not the primary group."""
    d = escape_filter_chars(dn)
    if cfg["type"] == "ad":
        query = f"(&(objectClass=group)(member{':1.2.840.113556.1.4.1941:' if cfg['nestedGroups'] else ''}={d}))"
    else:
        query = f"(|(member={d})(uniqueMember={d})(memberUid={escape_filter_chars(uid)}))"
    return sorted({r["dn"].lower() for r in _search(cfg, c, query, ["cn"])})


def role_for(cfg: dict, groups: list[str]) -> str | None:
    matched = [cfg["groupRoles"][g] for g in groups if g in cfg["groupRoles"]]
    return max(matched, key=ROLE_ORDER.index) if matched else None


def _find(cfg: dict, c: ldap3.Connection, name: str) -> dict | None:
    found = _search(cfg, c, cfg["userFilter"].replace("{name}", escape_filter_chars(name)), _attributes(cfg))
    return found[0] if len(found) == 1 else None


def _identity(cfg: dict, c: ldap3.Connection, name: str, entry: dict) -> dict:
    a = entry["attributes"]
    if _disabled(cfg, a):
        raise Denied("directory_account_disabled")
    groups = _groups(cfg, c, entry["dn"], name.split("@")[0])
    role = role_for(cfg, groups)
    if role is None:
        raise Denied("no_matching_group")
    unique = _one(a.get("objectGUID" if cfg["type"] == "ad" else "entryUUID"))
    return {"directory": cfg["name"], "externalId": str(unique or entry["dn"]).lower(), "role": role, "groups": groups,
            "displayName": str(_one(a.get("displayName")) or _one(a.get("cn")) or name)[:100]}


def split_login(typed: str, directories: list[dict]) -> tuple[str, list[dict]]:
    """('name', directories to try). "name@directory" picks one directory; anything else is tried in all of them."""
    typed = typed.strip()
    head, at, tail = typed.rpartition("@")
    if at:
        chosen = [d for d in directories if d["name"] == tail.lower()]
        if chosen:
            return head, chosen
    return typed, directories


def authenticate(typed: str, password: str) -> dict:
    """The identity of the person, or Denied. When the name exists in several directories the person has to say which one."""
    name, choices = split_login(typed, load())
    if not password or not LOGIN.match(name):
        raise Denied("bad_password")
    matches, errors = [], []
    for cfg in choices:
        try:
            c = _service(cfg)
            entry = _find(cfg, c, name)
            if entry:
                matches.append((cfg, c, entry))
        except DirectoryError as e:
            errors.append(str(e))
    if len(matches) > 1:
        raise Denied("in_several_directories")
    if not matches:
        if errors:
            raise DirectoryError("; ".join(errors))
        raise Denied("unknown_user")
    cfg, service, entry = matches[0]
    if _bind(cfg, entry["dn"], password) is None:
        raise Denied("bad_password")
    identity = _identity(cfg, service, name, entry)
    identity["username"] = f"{name.split('@')[0].lower()}@{cfg['name']}"
    identity["loginName"] = name
    return identity


def lookup(directory_name: str, login_name: str) -> dict:
    """The person's current state without their password, for sync. Denied when they may no longer sign in."""
    cfg = next((d for d in load() if d["name"] == directory_name), None)
    if cfg is None:
        raise Denied("directory_removed")
    c = _service(cfg)
    entry = _find(cfg, c, login_name)
    if entry is None:
        raise Denied("not_found_in_directory")
    return _identity(cfg, c, login_name, entry)


def describe() -> list[dict]:
    """What an administrator may see on screen: no passwords and no service account."""
    out = []
    for d in load():
        out.append({"name": d["name"], "type": d["type"], "server": urlsplit(d["url"]).hostname, "encrypted": not d["insecure"] or d["url"].startswith("ldaps"),
                    "groupRules": [{"group": g, "role": r} for g, r in d["groupRoles"].items()]})
    return out


def test_connection(name: str) -> str:
    cfg = next((d for d in load() if d["name"] == name), None)
    if cfg is None:
        raise DirectoryError("No such directory.")
    _service(cfg).unbind()
    return "The service account signed in."
