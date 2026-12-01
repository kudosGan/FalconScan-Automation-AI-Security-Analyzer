"""Which applications, and therefore which reports, each person may see.

An application with no access list is open to every signed-in user, as before. Once an administrator gives it a list, only
administrators and the people on the list can see it, its assessments, triage notes, tickets and schedules. Others are told it
does not exist. The list holds "user:<username>" and "group:<directory>/<group DN>" entries. A role still limits what a
listed person can do: a viewer on the list can read, not change.

The list stays when an application is deleted, so that its saved assessments remain restricted. Rows are filtered on the
server; reports are built from what the person can see. What someone has already downloaded cannot be taken back.
"""
import json

import db

MAX_ENTRIES = 200


def _principals(user: dict) -> set[str]:
    return {f"user:{user['username']}"} | {f"group:{g}" for g in user.get("groups") or []}


def restrictions() -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for r in db.conn().execute("SELECT app_id, principal FROM app_access"):
        out.setdefault(r["app_id"], set()).add(r["principal"])
    return out


def can_see(user: dict | None, app_id: str | None, rules: dict | None = None) -> bool:
    """True for an application without a list, for administrators, and for listed people. user=None means the server itself."""
    if user is None or not app_id or user.get("role") == "admin":
        return True
    allowed = (rules if rules is not None else restrictions()).get(app_id)
    return not allowed or bool(allowed & _principals(user))


def app_of_key(key: str) -> str:
    """The application a triage or ticket key belongs to (the part before the first "|")."""
    return key.split("|", 1)[0] if "|" in key else ""


def filter_bootstrap(data: dict, user: dict) -> dict:
    rules = restrictions()
    if user.get("role") == "admin" or not rules:
        return data
    ok = lambda app_id: can_see(user, app_id, rules)
    return {**data,
            "applications": [a for a in data["applications"] if ok(a["id"])],
            "assessments": [a for a in data["assessments"] if ok(a.get("appId"))],
            "issues": {k: v for k, v in data["issues"].items() if ok(app_of_key(k))},
            "tickets": {k: v for k, v in data["tickets"].items() if ok(app_of_key(k))}}


def get(app_id: str) -> list[str]:
    return sorted(r["principal"] for r in db.conn().execute("SELECT principal FROM app_access WHERE app_id=?", (app_id,)))


def set_list(app_id: str, principals: list) -> list[str]:
    clean = []
    for raw in principals:
        text = str(raw).strip()
        kind, _, name = text.partition(":")
        kind, name = kind.lower(), name.strip().lower()
        if kind not in ("user", "group") or not name or len(name) > 500 or (kind == "group" and ("/" not in name or "=" not in name)):
            raise ValueError('Each entry is "user:name" or "group:directory/full group DN".')
        clean.append(f"{kind}:{name}")
    clean = sorted(set(clean))
    if len(clean) > MAX_ENTRIES:
        raise ValueError(f"At most {MAX_ENTRIES} entries.")
    with db.tx() as c:
        if not c.execute("SELECT 1 FROM applications WHERE id=?", (app_id,)).fetchone() and not c.execute("SELECT 1 FROM app_access WHERE app_id=?", (app_id,)).fetchone():
            raise ValueError("No such application.")
        c.execute("DELETE FROM app_access WHERE app_id=?", (app_id,))
        c.executemany("INSERT INTO app_access(app_id, principal) VALUES (?,?)", [(app_id, p) for p in clean])
    return clean


def record_app(record_id: str) -> str | None:
    r = db.conn().execute("SELECT app_id FROM assessments WHERE id=?", (record_id,)).fetchone()
    return r["app_id"] if r else None


def schedule_app(row: dict) -> str:
    return row["sourceRef"] if row["sourceType"] == "application" else f"sched-{row['id']}"


def groups_json(groups: list[str], directory_name: str) -> str:
    return json.dumps([f"{directory_name}/{g}" for g in groups])
