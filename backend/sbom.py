"""A software parts list (SBOM) in the CycloneDX 1.5 format, built from the packages read from lock files and .NET project files.

Nothing is sent anywhere. Private packages are listed, marked as private, without a public package address. The list only holds
what could be read with an exact version, so it is always marked incomplete.
"""
import uuid
from datetime import datetime, timezone
from urllib.parse import quote

import vulnlib

MAX_DOCUMENTS = 50


def _entries(value):
    for p in value if isinstance(value, list) else []:
        if (isinstance(p, list) and len(p) == 3 and all(isinstance(x, str) for x in p) and p[0] in vulnlib.NAMES
                and vulnlib.NAMES[p[0]].match(p[1]) and vulnlib.VERSION.match(p[2])):
            yield tuple(p)


def _component(system: str, name: str, version: str, private: bool) -> dict:
    group, short = name.split("/", 1) if system == "npm" and name.startswith("@") else ("", name)
    purl = f"pkg:{system.lower()}/{quote(name, safe='/')}@{quote(version, safe='')}"
    out = {"type": "library", "bom-ref": f"private:{purl}" if private else purl, "name": short, "version": version}
    if group:
        out["group"] = group
    if private:
        out["properties"] = [{"name": "falconscan:source", "value": f"private {system} package"}]
    else:
        out["purl"] = purl
    return out


def build(name: str, documents: list) -> dict:
    """documents: web code documents. Returns {"bom", "components", "notes"}; ValueError when there is nothing to list."""
    public, private, notes = set(), set(), []
    for doc in documents[:MAX_DOCUMENTS]:
        if not isinstance(doc, dict):
            continue
        public |= set(_entries(doc.get("packages")))
        private |= set(_entries(doc.get("privateList")))
        notes += [str(x)[:300] for x in doc.get("packageProblems") or []]
        if doc.get("privatePackages") and "privateList" not in doc:
            notes.append(f"{int(doc['privatePackages'])} private package(s) are missing. Add the code again to include them.")
    private -= public
    if not public and not private:
        raise ValueError("No libraries with exact versions were found. Add the code again as a .zip that includes the lock file "
                         "(package-lock.json, yarn.lock, pnpm-lock.yaml or packages.lock.json) or the .NET project file.")
    components = [_component(*p, False) for p in sorted(public)] + [_component(*p, True) for p in sorted(private)]
    about = ["Lists only npm and NuGet libraries with an exact version in the files that were uploaded.",
             "A .NET project file names direct libraries only; packages.lock.json also names the ones they bring in."]
    notes = list(dict.fromkeys(notes))
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
           "metadata": {"timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "tools": {"components": [{"type": "application", "name": "Falcon Scan"}]},
                        "component": {"type": "application", "name": str(name)[:200] or "application"},
                        "properties": [{"name": "falconscan:note", "value": n} for n in about + notes]},
           "components": components, "compositions": [{"aggregate": "incomplete"}]}
    return {"bom": bom, "components": len(components), "notes": notes}
