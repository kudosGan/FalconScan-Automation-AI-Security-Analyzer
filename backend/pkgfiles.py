"""Readers for the package files of Python, Java, Go, Ruby, PHP and Rust projects.

Each reader takes the text of one file and yields (name, exact version, from a public registry). Nothing is sent anywhere here:
vulnlib.Collector gathers the packages, and the lookup in vulnlib runs only when the person chose it. The ecosystem names are
the ones OSV.dev uses.

Ranges, variables and addresses are not exact versions, so they are left out by the check in vulnlib.Collector.add.
A project file that only names direct libraries (pom.xml, build.gradle, go.mod) lists fewer packages than a lock file does.
"""
import json
import re
import tomllib
from urllib.parse import urlsplit

PUBLIC_PYTHON = {"pypi.org", "files.pythonhosted.org"}
PUBLIC_RUBY = {"rubygems.org", "www.rubygems.org"}


def _host(url) -> str:
    return (urlsplit(str(url)).hostname or "").lower()


# ---- Python ------------------------------------------------------------------------------------------------------------------
REQUIREMENT = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._\-]*)\s*(?:\[[^\]]*\])?\s*===?\s*([^\s;,\\]+)\s*(?:;.*)?(?:\\)?\s*$")


def requirements(text: str):
    """requirements.txt: only lines pinned with == count. Lines such as -r other.txt, -e . and package@address are left out."""
    for raw in text.split("\n"):
        line = re.sub(r"\s#.*$", "", raw).strip()
        if not line or line.startswith(("-", "#")):
            continue
        m = REQUIREMENT.match(line)
        if m:
            yield m.group(1), m.group(2), True


def pipfile_lock(text: str):
    data = json.loads(text)
    for section in ("default", "develop"):
        for name, info in (data.get(section) or {}).items():
            if not isinstance(info, dict) or any(k in info for k in ("git", "path", "file", "editable", "ref")):
                continue
            version = str(info.get("version", ""))
            if version.startswith("=="):
                yield name, version[2:], str(info.get("index", "pypi")).lower() == "pypi"


def poetry_lock(text: str):
    for p in _packages(text):
        source = p.get("source") or {}
        kind = source.get("type")
        if kind in ("git", "directory", "file", "url"):
            continue
        yield p.get("name", ""), p.get("version", ""), kind != "legacy" or _host(source.get("url", "")) in PUBLIC_PYTHON


def uv_lock(text: str):
    for p in _packages(text):
        source = p.get("source") or {}
        if "registry" in source:
            yield p.get("name", ""), p.get("version", ""), _host(source["registry"]) in PUBLIC_PYTHON


# ---- Rust --------------------------------------------------------------------------------------------------------------------
def cargo_lock(text: str):
    for p in _packages(text):
        source = str(p.get("source") or "")
        if source.startswith(("registry+", "sparse+")):             # no source means a crate of the project itself
            yield p.get("name", ""), p.get("version", ""), "crates.io" in source


def _packages(text: str):
    data = tomllib.loads(text).get("package")
    return [p for p in data if isinstance(p, dict)] if isinstance(data, list) else []


# ---- PHP and Ruby ------------------------------------------------------------------------------------------------------------
def composer_lock(text: str):
    data = json.loads(text)
    for section in ("packages", "packages-dev"):
        for p in data.get(section) or []:
            if isinstance(p, dict) and (p.get("dist") or {}).get("type") != "path":
                yield str(p.get("name", "")), str(p.get("version", "")).lstrip("vV"), True


def gemfile_lock(text: str):
    section = remote = None
    in_specs = False
    for line in text.split("\n"):
        if line and not line.startswith(" "):
            section, remote, in_specs = line.strip(), None, False
        elif line.strip().startswith("remote:"):
            remote = line.strip()[7:].strip()
        elif line.strip() == "specs:":
            in_specs = True
        elif in_specs and section == "GEM":
            m = re.match(r"^ {4}([A-Za-z0-9][A-Za-z0-9._\-]*) \((\d+(?:\.[0-9A-Za-z]+)*)[^)]*\)\s*$", line)   # six spaces mean a need, not a gem
            if m:
                yield m.group(1), m.group(2), _host(remote or "") in PUBLIC_RUBY


# ---- Java --------------------------------------------------------------------------------------------------------------------
def _tag(body: str, tag: str) -> str:
    m = re.search(rf"<{tag}>\s*([^<]{{1,200}}?)\s*</{tag}>", body)
    return m.group(1) if m else ""


def pom_xml(text: str):
    """pom.xml: the libraries named with a version (or a property in the same file). Build plugins and BOM imports are left out."""
    text = re.sub(r"<!--.*?-->", "", text, flags=re.S)
    text = re.sub(r"<build>.*?</build>", "", text, flags=re.S)
    block = re.search(r"<properties>(.*?)</properties>", text, flags=re.S)
    props = dict(re.findall(r"<([\w.\-]+)>\s*([^<>$]{1,100}?)\s*</\1>", block.group(1))) if block else {}
    resolve = lambda v: re.sub(r"\$\{([\w.\-]+)\}", lambda m: props.get(m.group(1), m.group(0)), v)
    for body in re.findall(r"<dependency>(.*?)</dependency>", text, flags=re.S):
        if _tag(body, "type") == "pom" or _tag(body, "scope") == "import":
            continue
        group, artifact, version = (resolve(_tag(body, t)) for t in ("groupId", "artifactId", "version"))
        yield f"{group}:{artifact}", version.strip("[]"), True


GRADLE_LOCK = re.compile(r"^([\w.\-]+:[\w.\-]+):(\d[\w.\-+]*)=", re.M)
GRADLE_BUILD = re.compile(r"""["']([\w.\-]+):([\w.\-]+):(\d[\w.\-+]*)["']""")


def gradle_lockfile(text: str):
    for name, version in GRADLE_LOCK.findall(text):
        yield name, version, True


def gradle_build(text: str):
    text = re.sub(r"(?m)^\s*//.*$", "", re.sub(r"/\*.*?\*/", "", text, flags=re.S))
    for group, artifact, version in GRADLE_BUILD.findall(text):
        if not version.endswith("+"):                           # 4.+ means "any 4.x": a range, not an exact version
            yield f"{group}:{artifact}", version, True


# ---- Go ----------------------------------------------------------------------------------------------------------------------
def go_mod(text: str):
    """go.mod: every module in the require lines. A replace line changes the module, or drops it when it points at a folder."""
    needs: dict[str, str] = {}
    swaps: list[tuple[str, str, str | None]] = []
    block = None
    for raw in text.split("\n"):
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        if line in ("require (", "replace ("):
            block = line.split()[0]
            continue
        if line == ")":
            block = None
            continue
        words = line.split()
        kind, body = (block, words) if block else (words[0], words[1:])
        if kind == "require" and len(body) >= 2:
            needs[body[0]] = body[1]
        elif kind == "replace" and "=>" in body:
            i = body.index("=>")
            old, new = body[0], body[i + 1:]
            swaps.append((old, new[0], new[1] if len(new) > 1 else None))
    for old, new, version in swaps:
        needs.pop(old, None)
        if version and not new.startswith((".", "/")):
            needs[new] = version
    for name, version in needs.items():
        yield name, version.lstrip("vV"), True


# ---- which reader for which file ---------------------------------------------------------------------------------------------
READERS = [
    (re.compile(r"(?i)(^|/)requirements[\w.\-]*\.txt$|(^|/)requirements/[\w.\-]+\.txt$"), requirements, "PyPI"),
    (re.compile(r"(?i)(^|/)pipfile\.lock$"), pipfile_lock, "PyPI"),
    (re.compile(r"(?i)(^|/)poetry\.lock$"), poetry_lock, "PyPI"),
    (re.compile(r"(?i)(^|/)uv\.lock$"), uv_lock, "PyPI"),
    (re.compile(r"(?i)(^|/)pom\.xml$"), pom_xml, "Maven"),
    (re.compile(r"(?i)(^|/)gradle\.lockfile$"), gradle_lockfile, "Maven"),
    (re.compile(r"(?i)(^|/)build\.gradle(\.kts)?$"), gradle_build, "Maven"),
    (re.compile(r"(?i)(^|/)go\.mod$"), go_mod, "Go"),
    (re.compile(r"(?i)(^|/)gemfile\.lock$"), gemfile_lock, "RubyGems"),
    (re.compile(r"(?i)(^|/)composer\.lock$"), composer_lock, "Packagist"),
    (re.compile(r"(?i)(^|/)cargo\.lock$"), cargo_lock, "crates.io"),
]


def reader_for(path: str):
    """(reader, ecosystem) for a package file of one of these languages, or None."""
    return next(((fn, eco) for rx, fn, eco in READERS if rx.search(path)), None)
