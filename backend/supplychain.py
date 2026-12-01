"""Supply chain checks that need nothing but the uploaded files: how a project takes in outside packages, and what its
build pipeline (GitHub Actions, Azure Pipelines, GitLab CI, Dockerfile) is allowed to do.

Nothing is looked up online, so this does NOT say whether a library has a known vulnerability. Pipeline files are read as
text, line by line; they are not run, and settings made in the pipeline service itself are not visible.
"""
import json
import re

from modeldriven import _lines, _listed

PIPELINE = re.compile(r"(?i)(^|/)(\.github/(workflows/[^/]+|actions/.+/action)\.ya?ml|action\.ya?ml|azure-pipelines[\w.\-]*\.ya?ml|\.gitlab-ci\.ya?ml|dockerfile(\.[\w\-]+)?)$")
PACKAGE_SETTINGS = re.compile(r"(?i)(^|/)(\.npmrc|\.yarnrc(\.yml)?|nuget\.config)$")
PROJECT_FILE = re.compile(r"(?i)\.(csproj|fsproj|vbproj)$|(^|/)(packages|directory\.packages)\.(config|props)$")
LOCK_FILES = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb")

DEPENDENCY_GROUPS = ("dependencies", "devDependencies", "optionalDependencies")
FROM_ELSEWHERE = re.compile(r"(?i)^(git\+|git:|git@|https?:|github:|gitlab:|bitbucket:)|^[\w.\-]+/[\w.\-]+(#.*)?$")
NOT_FIXED = re.compile(r"(?i)^\s*(\*|x|latest|next|)\s*$|^\s*>=?[^<|]*$")
FLOATING_NUGET = re.compile(r"""(?i)<Package(?:Reference|Version)\b[^>]{0,300}?\bVersion\s*=\s*"[^"]{0,60}\*""")
HTTP_SOURCE = re.compile(r"""(?i)(?:registry\s*[=:]\s*["']?|<add\b[^>]{0,200}?\bvalue\s*=\s*")http://""")

USES = re.compile(r"""(?m)^[ \t]*(?:-[ \t]+)?uses:[ \t]*["']?(?P<action>[\w.\-]+/[\w.\-]+(?:/[\w.\-]+)*)@(?P<ref>[\w.\-/]+)""")
FIRST_PARTY = ("actions/", "github/")
UNTRUSTED_TRIGGER = re.compile(r"\bpull_request_target\b|\bworkflow_run\b")
TAKES_THEIR_CODE = re.compile(r"\$\{\{[^}\n]{0,100}github\.event\.(?:pull_request\.head\.(?:sha|ref|repo)|workflow_run\.head_(?:sha|branch))")
UNTRUSTED_TEXT = re.compile(r"\$\{\{\s*(?:github\.head_ref|github\.event\.(?:issue|pull_request|comment|review|review_comment|discussion|head_commit|commits)\b[\w.\[\]*]{0,80}\.(?:title|body|ref|label|message|name|email|default_branch|page_name))\s*\}\}")
COMMAND_KEY = re.compile(r"^(?P<indent>[ \t]*(?:-[ \t]+)?)(?:run|script):[ \t]*(?P<rest>.*)$")
PIPED_SCRIPT = re.compile(r"(?i)\b(?:curl|wget)\b[^\n|]{0,300}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b|\b(?:iex|Invoke-Expression)\b[^\n]{0,60}\b(?:irm|iwr|DownloadString|Invoke-RestMethod|Invoke-WebRequest)\b")
WRITE_ALL = re.compile(r"""(?m)^[ \t]*permissions:[ \t]*["']?write-all\b""")


def _command_lines(code: str) -> str:
    """The file with everything but the shell commands blanked out, keeping line numbers."""
    out, inside = [], None
    for line in code.split("\n"):
        m = COMMAND_KEY.match(line)
        if inside is not None and (not line.strip() or len(line) - len(line.lstrip()) > inside):
            out.append(line)
            continue
        inside = None
        if m:
            inside = len(m.group("indent"))
            out.append(m.group("rest"))
        else:
            out.append("")
    return "\n".join(out)


def check_pipeline(label: str, code: str, add, sid: str, jp: list) -> None:
    def report(hits: list[int], severity: str, rule: str, title: str, why: str, text: str = code) -> None:
        if hits:
            add(severity, rule, title, f"{label} {why} ({_lines(text, hits)}).", sid, jp)

    loose = [m for m in USES.finditer(code) if not m.group("action").lower().startswith(FIRST_PARTY) and not re.fullmatch(r"[0-9a-f]{40}", m.group("ref"))]
    if loose:
        add("Medium", "WEB-CI-001", "Pipeline uses outside code that can change",
            f"{label} uses {_listed(sorted({m.group('action') + '@' + m.group('ref') for m in loose}))} by a tag or branch, which its owner can "
            f"move to different code ({_lines(code, [m.start('action') for m in loose])}).", sid, jp)
    if UNTRUSTED_TRIGGER.search(code):
        report([m.start() for m in TAKES_THEIR_CODE.finditer(code)], "High", "WEB-CI-002", "Pipeline may run untrusted code with secrets",
               "uses a trigger that has secrets and also takes code from the person who opened the request")
    commands = _command_lines(code)
    report([m.start() for m in UNTRUSTED_TEXT.finditer(commands)], "High", "WEB-CI-003", "Untrusted text placed into a pipeline command",
           "puts text that outsiders can write straight into a command, which can let them run their own commands", commands)
    report([m.start() for m in PIPED_SCRIPT.finditer(code)], "Medium", "WEB-CI-004", "Downloaded script run directly",
           "downloads a script and runs it without checking it")
    report([m.start() for m in WRITE_ALL.finditer(code)], "Medium", "WEB-CI-005", "Pipeline has permission to change everything",
           "gives the pipeline write access to everything")


def check_package_settings(label: str, code: str, add, sid: str, jp: list) -> None:
    hits = [m.start() for m in HTTP_SOURCE.finditer(code)]
    if hits:
        add("High", "WEB-DEP-003", "Packages downloaded without encryption",
            f"{label} takes packages from an http:// source, where they can be changed on the way ({_lines(code, hits)}).", sid, jp)


def check_project_file(label: str, code: str, add, sid: str, jp: list) -> None:
    hits = [m.start() for m in FLOATING_NUGET.finditer(code)]
    if hits:
        add("Low", "WEB-DEP-002", "Package version is not fixed",
            f"{label} lets NuGet choose the version with * ({_lines(code, hits)}).", sid, jp)


def check_package_json(label: str, text: str, has_lock: bool, add, sid: str, jp: list) -> None:
    try:
        data = json.loads(text)
        wanted = {name: str(v) for group in DEPENDENCY_GROUPS for name, v in (data.get(group) or {}).items()}
    except (ValueError, AttributeError, TypeError):
        return
    outside = sorted(n for n, v in wanted.items() if FROM_ELSEWHERE.search(v.strip()))
    if outside:
        add("Medium", "WEB-DEP-001", "Package taken from outside the package registry",
            f"{label} takes {_listed(outside)} from a web or Git address, which can change without a new version.", sid, [*jp, "outside"])
    unfixed = sorted(n for n, v in wanted.items() if NOT_FIXED.search(v))
    if unfixed:
        add("Low", "WEB-DEP-002", "Package version is not fixed",
            f"{label} accepts any or any newer version of {_listed(unfixed)}.", sid, [*jp, "unfixed"])
    if wanted and not has_lock:
        add("Low", "WEB-DEP-004", "No lock file for packages",
            f"{label} has no lock file beside it or above it in the upload, so installs can bring in different package versions.", sid, [*jp, "lock"])


# ---- guidance -------------------------------------------------------------------------------------------------------------
FIXES = {
    "WEB-DEP-001": ["Use a released version from the package registry.", "If you must use Git, point to one full commit and review it."],
    "WEB-DEP-002": ["Give a specific version or a bounded range, and commit the lock file."],
    "WEB-DEP-003": ["Change the package source to https://."],
    "WEB-DEP-004": ["Commit the lock file and install with it in the pipeline (npm ci, or the same for your package manager)."],
    "WEB-CI-001": ["Pin each outside action to a full commit ID, and review updates before changing it."],
    "WEB-CI-002": ["Do not check out or run the requester's code in this kind of workflow. Use the pull_request trigger, which has no secrets for outsiders."],
    "WEB-CI-003": ["Pass the text in an environment variable and use it quoted in the command."],
    "WEB-CI-004": ["Download a fixed version, check its checksum or signature, then run it. A package manager is better still."],
    "WEB-CI-005": ["Give only the permissions each job needs, starting with contents: read."],
}
EXAMPLES = {
    "WEB-CI-001": {"before": "uses: some-owner/some-action@v2", "after": "uses: some-owner/some-action@<full 40-character commit ID>"},
    "WEB-CI-003": {"before": 'run: echo "${{ github.event.pull_request.title }}"',
                   "after": 'env:\n  TITLE: ${{ github.event.pull_request.title }}\nrun: echo "$TITLE"'},
}
ALTERNATIVES = {
    "WEB-DEP-001": ("Keep your own copy", "Publish the reviewed package to a private registry."),
    "WEB-DEP-002": ("Update on purpose", "Let an update tool propose new versions that you review and test."),
    "WEB-DEP-003": ("Use a private feed", "Serve packages from your own HTTPS feed that mirrors the source."),
    "WEB-DEP-004": ("Record versions another way", "Where a lock file cannot be used, fix every version exactly."),
    "WEB-CI-001": ("Write the step yourself", "Replace a small outside action with your own commands."),
    "WEB-CI-002": ("Split the work", "Build outsiders' code without secrets, and use a second approved job for anything that needs them."),
    "WEB-CI-003": ("Use a script input", "Read the value inside a script from the event file instead of building it into the command."),
    "WEB-CI-004": ("Keep the script with the code", "Review the script, store it in the repository and run that copy."),
    "WEB-CI-005": ("Set a safe default", "Make read-only the default permission for the whole organisation."),
}
