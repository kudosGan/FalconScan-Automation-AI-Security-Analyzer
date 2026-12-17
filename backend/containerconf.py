"""Checks of container files: Dockerfile (CIS Docker Benchmark section 4, "Container Images and Build File") and Docker
Compose files (the runtime settings of CIS Docker Benchmark section 5 that a Compose file sets).

Only what is written in the file is judged. Values from build arguments or .env files are not followed. Nothing is built or
run, no registry is contacted and nothing is sent. Two items of section 4 are processes, not file contents: 4.4 (scan and
rebuild images for patches) and 4.5 (Content Trust); rules.CIS_DOCKER lists them as needing other evidence.
"""
import re

import yaml

from cloudconf import RISKY_PORTS
from modeldriven import _listed

DOCKERFILE = re.compile(r"(?i)(^|/)(dockerfile(\.[\w\-]+)?|[\w\-]+\.dockerfile|containerfile)$")
COMPOSE_NAME = re.compile(r"(?i)(^|/)(docker-)?compose(\.[\w\-]+)?\.ya?ml$")

SECRET_FILE = re.compile(r"(?i)(^|[\s/])(\.env(\.[\w\-]+)?|id_(rsa|dsa|ecdsa|ed25519)|[\w\-]*\.(pem|key|pfx|p12|jks|keystore)|\.npmrc|\.pypirc|"
                         r"\.netrc|\.git-credentials|credentials(\.json)?|\.aws|\.ssh|\.docker/config\.json|kubeconfig|\.kube)(\s|/|$)")
UNVERIFIED = re.compile(r"(?i)--allow-unauthenticated|--allow-insecure-repositories|--no-check-certificate|--nogpgcheck|gpgcheck\s*=\s*0|"
                        r"\bcurl\b[^\n|;&]*\s(-k|--insecure)\b|--trusted-host\b|strict-ssl\s+false|GIT_SSL_NO_VERIFY|"
                        r"NODE_TLS_REJECT_UNAUTHORIZED\s*=?\s*0|PYTHONHTTPSVERIFY\s*=?\s*0|--disable-pip-version-check.*--trusted-host")
ADMIN_TOOLS = re.compile(r"(?i)\b(openssh-server|sshd|telnetd?|xinetd|sudo|netcat|ncat|nmap|tcpdump)\b")
INSTALL = re.compile(r"(?i)\b(apt-get|apt|apk|yum|dnf|microdnf|zypper)\b[^\n]*\b(install|add)\b")
SETUID = re.compile(r"(?i)\bchmod\s+(-\w+\s+)*([ugoa]*\+[rwx]*s|[2467][0-7]{3})\b")
UPDATE_ONLY = re.compile(r"(?i)^(apt-get|apt|yum|dnf|apk|zypper)\s+(-\S+\s+)*(update|upgrade|makecache|refresh)(\s+-\S+)*\s*$")
REMOTE = re.compile(r"(?i)^(https?|ftp)://")
HOST_PATHS = ("/", "/etc", "/proc", "/sys", "/boot", "/root", "/var/run", "/run", "/dev", "/usr", "/lib", "/home", "/var/lib/docker")
POWER_CAPS = {"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH", "SYS_RAWIO"}


def is_dockerfile(path: str) -> bool:
    return bool(DOCKERFILE.search(path))


def is_compose(path: str, text: str) -> bool:
    """A Compose file by its name, or a YAML file whose top level has services: holding an image: or build:."""
    if COMPOSE_NAME.search(path):
        return True
    return bool(re.search(r"(?i)\.ya?ml$", path) and re.search(r"(?m)^services:\s*$", text)
                and re.search(r"(?m)^\s{2,}(image|build):", text) and not re.search(r"(?m)^(apiVersion|kind|openapi|swagger):", text))


# ---- Dockerfile -------------------------------------------------------------------------------------------------------------
def _instructions(text: str) -> list[tuple[int, str, str]]:
    """(line number, INSTRUCTION, arguments), with continued lines joined and comments dropped."""
    out, buf, start = [], "", 0
    for n, raw in enumerate(text.split("\n"), 1):
        line = raw.strip()
        if not buf and (not line or line.startswith("#")):
            continue
        if not buf:
            start = n
        if line.startswith("#"):
            continue                                    # a comment inside a continued instruction
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        buf += line
        word, _, rest = buf.partition(" ")
        out.append((start, word.upper(), rest.strip()))
        buf = ""
    return out


def _check_dockerfile(label: str, text: str, add, sid: str, jp: list) -> None:
    steps = _instructions(text)
    if not any(i == "FROM" for _, i, _ in steps):
        return
    stages, user, healthcheck, images = set(), None, False, []
    alone, add_remote, add_local, secret_copies, unverified, tools, setuid = [], [], [], [], [], [], []
    for n, inst, args in steps:
        if inst == "FROM":
            parts = [p for p in args.split() if not p.startswith("--")]
            image = parts[0] if parts else ""
            if len(parts) >= 3 and parts[1].lower() == "as":
                stages.add(parts[2].lower())
            user = None                                  # each stage starts again as root; only the last stage runs
            last = image.rsplit("/", 1)[-1]
            if image and image.lower() not in stages and image.lower() != "scratch" and "@sha256:" not in image and "$" not in image \
                    and (":" not in last or last.endswith(":latest")):
                images.append(f"{image[:60]} (line {n})")
        elif inst == "USER":
            user = args.split()[0] if args else None
        elif inst == "HEALTHCHECK":
            healthcheck = not args.upper().startswith("NONE")
        elif inst in ("ADD", "COPY"):
            sources = [p for p in args.replace("[", " ").replace("]", " ").replace('"', " ").replace(",", " ").split() if not p.startswith("--")][:-1]
            if inst == "ADD":
                if any(REMOTE.match(s) or s.startswith("git@") for s in sources):
                    add_remote.append(n)
                elif any(not re.search(r"(?i)\.(tar|tar\.gz|tgz|tar\.bz2|tar\.xz)$", s) for s in sources):
                    add_local.append(n)
            if any(SECRET_FILE.search(" " + s) for s in sources):
                secret_copies.append(n)
        elif inst == "RUN":
            for command in re.split(r"&&|;|\|\|", args):
                if UPDATE_ONLY.match(command.strip()) and not INSTALL.search(args):
                    alone.append(n)
                    break
            if UNVERIFIED.search(args):
                unverified.append(n)
            if INSTALL.search(args) and ADMIN_TOOLS.search(args):
                tools.append(f"{ADMIN_TOOLS.search(args).group(1)} installed (line {n})")
            if SETUID.search(args):
                setuid.append(n)
        elif inst == "EXPOSE" and re.search(r"(^|\s)(22|23)(/tcp)?(\s|$)", args):
            tools.append(f"port {re.search(r'(22|23)', args).group(1)} offered (line {n})")
        elif inst in ("ENV", "ARG") and UNVERIFIED.search(args):
            unverified.append(n)

    lines = lambda nums: f"line{'s' if len(nums) > 1 else ''} {', '.join(map(str, nums[:6]))}"
    if user is None or user.split(":")[0].lower() in ("root", "0"):
        add("Medium", "WEB-CTR-001", "Container runs as root",
            f"{label} {'sets no USER' if user is None else 'switches to USER ' + user} in the final stage, so the program runs as the administrator.",
            sid, [*jp, "root"])
    if images:
        add("Low", "WEB-CLOUD-006", "Container image has no fixed version",
            f"{label} builds on {_listed(images, 4)}. What is built can change without anyone deciding it.", sid, [*jp, "base-image"])
    if not healthcheck:
        add("Low", "WEB-CTR-002", "No health check", f"{label} has no HEALTHCHECK, so a container that stops working is not noticed or replaced.",
            sid, [*jp, "healthcheck"])
    if alone:
        add("Low", "WEB-CTR-003", "Package list updated in a separate step",
            f"{label} updates the package list on its own ({lines(alone)}). That step is cached, so later builds can install old, unpatched versions.",
            sid, [*jp, "update-alone"])
    if add_remote:
        add("Medium", "WEB-CTR-004", "ADD used instead of COPY",
            f"{label} downloads files with ADD ({lines(add_remote)}), with no check that they are the expected ones.", sid, [*jp, "add-remote"])
    elif add_local:
        add("Low", "WEB-CTR-004", "ADD used instead of COPY",
            f"{label} uses ADD ({lines(add_local)}), which also unpacks archives and fetches addresses. COPY does only what it says.", sid, [*jp, "add"])
    if secret_copies:
        add("High", "WEB-CTR-005", "Secret file copied into the image",
            f"{label} copies a key, credential or .env file into the image ({lines(secret_copies)}). Anyone who can pull the image can read it.",
            sid, [*jp, "secret-file"])
    if unverified:
        add("Medium", "WEB-CTR-006", "Packages or downloads not verified",
            f"{label} turns off signature or certificate checks ({lines(unverified)}), so a tampered package could be installed.", sid, [*jp, "unverified"])
    if tools or setuid:
        found = tools + ([f"setuid or setgid added ({lines(setuid)})"] if setuid else [])
        add("Medium", "WEB-CTR-007", "Remote-access or admin tools in the image",
            f"{label}: {_listed(found, 4)}. These give an attacker inside the container more ways in and more power.", sid, [*jp, "tools"])


# ---- Docker Compose ---------------------------------------------------------------------------------------------------------
class _NoAliases(yaml.SafeLoader):
    def compose_node(self, parent, index):
        if self.check_event(yaml.events.AliasEvent):
            raise yaml.YAMLError("YAML aliases are not read")
        return super().compose_node(parent, index)


def _dict(v) -> dict:
    return v if isinstance(v, dict) else {}


def _list(v) -> list:
    return v if isinstance(v, list) else []


def _volume_source(v) -> str:
    if isinstance(v, dict):
        return str(v.get("source", "")) if v.get("type", "bind") == "bind" else ""
    return str(v).split(":")[0] if ":" in str(v) else ""


def _published(port) -> tuple[str, int | None]:
    """(host address, container port) of one ports: entry; an empty address means every address of the host."""
    if isinstance(port, dict):
        target = port.get("target")
        return str(port.get("host_ip", "")), int(target) if str(target).isdigit() else None
    parts = str(port).split("/")[0].split(":")
    if len(parts) < 2:
        return "", None                                  # only a container port: Docker picks a random host port
    target = parts[-1].split("-")[0]
    return (parts[0] if len(parts) == 3 else ""), int(target) if target.isdigit() else None


def _check_compose(label: str, text: str, add, sid: str, jp: list) -> None:
    try:
        data = yaml.load(text.replace("***redacted***", "REDACTED"), Loader=_NoAliases)   # a hidden secret must not look like a YAML alias
    except (yaml.YAMLError, RecursionError, ValueError):
        add("Medium", "WEB-COV-001", "Part of the application was not scanned",
            f"{label} looks like a Docker Compose file but could not be read, so it was not checked.", sid, [*jp, "compose"])
        return
    services = _dict(_dict(data).get("services"))
    high, medium, host, exposed, root, loose, images = set(), set(), set(), set(), set(), set(), set()
    for name, svc in services.items():
        svc, who = _dict(svc), f"service '{str(name)[:40]}'"
        if svc.get("privileged") is True:
            high.add(f"{who} is privileged")
        if {str(c).upper() for c in _list(svc.get("cap_add"))} & POWER_CAPS:
            high.add(f"{who} adds powerful Linux capabilities")
        for key, what in (("network_mode", "network"), ("pid", "process list"), ("ipc", "shared memory"), ("userns_mode", "user IDs"), ("uts", "host name")):
            if str(svc.get(key, "")).lower() == "host":
                medium.add(f"{who} uses the host's {what}")
        if any(re.search(r"(?i)(seccomp|apparmor)[:=]unconfined", str(o)) for o in _list(svc.get("security_opt"))):
            medium.add(f"{who} turns off the default seccomp or AppArmor protection")
        if _list(svc.get("devices")):
            medium.add(f"{who} is given host devices")
        for v in _list(svc.get("volumes")):
            src = _volume_source(v).rstrip("/") or ("/" if _volume_source(v) == "/" else "")
            if "docker.sock" in src:
                host.add(f"{who} gets the Docker control socket, which gives control of the whole host")
            elif src in HOST_PATHS:
                host.add(f"{who} mounts the host's {src}")
        for p in _list(svc.get("ports")):
            address, target = _published(p)
            if target in RISKY_PORTS and address in ("", "0.0.0.0", "::", "[::]"):
                exposed.add(f"{who} publishes port {target} on every network address of the host")
        if str(svc.get("user", "")).split(":")[0].lower() in ("root", "0"):
            root.add(who)
        deploy = _dict(_dict(svc.get("deploy")).get("resources"))
        missing = []
        if not (svc.get("mem_limit") or _dict(deploy.get("limits")).get("memory")):
            missing.append("memory limit")
        if not (svc.get("cpus") or svc.get("cpu_quota") or _dict(deploy.get("limits")).get("cpus")):
            missing.append("CPU limit")
        if svc.get("read_only") is not True:
            missing.append("read-only file system")
        if not any("no-new-privileges" in str(o) for o in _list(svc.get("security_opt"))):
            missing.append("no-new-privileges")
        if missing:
            loose.add(f"{who} ({_listed(missing)})")
        image = str(svc.get("image", ""))
        last = image.rsplit("/", 1)[-1]
        if image and "@sha256:" not in image and "$" not in image and (":" not in last or last.endswith(":latest")):
            images.add(image[:80])
    if high:
        add("High", "WEB-CLOUD-005", "Container runs with too much power", f"{label}: {_listed(sorted(high), 6)}.", sid, [*jp, "compose-power-high"])
    if medium:
        add("Medium", "WEB-CLOUD-005", "Container runs with too much power", f"{label}: {_listed(sorted(medium), 6)}.", sid, [*jp, "compose-power"])
    if host:
        add("High", "WEB-CTR-008", "Host system given to a container", f"{label}: {_listed(sorted(host), 6)}.", sid, [*jp, "host"])
    if exposed:
        add("Medium", "WEB-CLOUD-001", "Network open to the whole internet",
            f"{label}: {_listed(sorted(exposed), 6)}. Bind it to 127.0.0.1 or leave it off the host.", sid, [*jp, "ports"])
    if root:
        add("Medium", "WEB-CTR-001", "Container runs as root", f"{label}: {_listed(sorted(root), 6)} set user: root.", sid, [*jp, "compose-root"])
    if loose:
        add("Low", "WEB-CTR-009", "Container limits and hardening not set", f"{label}: {_listed(sorted(loose), 6)}.", sid, [*jp, "hardening"])
    if images:
        add("Low", "WEB-CLOUD-006", "Container image has no fixed version",
            f"{label} uses {_listed(sorted(images), 6)}. What runs can change without anyone deciding it.", sid, [*jp, "compose-image"])


def check(label: str, path: str, text: str, add, sid: str, jp: list) -> None:
    if is_dockerfile(path):
        _check_dockerfile(label, text, add, sid, jp)
    else:
        _check_compose(label, text, add, sid, jp)


FIXES = {
    "WEB-CTR-001": ["Create a user in the image (RUN adduser -D app) and add USER app before the program starts.",
                    "In Compose, remove user: root, or set a numeric non-root user."],
    "WEB-CTR-002": ["Add a HEALTHCHECK that calls a light endpoint, for example HEALTHCHECK CMD wget -qO- http://localhost:8080/health || exit 1."],
    "WEB-CTR-003": ["Update and install in the same RUN step: RUN apt-get update && apt-get install -y <packages> && rm -rf /var/lib/apt/lists/*."],
    "WEB-CTR-004": ["Use COPY for files from the project. To download, use RUN curl with a checksum check, or ADD --checksum=sha256:..."],
    "WEB-CTR-005": ["Remove the file from the image and add it to .dockerignore.",
                    "Pass secrets at run time (Docker or Kubernetes secrets), or use RUN --mount=type=secret during the build. Change the exposed secret."],
    "WEB-CTR-006": ["Remove the option that turns checks off, and fix the certificate or key problem it was hiding."],
    "WEB-CTR-007": ["Do not install SSH, sudo or network tools in a production image; use docker exec or kubectl exec to get in.",
                    "Remove setuid bits: RUN find / -perm /6000 -type f -exec chmod a-s {} + || true"],
    "WEB-CTR-008": ["Do not mount the Docker socket or system folders. Give the container only the folder it needs, read-only if possible."],
    "WEB-CTR-009": ["Set mem_limit and cpus (or deploy.resources.limits), read_only: true with a tmpfs for scratch space, and "
                    "security_opt: [\"no-new-privileges:true\"]."],
}
EXAMPLES = {
    "WEB-CTR-001": {"before": "FROM node:20-alpine\nCOPY . /app\nCMD [\"node\", \"/app/server.js\"]",
                    "after": "FROM node:20-alpine\nRUN adduser -D app\nCOPY --chown=app . /app\nUSER app\nCMD [\"node\", \"/app/server.js\"]"},
    "WEB-CTR-003": {"before": "RUN apt-get update\nRUN apt-get install -y curl",
                    "after": "RUN apt-get update && apt-get install -y --no-install-recommends curl && rm -rf /var/lib/apt/lists/*"},
    "WEB-CTR-008": {"before": "volumes:\n  - /var/run/docker.sock:/var/run/docker.sock", "after": "volumes:\n  - ./data:/app/data:ro"},
}
ALTERNATIVES = {
    "WEB-CTR-001": ("Use a distroless or rootless image", "Start from an image that already runs as a non-root user."),
    "WEB-CTR-002": ("Let the orchestrator check", "Use Kubernetes liveness and readiness probes, or the platform's health check."),
    "WEB-CTR-003": ("Use a minimal base image", "Start from a slim or distroless image that needs few or no packages."),
    "WEB-CTR-004": ("Fetch in a build stage", "Download and verify in an earlier stage, then COPY the result."),
    "WEB-CTR-005": ("Build secrets", "Use BuildKit secret mounts so the secret is never written into a layer."),
    "WEB-CTR-006": ("Private mirror", "Install from an internal package mirror with a trusted certificate."),
    "WEB-CTR-007": ("Debug image", "Keep tools in a separate debug image used only when needed."),
    "WEB-CTR-008": ("Rootless Docker or an API proxy", "Run Docker rootless, or give the container a proxy that allows only the calls it needs."),
    "WEB-CTR-009": ("Policy defaults", "Set limits and hardening as defaults in the platform, so every container gets them."),
}
