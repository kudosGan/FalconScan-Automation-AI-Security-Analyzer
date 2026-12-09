"""Checks of cloud setup files: Terraform (.tf), Bicep (.bicep) and Kubernetes YAML found in the uploaded code.

Only settings written plainly in a file are judged. Values that come from variables, modules or templates are not followed,
and a setting that is left out is not reported. Nothing is run, no cloud account is contacted and nothing is sent.
"""
import re

import yaml

import apispec
from modeldriven import _lines, _listed

INFRA_FILE = re.compile(r"(?i)\.(tf|tfvars|bicep|bicepparam)$")
STATE_FILE = re.compile(r"(?i)\.tfstate(\.backup)?$")
YAML_FILE = re.compile(r"(?i)\.ya?ml$")
HIDDEN = "***redacted***"
SECRET_WORD = r"(?:password|passwd|secret|api_?key|access_?key|private_?key|token|connection_?string)"
# A quoted value given to a secret-looking name. References such as var.password are not quoted, so they are left alone.
INFRA_SECRET = re.compile(rf"""(?im)\b(?P<name>[\w\-]*{SECRET_WORD}[\w\-]*)["']?\s*[:=]\s*(?P<q>["'])(?P<v>(?:(?!(?P=q))[^\n$]){{6,300}})(?P=q)""")
NOT_A_SECRET = re.compile(r"(?i)(name|_?id|arn|path|url|uri|version|ttl|type|length|expiry|enabled|policy)$")
ENV_SECRET = re.compile(rf"""(?im)^\s*-?\s*name:\s*["']?[\w.\-]*{SECRET_WORD}[\w.\-]*["']?\s*\r?\n\s*value:\s*["']?([^"'\s#$][^"'\r\n#]{{3,300}}?)["']?\s*$""")
RISKY_PORTS = (22, 23, 445, 1433, 1521, 2375, 3306, 3389, 5432, 5984, 6379, 9200, 11211, 27017)
ANYWHERE = re.compile(r"""["'](?:0\.0\.0\.0/0|::/0)["']|\b(?:source_address_prefix|sourceAddressPrefix)(?:es)?\s*[:=]\s*\[?\s*["'](?:\*|Internet|Any)["']""")
EVERYONE_OWNS = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"          # the built-in Azure "Owner" role

# (pattern, rule, severity, key, what the file does)
SETTINGS = (
    (r"""\bacl\s*=\s*["']public-read(?:-write)?["']""", "002", "High", "public", "makes a storage bucket readable by anyone"),
    (r"\b(?:block_public_acls|block_public_policy|ignore_public_acls|restrict_public_buckets)\s*=\s*false\b", "002", "Medium", "block-off",
     "turns off a block on public access to storage"),
    (r"\b(?:allow_nested_items_to_be_public|allow_blob_public_access)\s*=\s*true\b|\ballowBlobPublicAccess\s*:\s*true\b", "002", "Medium", "blob",
     "allows storage to be opened to the public"),
    (r"""\bcontainer_access_type\s*=\s*["'](?:blob|container)["']|\bpublicAccess\s*:\s*['"](?:Blob|Container)['"]""", "002", "High", "container",
     "makes stored files readable by anyone"),
    (r"\bpublicly_accessible\s*=\s*true\b", "002", "High", "database", "gives a database a public address"),
    (r"""["'](?:allUsers|allAuthenticatedUsers)["']""", "002", "High", "all-users", "grants access to everyone on the internet"),
    (r"\b(?:https_traffic_only_enabled|enable_https_traffic_only|https_only|ssl_enforcement_enabled)\s*=\s*false\b|\b(?:supportsHttpsTrafficOnly|httpsOnly)\s*:\s*false\b",
     "003", "Medium", "https", "allows connections without encryption"),
    (r"""\b(?:min_tls_version|minimum_tls_version|minimumTlsVersion|minTlsVersion|minimalTlsVersion)\s*[:=]\s*["'](?:TLS_?1[._][01]|1\.[01])["']""", "003", "Medium", "old-tls",
     "accepts an outdated version of TLS"),
    (r"\b(?:storage_encrypted|encrypted|encryption_at_rest_enabled)\s*=\s*false\b", "003", "Medium", "at-rest", "turns off encryption of stored data"),
    (r"""\brole_definition_name\s*=\s*["']Owner["']|""" + EVERYONE_OWNS, "004", "Medium", "owner", "gives the Owner role, which can change everything"),
    # A principal of "*" lets anyone in, unless a condition on the same policy narrows it. Not every public site bucket is a mistake.
    (r"""\bidentifiers\s*=\s*\[\s*["']\*["']|["']?\bPrincipal["']?\s*[:=]\s*(?:\{\s*["']?AWS["']?\s*[:=]\s*)?\[?\s*["']\*["']""", "002", "Medium", "principal",
     "lets any user or account in as the principal (check for a condition that limits it)"),
    # Lists of allowed addresses that include every address. source_ranges of a firewall are judged separately, with their ports.
    (r"""\b(?:public_access_cidrs|authorized_ip_ranges|api_server_authorized_ip_ranges|security_ips|ip_whitelist|allowed_ips?|ip_range_filter)\s*=\s*\[[^\]]*["']0\.0\.0\.0(?:/0)?["']"""
     r"""|\bmaster_authorized_networks_config\s*\{[^{}]*\{[^{}]*\bcidr_block\s*=\s*["']0\.0\.0\.0/0["']""",
     "001", "High", "allow-all", "allows every internet address to reach a service that should be limited"),
)


def is_manifest(path: str, text: str) -> bool:
    return bool(YAML_FILE.search(path) and re.search(r"(?m)^apiVersion:", text) and re.search(r"(?m)^kind:", text))


def handles(path: str, text: str) -> bool:
    return bool(INFRA_FILE.search(path)) or is_manifest(path, text)


def secrets(path: str, text: str) -> list[str]:
    """Literal credentials, so that they can be hidden before the file is saved."""
    if INFRA_FILE.search(path):
        return [m.group("v") for m in INFRA_SECRET.finditer(text)
                if not NOT_A_SECRET.search(m.group("name")) and not re.match(r"(?i)(changeme|your[-_ ]|x{3,}|example|placeholder|<|\*)", m.group("v"))]
    if is_manifest(path, text):
        return [m.group(1) for m in ENV_SECRET.finditer(text) if not re.match(r"(?i)(changeme|your[-_ ]|x{3,}|example|placeholder|<|\*)", m.group(1))]
    return []


def hide_manifest_secrets(path: str, text: str) -> tuple[str, list[int]]:
    """Every value inside a Kubernetes Secret (data and stringData) is hidden, whatever it is called."""
    if not is_manifest(path, text):
        return text, []
    out, hidden, before = [], [], 0                      # before: lines that come ahead of the current document
    for document in re.split(r"(?m)^(---.*)$", text):
        if not re.search(r"""(?m)^kind:\s*["']?Secret["']?\s*(#.*)?$""", document):
            out.append(document)
            before += document.count("\n")
            continue
        inside, key_indent, lines = False, None, document.split("\n")
        for i, line in enumerate(lines):
            indent = len(line) - len(line.lstrip(" "))
            head = re.match(r"^(data|stringData):\s*(.*)$", line)
            if head:
                inside, key_indent = True, None
                if head.group(2).strip() and not head.group(2).lstrip().startswith("#"):
                    lines[i] = f"{head.group(1)}: {HIDDEN}"
                    hidden.append(before + i + 1)
            elif inside and line.strip() and indent == 0:
                inside = False
            elif inside and line.strip() and not line.lstrip().startswith("#"):
                key_indent = indent if key_indent is None else key_indent
                entry = re.match(r"^(\s*[^:\s][^:]*:)\s*(.*)$", line)
                if indent == key_indent and entry:
                    if entry.group(2).strip() not in ("", "|", ">", "|-", ">-", "|+", ">+"):
                        lines[i] = f"{entry.group(1)} {HIDDEN}"
                        hidden.append(before + i + 1)
                else:                                            # a continuation of a long value
                    lines[i] = " " * indent + HIDDEN
                    hidden.append(before + i + 1)
        out.append("\n".join(lines))
        before += document.count("\n")
    return "".join(out), sorted(set(hidden))


# ---- Terraform and Bicep ----------------------------------------------------------------------------------------------------
def _without_comments(text: str) -> str:
    """Blanks comments and keeps every line in place."""
    return re.sub(r""""(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|/\*.*?\*/|(?://|\#)[^\n]*""",
                  lambda m: m.group(0) if m.group(0)[0] in "\"'" else "\n" * m.group(0).count("\n"), text, flags=re.S)


def _blocks(text: str):
    """(text before the brace, the block's own settings without nested blocks, where it starts, all it holds) for every { } block."""
    stack, quote, i = [], "", 0
    while i < len(text):
        c = text[i]
        if quote:
            if c == "\\":
                i += 1
            elif c in (quote, "\n"):
                quote = ""
        elif c in "\"'":
            quote = c
        elif c == "{":
            stack.append([text[text.rfind("\n", 0, i) + 1:i].strip(), i, []])
        elif c == "}" and stack:
            header, start, children = stack.pop()
            own, at = [], start + 1
            for a, b in children:
                own.append(text[at:a])
                at = b + 1
            own.append(text[at:i])
            if stack:
                stack[-1][2].append((start, i))
            yield header, "".join(own), start, text[start + 1:i]
        i += 1


def _ports(own: str) -> list[tuple[int, int]] | None:
    """The port ranges a rule opens; None when they cannot be told from the file."""
    if re.search(r"""\bprotocol\s*=\s*["'](?:-1|all)["']|\b(?:destination_port_range|destinationPortRange)\s*[:=]\s*["']\*["']""", own):
        return [(0, 65535)]
    low, high = re.search(r"\bfrom_port\s*=\s*(\d+)", own), re.search(r"\bto_port\s*=\s*(\d+)", own)
    if low and high:
        return [(int(low.group(1)), int(high.group(1)))]
    values = []
    for m in re.finditer(r"""\b(?:destination_port_range|destinationPortRange|destination_port_ranges|destinationPortRanges|ports)\s*[:=]\s*(\[[^\]]*\]|["'][^"']*["'])""", own):
        values += re.findall(r"(\d+)(?:\s*-\s*(\d+))?", m.group(1))
    return [(int(a), int(b or a)) for a, b in values] or None


def _check_infra(label: str, text: str, add, sid: str, jp: list) -> None:
    code = _without_comments(text)
    open_high, open_medium, firewall, role_all, service_all = [], [], [], [], []
    for header, own, start, everything_inside in _blocks(code):
        if re.search(r"\begress\b", header) or re.search(r"""\b(?:type|direction)\s*[:=]\s*["'](?:egress|Outbound|EGRESS)["']""", own) \
                or re.search(r"""\baccess\s*[:=]\s*["']Deny["']""", own):
            continue
        google = "google_compute_firewall" in header
        if google and re.search(r"\bdeny\s*\{", everything_inside):
            continue
        if ANYWHERE.search(own):
            inbound = (re.search(r"\bingress\b|aws_vpc_security_group_ingress_rule|google_compute_firewall", header)
                       or re.search(r"""\b(?:type|direction)\s*[:=]\s*["'](?:ingress|Inbound|INGRESS)["']""", own))
            if inbound:
                ports = _ports(everything_inside if google else own)          # Google puts ports in a nested allow block
                if ports is None:
                    open_medium.append(start)
                elif any(a <= p <= b for a, b in ports for p in RISKY_PORTS):
                    open_high.append(start)
                elif any((a, b) not in ((80, 80), (443, 443)) for a, b in ports):
                    open_medium.append(start)
        if re.search(r"azurerm_role_definition|Microsoft\.Authorization/roleDefinitions", header) and re.search(r"""\bactions\s*[=:]\s*\[\s*["']\*["']""", everything_inside):
            role_all.append(start)
        for statement in re.finditer(r"""(?is)["']?\bactions?["']?\s*[:=]\s*(\[[^\]]*\]|["'][^"']*["'])""", own):
            if re.search(r"""["'][\w\-]+:\*["']""", statement.group(1)) and re.search(r"""["']?\bresources?["']?\s*[:=]\s*\[?\s*["']\*["']""", own, re.I):
                service_all.append(start)
        if re.search(r"""\b(?:start_ip_address|startIpAddress)\s*[:=]\s*["']0\.0\.0\.0["']""", own) and \
                re.search(r"""\b(?:end_ip_address|endIpAddress)\s*[:=]\s*["']255\.255\.255\.255["']""", own):
            firewall.append(start)
    if open_high:
        add("High", "WEB-CLOUD-001", "Network open to the whole internet",
            f"{label} lets anyone reach a management or database port, or every port ({_lines(code, open_high)}).", sid, [*jp, "open-risky"])
    if open_medium:
        add("Medium", "WEB-CLOUD-001", "Network open to the whole internet",
            f"{label} lets anyone on the internet connect ({_lines(code, open_medium)}). Confirm the port is meant to be public.", sid, [*jp, "open"])
    if firewall:
        add("High", "WEB-CLOUD-002", "Storage or database open to the public",
            f"{label} has a firewall rule that allows every internet address ({_lines(code, firewall)}).", sid, [*jp, "firewall"])
    if role_all:
        add("High", "WEB-CLOUD-004", "Permission to do everything", f"{label} defines a role that allows every action ({_lines(code, role_all)}).", sid, [*jp, "role-all"])
    if service_all:
        add("Medium", "WEB-CLOUD-004", "Permission to do everything",
            f"{label} allows every action of a whole service on every resource ({_lines(code, service_all)}). Name the actions and resources that are needed.", sid, [*jp, "service-all"])
    titles = {"001": "Network open to the whole internet", "002": "Storage or database open to the public", "003": "Encryption turned off or outdated", "004": "Permission to do everything"}
    for pattern, rule, severity, key, why in SETTINGS:
        hits = [m.start() for m in re.finditer(pattern, code)]
        if hits:
            add(severity, f"WEB-CLOUD-{rule}", titles[rule], f"{label} {why} ({_lines(code, hits)}).", sid, [*jp, key])
    everything = [m.start() for m in re.finditer(r"""["']?Action["']?\s*[:=]\s*\[?\s*["']\*["']|\bactions\s*=\s*\[\s*["']\*["']""", code)]
    if everything and re.search(r"""["']?Resource["']?\s*[:=]\s*\[?\s*["']\*["']|\bresources\s*=\s*\[\s*["']\*["']""", code):
        add("High", "WEB-CLOUD-004", "Permission to do everything", f"{label} allows every action on every resource ({_lines(code, everything)}).", sid, [*jp, "wildcard"])


# ---- Kubernetes -------------------------------------------------------------------------------------------------------------
def _dicts(value, depth: int = 0):
    if depth > 30:
        return
    if isinstance(value, dict):
        yield value
        for v in value.values():
            yield from _dicts(v, depth + 1)
    elif isinstance(value, list):
        for v in value:
            yield from _dicts(v, depth + 1)


def _list(value) -> list:
    return value if isinstance(value, list) else []


def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _read_manifest(text: str):
    """The YAML documents of a Kubernetes file, or None when it cannot be read."""
    try:
        return list(yaml.load_all(text.replace(HIDDEN, "REDACTED"), Loader=apispec._NoAliases))
    except (ValueError, yaml.YAMLError, RecursionError, TypeError, KeyError, OverflowError):
        return None


def is_template(path: str, text: str) -> bool:
    """A Helm-style template: it looks like a Kubernetes file, holds {{ }} and is not YAML until filled in."""
    return is_manifest(path, text) and "{{" in text and _read_manifest(text) is None


def _check_manifest(label: str, text: str, add, sid: str, jp: list) -> None:
    documents = _read_manifest(text)
    if documents is None:
        if "{{" in text:
            return                                      # reported once for the whole project, in webscan
        add("Medium", "WEB-COV-001", "Part of the application was not scanned",
            f"{label} looks like a Kubernetes file but could not be read (templates such as Helm's are not filled in), so it was not checked.", sid, [*jp, "k8s"])
        return
    high, medium, rights, images = set(), set(), set(), set()
    for doc in map(_dict, documents):
        kind = str(doc.get("kind", ""))
        name = f"{kind} '{str(_dict(doc.get('metadata')).get('name', '?'))[:50]}'"
        if kind in ("Role", "ClusterRole"):
            for rule in map(_dict, _list(doc.get("rules"))):
                if "*" in _list(rule.get("verbs")) and "*" in _list(rule.get("resources")):
                    rights.add(f"{name} allows every action on every resource")
        if kind in ("RoleBinding", "ClusterRoleBinding") and _dict(doc.get("roleRef")).get("name") == "cluster-admin":
            rights.add(f"{name} gives the cluster-admin role")
        for part in _dicts(doc):
            for key in ("hostNetwork", "hostPID", "hostIPC"):
                if part.get(key) is True:
                    medium.add(f"{name} uses the host's {key[4:]}")
            if any(isinstance(_dict(v).get("hostPath"), dict) for v in _list(part.get("volumes"))):
                medium.add(f"{name} mounts folders of the host")
            for container in map(_dict, _list(part.get("containers")) + _list(part.get("initContainers"))):
                who = f"{name} container '{str(container.get('name', '?'))[:40]}'"
                context = {**_dict(part.get("securityContext")), **_dict(container.get("securityContext"))}
                if context.get("privileged") is True:
                    high.add(f"{who} is privileged")
                added = {str(c).upper() for c in _list(_dict(context.get("capabilities")).get("add"))}
                if added & {"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE"}:
                    high.add(f"{who} adds powerful Linux capabilities")
                if context.get("allowPrivilegeEscalation") is True:
                    medium.add(f"{who} may gain more rights while running")
                if context.get("runAsUser") == 0 or context.get("runAsNonRoot") is False:
                    medium.add(f"{who} runs as the administrator (root)")
                image = str(container.get("image", ""))
                last = image.rsplit("/", 1)[-1]
                if image and "@sha256:" not in image and not re.search(r"[{$]", image) and (":" not in last or last.endswith(":latest")):
                    images.add(image[:80])
    if high:
        add("High", "WEB-CLOUD-005", "Container runs with too much power", f"{label}: {_listed(sorted(high), 6)}.", sid, [*jp, "power-high"])
    if medium:
        add("Medium", "WEB-CLOUD-005", "Container runs with too much power", f"{label}: {_listed(sorted(medium), 6)}.", sid, [*jp, "power"])
    if rights:
        add("High", "WEB-CLOUD-004", "Permission to do everything", f"{label}: {_listed(sorted(rights), 6)}.", sid, [*jp, "rbac"])
    if images:
        add("Low", "WEB-CLOUD-006", "Container image has no fixed version",
            f"{label} uses {_listed(sorted(images), 6)}. What runs can change without anyone deciding it.", sid, [*jp, "image"])


def check(label: str, path: str, text: str, add, sid: str, jp: list) -> None:
    if INFRA_FILE.search(path):
        _check_infra(label, text, add, sid, jp)
    else:
        _check_manifest(label, text, add, sid, jp)


def state_file(label: str, add, sid: str, jp: list) -> None:
    add("High", "WEB-CLOUD-007", "Terraform state file included",
        f"{label} is a Terraform state file. It often holds passwords and keys in readable form. Its contents were not read or saved.", sid, jp)


FIXES = {
    "WEB-CLOUD-001": ["Allow only the addresses that need to connect, such as your office or VPN range.", "Reach management ports through a bastion or VPN instead of the internet."],
    "WEB-CLOUD-002": ["Turn public access off, and give access to named people and services only.", "Check what was already exposed, using the access logs."],
    "WEB-CLOUD-003": ["Turn encryption on, require HTTPS and accept TLS 1.2 or newer."],
    "WEB-CLOUD-004": ["List only the actions and resources that are really needed.", "Prefer a narrow built-in role over Owner or cluster-admin."],
    "WEB-CLOUD-005": ["Run as a normal user, not privileged, with privilege escalation off and all capabilities dropped.", "Do not share the host's network, processes or folders."],
    "WEB-CLOUD-006": ["Name an exact version, ideally with the image's sha256 digest."],
    "WEB-CLOUD-007": ["Remove the state file from the code and its history, and keep state in protected remote storage.", "Change every secret the file held."],
}
EXAMPLES = {
    "WEB-CLOUD-001": {"before": 'cidr_blocks = ["0.0.0.0/0"]', "after": 'cidr_blocks = ["203.0.113.0/24"]   # your own range'},
    "WEB-CLOUD-005": {"before": "securityContext:\n  privileged: true", "after": "securityContext:\n  runAsNonRoot: true\n  allowPrivilegeEscalation: false\n  capabilities: { drop: [ALL] }"},
}
ALTERNATIVES = {
    "WEB-CLOUD-001": ("Use private networking", "Keep the resource off the internet and connect through a private endpoint."),
    "WEB-CLOUD-002": ("Share a time-limited link", "Keep storage private and hand out signed links that expire."),
    "WEB-CLOUD-003": ("Enforce by policy", "Use a cloud policy that refuses unencrypted resources."),
    "WEB-CLOUD-004": ("Grant access for a short time", "Give powerful rights only when needed, with approval and an end time."),
    "WEB-CLOUD-005": ("Enforce Pod Security Standards", "Let the cluster refuse pods that ask for these rights."),
    "WEB-CLOUD-006": ("Update through a pipeline", "Let an automated pull request raise the version, so each change is reviewed."),
    "WEB-CLOUD-007": ("Use a remote backend", "Store state in a locked, encrypted backend and add *.tfstate to .gitignore."),
}
