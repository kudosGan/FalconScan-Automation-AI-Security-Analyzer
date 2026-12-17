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
NOT_A_SECRET = re.compile(r"(?i)(name|_?id|arn|path|url|uri|version|ttl|type|length|expiry|enabled|policy|http_tokens|tokens_required)$")
ENV_SECRET = re.compile(rf"""(?im)^\s*-?\s*name:\s*["']?[\w.\-]*{SECRET_WORD}[\w.\-]*["']?\s*\r?\n\s*value:\s*["']?([^"'\s#$][^"'\r\n#]{{3,300}}?)["']?\s*(?:#.*)?$""")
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
    (r"""\bdefault_action\s*=\s*["']Allow["']|\bdefaultAction\s*:\s*['"]Allow['"]""", "001", "Medium", "default-allow",
     "lets every network reach the storage or vault unless a rule says otherwise (default action Allow)"),
    (r"\btransparent_data_encryption_enabled\s*=\s*false\b|\baws_ebs_encryption_by_default\b[^{]*\{[^}]*\benabled\s*=\s*false\b",
     "003", "Medium", "tde-off", "turns off encryption of stored data"),
    (r"""\bftps_state\s*=\s*["']AllAllowed["']|\bftpsState\s*:\s*['"]AllAllowed['"]""", "015", "Medium", "ftp", "allows plain FTP, which sends passwords unencrypted"),
    (r"\bremote_debugging_enabled\s*=\s*true\b|\bremoteDebuggingEnabled\s*:\s*true\b", "015", "Medium", "debug", "leaves remote debugging on"),
    (r"\bauto_minor_version_upgrade\s*=\s*false\b|\bautoMinorVersionUpgrade\s*:\s*false\b|\benable_automatic_updates\s*=\s*false\b"
     r"""|\bautomatic_updates_enabled\s*=\s*false\b|\bpatch_mode\s*=\s*["']Manual["']|\benableAutomaticUpdates\s*:\s*false\b""",
     "011", "Medium", "updates-off", "turns off automatic security updates"),
    (r"\bshared_access_key_enabled\s*=\s*true\b|\ballowSharedKeyAccess\s*:\s*true\b|\blocal_authentication_(?:enabled\s*=\s*true|disabled\s*=\s*false)\b"
     r"|\badmin_enabled\s*=\s*true\b|\badminUserEnabled\s*:\s*true\b",
     "008", "Medium", "shared-keys", "allows sign-in with shared keys or a built-in admin account instead of named identities"),
    (r"\b(?:deletion_protection|deletion_protection_enabled)\s*=\s*false\b|\bbackup_retention_period\s*=\s*0\b|\bskip_final_snapshot\s*=\s*true\b"
     r"|\bpurge_protection_enabled\s*=\s*false\b|\benablePurgeProtection\s*:\s*false\b",
     "010", "Low", "protection-off", "turns off deletion protection or backups"),
    (r"""\btier\s*=\s*["']Free["']|\bpricingTier\s*:\s*['"]Free['"]""", "012", "Low", "defender-free",
     "leaves Microsoft Defender for Cloud on the free tier, so threats to this resource type are not detected"),
)

# Resources and the settings they must have, per CIS AWS and Azure Foundations (Terraform). (resource type, test, rule, severity, what is missing)
def _has(pattern: str):
    return lambda inside: re.search(pattern, inside) is not None


REQUIRED = (
    ("aws_cloudtrail", _has(r"\bis_multi_region_trail\s*=\s*true\b"), "012", "Medium", "does not record every region"),
    ("aws_cloudtrail", _has(r"\benable_log_file_validation\s*=\s*true\b"), "012", "Medium", "does not sign its log files, so changes to them go unnoticed"),
    ("aws_cloudtrail", _has(r"\bkms_key_id\s*="), "012", "Low", "does not encrypt its logs with a customer key"),
    ("aws_cloudtrail", lambda t: not re.search(r"\benable_logging\s*=\s*false\b", t), "012", "High", "has logging turned off"),
    ("aws_kms_key", _has(r"\benable_key_rotation\s*=\s*true\b"), "013", "Medium", "is not rotated every year"),
    ("azurerm_key_vault_key", _has(r"\b(expiration_date|rotation_policy)\b"), "013", "Low", "has no expiry date or rotation policy"),
    ("azurerm_key_vault_secret", _has(r"\bexpiration_date\b"), "013", "Low", "has no expiry date"),
    ("azurerm_key_vault", _has(r"\bpurge_protection_enabled\s*=\s*true\b"), "010", "Low", "can be erased for good before its retention ends (no purge protection)"),
    ("aws_instance", _has(r"""\bhttp_tokens\s*=\s*["']required["']"""), "014", "Medium", "allows instance metadata version 1"),
    ("aws_launch_template", _has(r"""\bhttp_tokens\s*=\s*["']required["']"""), "014", "Medium", "allows instance metadata version 1"),
    ("aws_iam_access_key", lambda t: False, "009", "Medium", "creates a long-lived access key"),
)
BICEP_REQUIRED = (
    ("Microsoft.KeyVault/vaults", _has(r"\benablePurgeProtection\s*:\s*true\b"), "010", "Low", "can be erased for good before its retention ends (no purge protection)"),
    ("Microsoft.Compute/virtualMachines", lambda t: not re.search(r"\benableAutomaticUpdates\s*:\s*false\b", t), "011", "Medium", "has automatic updates turned off"),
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
    missing: dict[tuple[str, str], list] = {}
    for header, own, start, everything_inside in _blocks(code):
        tf = re.match(r"""\s*resource\s+["']([\w\-]+)["']\s+["']([\w\-]+)["']""", header)
        bicep = re.match(r"""\s*resource\s+(\w+)\s+'([\w.\-/]+)@""", header)
        if tf:
            kind, who, checks = tf.group(1), f"{tf.group(1)}.{tf.group(2)}", REQUIRED
        elif bicep:
            kind, who, checks = bicep.group(2), f"{bicep.group(1)} ({bicep.group(2)})", BICEP_REQUIRED
        else:
            continue
        for rtype, ok, rule, severity, why in checks:
            if rtype == kind and not ok(everything_inside):
                missing.setdefault((rule, severity), []).append(f"{who} {why} (line {code.count(chr(10), 0, start) + 1})")
        if kind == "aws_iam_account_password_policy":
            length = re.search(r"\bminimum_password_length\s*=\s*(\d+)", everything_inside)
            reuse = re.search(r"\bpassword_reuse_prevention\s*=\s*(\d+)", everything_inside)
            weak = ([f"minimum length {length.group(1) if length else 'not set'} (CIS asks for 14)"] if not length or int(length.group(1)) < 14 else []) + \
                   ([f"reuse prevention {reuse.group(1) if reuse else 'not set'} (CIS asks for 24)"] if not reuse or int(reuse.group(1)) < 24 else [])
            if weak:
                missing.setdefault(("008", "Medium"), []).append(f"{who}: {_listed(weak)}")
    # Resources that need a companion resource somewhere in the same file
    companions = (
        (r"""resource\s+["']aws_vpc["']""", r"""resource\s+["']aws_flow_log["']""", "012", "Low", "a VPC without flow logs, so network traffic is not recorded"),
        (r"""resource\s+["']aws_s3_bucket["']""", r"aws:SecureTransport", "003", "Low",
         "S3 buckets with no policy that refuses plain HTTP (aws:SecureTransport)"),
        (r"""resource\s+["']aws_s3_bucket["']""", r"""resource\s+["']aws_s3_bucket_versioning["']|\bversioning\s*\{[^}]*\benabled\s*=\s*true""", "010", "Low",
         "S3 buckets with no versioning, so deleted or overwritten files cannot be recovered"),
        (r"""resource\s+["']azurerm_(mssql|sql)_server["']""", r"extended_auditing_policy", "012", "Low", "a SQL server without auditing"),
        (r"""resource\s+["']azurerm_network_security_group["']""", r"""resource\s+["']azurerm_network_watcher_flow_log["']""", "012", "Low",
         "network security groups without flow logs"),
    )
    for has, needs, rule, severity, why in companions:
        if re.search(has, code) and not re.search(needs, code):
            missing.setdefault((rule, severity), []).append(why)
    titles = {"001": "Network open to the whole internet", "002": "Storage or database open to the public", "003": "Encryption turned off or outdated",
              "004": "Permission to do everything", "008": "Weak password or key-based access", "009": "Long-lived access key created in code",
              "010": "Backups or deletion protection not set", "011": "Automatic security updates turned off", "012": "Audit logging off or incomplete",
              "013": "Encryption key not rotated or expiring", "014": "Instance metadata version 1 allowed", "015": "Remote debugging or plain FTP turned on"}
    for (rule, severity), found in sorted(missing.items()):
        add(severity, f"WEB-CLOUD-{rule}", titles[rule], f"{label}: {_listed(found, 6)}.", sid, [*jp, f"cis-{rule}-{severity.lower()}"])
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


WORKLOADS = {"Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "ReplicationController", "Job", "CronJob"}
# API versions that Kubernetes has removed (or deprecated for removal): a file that still uses them was written for an old cluster.
OLD_APIS = {"extensions/v1beta1", "apps/v1beta1", "apps/v1beta2", "policy/v1beta1", "batch/v1beta1", "batch/v2alpha1",
            "networking.k8s.io/v1beta1", "rbac.authorization.k8s.io/v1beta1", "rbac.authorization.k8s.io/v1alpha1",
            "admissionregistration.k8s.io/v1beta1", "apiextensions.k8s.io/v1beta1", "storage.k8s.io/v1beta1", "autoscaling/v2beta1",
            "autoscaling/v2beta2", "flowcontrol.apiserver.k8s.io/v1beta1", "flowcontrol.apiserver.k8s.io/v1beta2",
            "flowcontrol.apiserver.k8s.io/v1beta3", "discovery.k8s.io/v1beta1", "certificates.k8s.io/v1beta1",
            "coordination.k8s.io/v1beta1", "scheduling.k8s.io/v1beta1", "node.k8s.io/v1beta1", "events.k8s.io/v1beta1"}
ANONYMOUS = {"system:anonymous", "system:unauthenticated"}
# Settings of the API server, kubelet and etcd that open the cluster (in a component's command line or a KubeletConfiguration).
COMPONENT_FLAGS = (
    (re.compile(r"--anonymous-auth(=true)?(\s|$)"), "lets anonymous callers in (--anonymous-auth=true)"),
    (re.compile(r"--authorization-mode=[\w,]*AlwaysAllow"), "allows every request (--authorization-mode=AlwaysAllow)"),
    (re.compile(r"--insecure-port=[1-9]"), "opens the unencrypted, unauthenticated port (--insecure-port)"),
    (re.compile(r"--read-only-port=[1-9]"), "opens the kubelet read-only port (--read-only-port)"),
    (re.compile(r"--client-cert-auth=false"), "lets etcd clients in without a certificate (--client-cert-auth=false)"),
    (re.compile(r"--enable-admission-plugins=[\w,]*AlwaysAdmit"), "admits every pod (AlwaysAdmit)"),
)


def _pod_spec(doc: dict) -> dict:
    kind, spec = str(doc.get("kind", "")), _dict(doc.get("spec"))
    if kind == "Pod":
        return spec
    if kind == "CronJob":
        return _dict(_dict(_dict(_dict(spec.get("jobTemplate")).get("spec")).get("template")).get("spec"))
    return _dict(_dict(spec.get("template")).get("spec"))


def _risky_rights(doc: dict) -> list[str]:
    """Rights in a Role or ClusterRole that are as good as administrator rights (OWASP K03)."""
    found = []
    for rule in map(_dict, _list(doc.get("rules"))):
        verbs = {str(v).lower() for v in _list(rule.get("verbs"))}
        resources = {str(r).lower() for r in _list(rule.get("resources"))}
        if ("*" in verbs and "*" in resources):
            continue                                     # reported as permission to do everything
        if resources & {"secrets", "*"} and verbs & {"get", "list", "watch", "*"}:
            found.append("read secrets")
        if resources & {"pods/exec", "pods/attach", "*"} and verbs & {"create", "get", "*"}:
            found.append("run commands inside pods")
        if verbs & {"escalate", "bind", "impersonate"}:
            found.append(_listed(sorted(verbs & {"escalate", "bind", "impersonate"})) + " other rights")
        if resources & {"pods", "deployments", "daemonsets", "statefulsets", "jobs", "cronjobs"} and verbs & {"create", "*"} and "*" not in resources:
            found.append("create workloads, which run with any service account in the namespace")
        if resources & {"nodes/proxy"} or (resources & {"serviceaccounts/token"} and verbs & {"create", "*"}):
            found.append("reach nodes or mint service account tokens")
    return sorted(set(found))


def _check_manifest(label: str, text: str, add, sid: str, jp: list) -> None:
    documents = _read_manifest(text)
    if documents is None:
        if "{{" in text:
            return                                      # reported once for the whole project, in webscan
        add("Medium", "WEB-COV-001", "Part of the application was not scanned",
            f"{label} looks like a Kubernetes file but could not be read (templates such as Helm's are not filled in), so it was not checked.", sid, [*jp, "k8s"])
        return
    high, medium, rights, images = set(), set(), set(), set()
    rbac_high, rbac, no_policy, token, stored, cluster, old_api, loose, exposed = set(), set(), set(), set(), set(), set(), set(), set(), set()
    for doc in map(_dict, documents):
        kind = str(doc.get("kind", ""))
        meta = _dict(doc.get("metadata"))
        name = f"{kind} '{str(meta['name'])[:50]}'" if meta.get("name") else kind
        version = str(doc.get("apiVersion", ""))
        if version in OLD_APIS or kind == "PodSecurityPolicy":
            old_api.add(f"{name} ({version})")
        if kind in ("Role", "ClusterRole"):
            for right in _risky_rights(doc):
                rbac.add(f"{name} can {right}")
        if kind in ("RoleBinding", "ClusterRoleBinding"):
            subjects = {str(_dict(x).get("name", "")) for x in _list(doc.get("subjects"))}
            if subjects & ANONYMOUS:
                rbac_high.add(f"{name} gives rights to anyone who is not signed in")
            elif "system:authenticated" in subjects:
                rbac.add(f"{name} gives rights to every signed-in user of the cluster")
        if kind == "Namespace":
            labels = _dict(meta.get("labels"))
            if str(labels.get("pod-security.kubernetes.io/enforce", "")).lower() in ("", "privileged"):
                no_policy.add(name)
        if kind == "Secret" and (doc.get("data") or doc.get("stringData")):      # a map, or the placeholder left after hiding
            stored.add(name)
        if kind == "KubeletConfiguration":
            auth = _dict(doc.get("authentication"))
            if _dict(auth.get("anonymous")).get("enabled") is True:
                cluster.add(f"{name} lets anonymous callers in")
            if str(_dict(doc.get("authorization")).get("mode", "")) == "AlwaysAllow":
                cluster.add(f"{name} allows every request")
            if isinstance(doc.get("readOnlyPort"), int) and doc["readOnlyPort"] > 0:
                cluster.add(f"{name} opens the read-only port")
        if kind == "Service" and str(_dict(doc.get("spec")).get("type", "")) in ("LoadBalancer", "NodePort"):
            spec = _dict(doc.get("spec"))
            ports = {p.get("port") for p in map(_dict, _list(spec.get("ports")))} | {p.get("targetPort") for p in map(_dict, _list(spec.get("ports")))}
            if ports & set(RISKY_PORTS) and not _list(spec.get("loadBalancerSourceRanges")):
                exposed.add(f"{name} ({spec['type']}) offers port {_listed([str(p) for p in sorted(p for p in ports if p in RISKY_PORTS)])} outside the cluster")
        if kind in WORKLOADS:
            pod = _pod_spec(doc)
            account = str(pod.get("serviceAccountName") or pod.get("serviceAccount") or "default")
            if pod.get("automountServiceAccountToken") is not False and account == "default":
                token.add(name)
            pod_ctx = _dict(pod.get("securityContext"))
            for container in map(_dict, _list(pod.get("containers")) + _list(pod.get("initContainers"))):
                ctx = {**pod_ctx, **_dict(container.get("securityContext"))}
                missing = []
                limits = _dict(_dict(container.get("resources")).get("limits"))
                if not (limits.get("memory") and limits.get("cpu")):
                    missing.append("memory and CPU limits")
                if ctx.get("readOnlyRootFilesystem") is not True:
                    missing.append("read-only file system")
                if ctx.get("runAsNonRoot") is not True and not (isinstance(ctx.get("runAsUser"), int) and ctx["runAsUser"] > 0):
                    missing.append("runAsNonRoot")
                if "ALL" not in {str(c).upper() for c in _list(_dict(ctx.get("capabilities")).get("drop"))}:
                    missing.append("drop ALL capabilities")
                if str(_dict(ctx.get("seccompProfile")).get("type", "")) not in ("RuntimeDefault", "Localhost"):
                    missing.append("seccomp profile")
                if missing:
                    loose.add(f"{name} container '{str(container.get('name', '?'))[:30]}' ({_listed(missing)})")
                command = " ".join(str(x) for x in _list(container.get("command")) + _list(container.get("args")))
                for flag, why in COMPONENT_FLAGS:
                    if flag.search(command):
                        cluster.add(f"{name} {why}")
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
    if rbac_high:
        add("High", "WEB-K8S-001", "Risky Kubernetes permissions", f"{label}: {_listed(sorted(rbac_high), 6)}.", sid, [*jp, "rbac-anonymous"])
    if rbac:
        add("Medium", "WEB-K8S-001", "Risky Kubernetes permissions",
            f"{label}: {_listed(sorted(rbac), 6)}. Each of these is close to administrator rights.", sid, [*jp, "rbac-risky"])
    if no_policy:
        add("Low", "WEB-K8S-002", "Namespace without Pod Security enforcement",
            f"{label}: {_listed(sorted(no_policy), 6)} set no pod-security.kubernetes.io/enforce label (or set privileged), so unsafe pods are "
            "not refused there.", sid, [*jp, "pod-security"])
    if token:
        add("Low", "WEB-K8S-003", "Service account token mounted without need",
            f"{label}: {_listed(sorted(token), 6)} use the default service account and receive its token. Anyone who breaks into the pod can "
            "use that token against the cluster.", sid, [*jp, "token"])
    if stored:
        add("Medium", "WEB-K8S-005", "Secret values stored in the code",
            f"{label}: {_listed(sorted(stored), 6)} hold their values in the file (base64 is not encryption). The values were hidden before saving.",
            sid, [*jp, "secret-object"])
    if cluster:
        add("High", "WEB-K8S-006", "Cluster component open to misuse", f"{label}: {_listed(sorted(cluster), 6)}.", sid, [*jp, "component"])
    if old_api:
        add("Medium", "WEB-K8S-007", "Removed or old Kubernetes API version",
            f"{label}: {_listed(sorted(old_api), 6)}. These versions are removed from current Kubernetes, which suggests an old, unpatched cluster.",
            sid, [*jp, "old-api"])
    if loose:
        add("Low", "WEB-K8S-008", "Workload hardening not set", f"{label}: {_listed(sorted(loose), 6)}.", sid, [*jp, "hardening"])
    if exposed:
        add("Medium", "WEB-CLOUD-001", "Network open to the whole internet",
            f"{label}: {_listed(sorted(exposed), 6)}, with no list of allowed addresses.", sid, [*jp, "service"])


def project_checks(files: list, add) -> None:
    """Checks that need every Kubernetes file of the project at once (OWASP K07: network segmentation)."""
    workloads, policies = [], 0
    for f in files:
        path, text = str(f.get("path", "")), f.get("text") or ""
        if not is_manifest(path, text):
            continue
        for doc in map(_dict, _read_manifest(text) or []):
            if doc.get("kind") in WORKLOADS:
                workloads.append(f"{doc['kind']} '{str(_dict(doc.get('metadata')).get('name', '?'))[:40]}'")
            elif doc.get("kind") in ("NetworkPolicy", "CiliumNetworkPolicy", "CiliumClusterwideNetworkPolicy", "AuthorizationPolicy"):
                policies += 1
    if workloads and not policies:
        add("Low", "WEB-K8S-004", "No network policy",
            f"The Kubernetes files run {_listed(workloads, 4)} but hold no NetworkPolicy, so every pod can reach every other pod. "
            "If policies live elsewhere (another repository or the platform team), keep that as evidence.", "flow", ["network-policy"])


def check(label: str, path: str, text: str, add, sid: str, jp: list) -> None:
    if INFRA_FILE.search(path):
        _check_infra(label, text, add, sid, jp)
    else:
        _check_manifest(label, text, add, sid, jp)


K8S_FIXES = {
    "WEB-K8S-001": ["Give each role only the resources and verbs it needs. Remove secrets, pods/exec, escalate, bind and impersonate unless required.",
                    "Never bind roles to system:anonymous, system:unauthenticated or system:authenticated."],
    "WEB-K8S-002": ["Label each namespace pod-security.kubernetes.io/enforce: restricted (or baseline where restricted is not possible)."],
    "WEB-K8S-003": ["Set automountServiceAccountToken: false on pods that do not call the Kubernetes API.",
                    "Give pods that do call it their own service account with a narrow role."],
    "WEB-K8S-004": ["Add a default-deny NetworkPolicy to each namespace, then allow only the traffic each workload needs."],
    "WEB-K8S-005": ["Keep secret values out of the code: use an external secrets operator, sealed secrets, or the platform's key vault.",
                    "Change any value that was committed."],
    "WEB-K8S-006": ["Turn off anonymous access, use Node,RBAC authorization, and close the insecure and read-only ports."],
    "WEB-K8S-007": ["Move the files to the current API versions (for example apps/v1, networking.k8s.io/v1, policy/v1) and upgrade the cluster."],
    "WEB-K8S-008": ["For each container set resources.limits, readOnlyRootFilesystem: true, runAsNonRoot: true, "
                    "capabilities: {drop: [ALL]} and seccompProfile: {type: RuntimeDefault}."],
}
K8S_ALTERNATIVES = {
    "WEB-K8S-001": ("Review with a tool", "Run an RBAC review regularly and approve each powerful right."),
    "WEB-K8S-002": ("Policy engine", "Enforce the same rules with an admission policy engine for every namespace."),
    "WEB-K8S-003": ("Workload identity", "Use the cloud's workload identity instead of long-lived tokens."),
    "WEB-K8S-004": ("Service mesh", "Use a mesh with mutual TLS and allow-lists between services."),
    "WEB-K8S-005": ("Key vault CSI driver", "Mount secrets from the cloud key vault at run time."),
    "WEB-K8S-006": ("Managed control plane", "Use the cloud's managed Kubernetes, which sets these safely."),
    "WEB-K8S-007": ("Supported versions only", "Plan upgrades so the cluster stays on a supported Kubernetes release."),
    "WEB-K8S-008": ("Restricted profile", "Enforce the Pod Security 'restricted' profile so pods without these settings are refused."),
}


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
FIXES.update(K8S_FIXES)
ALTERNATIVES.update(K8S_ALTERNATIVES)

FIXES.update({
    "WEB-CLOUD-008": ["Set the account password policy to at least 14 characters and prevent reuse of the last 24 passwords.",
                      "Turn off shared keys and built-in admin accounts, and sign in with named identities (Entra ID or IAM roles)."],
    "WEB-CLOUD-009": ["Do not create access keys in code. Use IAM roles for services and single sign-on for people."],
    "WEB-CLOUD-010": ["Turn on deletion protection, backups with a retention period, versioning for storage, and purge protection for key vaults."],
    "WEB-CLOUD-011": ["Turn automatic minor version and security updates back on, with a maintenance window."],
    "WEB-CLOUD-012": ["Record every region with log file validation and encryption, turn on flow logs and database auditing, "
                      "and use the paid Defender plans for production resources."],
    "WEB-CLOUD-013": ["Turn on yearly key rotation (enable_key_rotation = true) and give vault keys and secrets an expiry date or rotation policy."],
    "WEB-CLOUD-014": ["Require metadata version 2: metadata_options { http_tokens = \"required\" }."],
    "WEB-CLOUD-015": ["Turn remote debugging off and set ftps_state to FtpsOnly or Disabled."],
})
ALTERNATIVES.update({
    "WEB-CLOUD-008": ("Central identity", "Manage people in one identity provider with MFA, and give services managed identities."),
    "WEB-CLOUD-009": ("Short-lived credentials", "Use role assumption or workload identity, which give credentials that expire on their own."),
    "WEB-CLOUD-010": ("Backup service", "Protect data with the cloud's backup service and a separate backup account."),
    "WEB-CLOUD-011": ("Managed service tiers", "Use managed services that patch themselves."),
    "WEB-CLOUD-012": ("Organisation-wide logging", "Turn on audit logging once for the whole organisation, managed by the security team."),
    "WEB-CLOUD-013": ("Managed keys", "Use provider-managed keys where customer keys are not required."),
    "WEB-CLOUD-014": ("Account default", "Set IMDSv2 as the default for the whole account."),
    "WEB-CLOUD-015": ("Deployment pipeline", "Deploy through a pipeline and debug with logs, so FTP and remote debugging are never needed."),
})
