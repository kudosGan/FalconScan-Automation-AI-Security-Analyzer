"""OWASP Kubernetes Top 10 (2022) checks. Made-up Panda Test files only."""
import io
import json
import pathlib
import zipfile

import pytest

import dispatch
import rules
import webscan

SAMPLES = pathlib.Path(__file__).resolve().parents[2] / "samples" / "kubernetes"


def scan(files: dict):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for path, text in files.items():
            z.writestr(path, text)
    content = webscan.read_project_zip("k.zip", buf.getvalue())["flows"][0]["content"]
    return dispatch.scan_any("k - web code.json", content)["findings"], content


def ids(findings) -> set:
    return {f["ruleId"] for f in findings}


def sample(kind: str) -> dict:
    return {f"k8s/{p.name}": p.read_text() for p in (SAMPLES / kind).iterdir()}


def test_every_checkable_owasp_k8s_risk_is_shown_by_the_risky_sample():
    found = ids(scan(sample("risky"))[0])
    assert len(rules.OWASP_K8S) == 10 and all(r in rules.BY_ID for v in rules.OWASP_K8S.values() for r in v)
    assert [k for k, v in rules.OWASP_K8S.items() if v and not found & set(v)] == []
    assert [k for k, v in rules.OWASP_K8S.items() if not v] == ["K05:2022 Inadequate Logging and Monitoring"]
    assert {"WEB-K8S-001", "WEB-K8S-002", "WEB-K8S-003", "WEB-K8S-004", "WEB-K8S-005", "WEB-K8S-006", "WEB-K8S-007", "WEB-K8S-008"} <= found


def test_the_fixed_sample_is_clean_and_secrets_are_hidden():
    assert scan(sample("fixed"))[0] == []
    _, content = scan(sample("risky"))
    saved = json.dumps(content)
    assert "PandaTestFakeK8sPass42" not in saved and "PandaTestFakeSecretValue91" not in saved


def _doc(text: str) -> set:
    return ids(scan({"k8s/a.yaml": text})[0])


@pytest.mark.parametrize("rule,expected", [
    ("{apiGroups: [''], resources: [configmaps], verbs: [get]}", False),
    ("{apiGroups: [''], resources: [secrets], verbs: [list]}", True),
    ("{apiGroups: [''], resources: [pods/exec], verbs: [create]}", True),
    ("{apiGroups: [rbac.authorization.k8s.io], resources: [clusterroles], verbs: [escalate]}", True),
    ("{apiGroups: [''], resources: [serviceaccounts/token], verbs: [create]}", True),
])
def test_risky_rights(rule, expected):
    text = f"apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nmetadata: {{name: r}}\nrules:\n  - {rule}\n"
    assert ("WEB-K8S-001" in _doc(text)) == expected


def test_bindings_for_anonymous_users_are_high():
    text = ("apiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata: {name: b}\nroleRef: {kind: Role, name: view}\n"
            "subjects: [{kind: Group, name: system:anonymous}]\n")
    findings = scan({"k8s/a.yaml": text})[0]
    assert ("WEB-K8S-001", "High") in {(f["ruleId"], f["severity"]) for f in findings}


@pytest.mark.parametrize("labels,flagged", [("{}", True), ("{pod-security.kubernetes.io/enforce: privileged}", True),
                                            ("{pod-security.kubernetes.io/enforce: baseline}", False)])
def test_namespace_pod_security(labels, flagged):
    assert ("WEB-K8S-002" in _doc(f"apiVersion: v1\nkind: Namespace\nmetadata: {{name: n, labels: {labels}}}\n")) == flagged


def test_a_network_policy_in_another_file_counts():
    pod = "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec:\n  containers: [{name: a, image: a:1}]\n"
    policy = "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata: {name: deny}\nspec: {podSelector: {}}\n"
    assert "WEB-K8S-004" in ids(scan({"k8s/pod.yaml": pod})[0])
    assert "WEB-K8S-004" not in ids(scan({"k8s/pod.yaml": pod, "k8s/policies/deny.yaml": policy})[0])


@pytest.mark.parametrize("args", ["--anonymous-auth=true", "--authorization-mode=Node,AlwaysAllow", "--insecure-port=8080",
                                  "--read-only-port=10255"])
def test_cluster_component_flags(args):
    text = (f"apiVersion: v1\nkind: Pod\nmetadata: {{name: kube-apiserver}}\nspec:\n  containers:\n    - name: api\n      image: k8s/api:1.30\n"
            f"      command: [kube-apiserver, '{args}']\n")
    assert "WEB-K8S-006" in _doc(text)


@pytest.mark.parametrize("version,kind,flagged", [("extensions/v1beta1", "Ingress", True), ("policy/v1beta1", "PodDisruptionBudget", True),
                                                  ("policy/v1", "PodDisruptionBudget", False), ("networking.k8s.io/v1", "Ingress", False)])
def test_old_api_versions(version, kind, flagged):
    assert ("WEB-K8S-007" in _doc(f"apiVersion: {version}\nkind: {kind}\nmetadata: {{name: x}}\n")) == flagged


def test_its_own_service_account_needs_no_token_warning():
    text = ("apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec:\n  serviceAccountName: p-reader\n"
            "  containers: [{name: a, image: a:1}]\n")
    assert "WEB-K8S-003" not in _doc(text)
