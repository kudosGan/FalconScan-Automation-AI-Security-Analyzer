"""Checks of cloud setup files. Made-up files only; nothing is run and no cloud is contacted."""
import json

import pytest

from test_apispec import ids, scan

SG = 'resource "aws_security_group" "web" {\n  ingress {\n    from_port = %s\n    to_port = %s\n    protocol = "tcp"\n    cidr_blocks = ["%s"]\n  }\n' \
     '  egress {\n    from_port = 0\n    to_port = 0\n    protocol = "-1"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n'
NSG = "resource nsg 'Microsoft.Network/networkSecurityGroups@2023-04-01' = {\n  properties: {\n    securityRules: [ {\n      name: 'r'\n      properties: {\n" \
      "        access: '%s'\n        direction: '%s'\n        sourceAddressPrefix: '*'\n        destinationPortRange: '%s'\n      }\n    } ]\n  }\n}\n"


@pytest.mark.parametrize("name,text,expected", [
    ("main.tf", SG % (22, 22, "0.0.0.0/0"), [("WEB-CLOUD-001", "High")]),
    ("main.tf", SG % (8080, 8080, "0.0.0.0/0"), [("WEB-CLOUD-001", "Medium")]),
    ("main.tf", SG % (443, 443, "0.0.0.0/0"), []),
    ("main.tf", SG % (22, 22, "203.0.113.0/24"), []),
    ("net.bicep", NSG % ("Allow", "Inbound", "3389"), [("WEB-CLOUD-001", "High")]),
    ("net.bicep", NSG % ("Deny", "Inbound", "3389"), []),
    ("net.bicep", NSG % ("Allow", "Outbound", "*"), []),
    ("g.tf", 'resource "google_compute_firewall" "f" {\n  source_ranges = ["0.0.0.0/0"]\n  allow {\n    protocol = "tcp"\n    ports = ["22"]\n  }\n}\n',
     [("WEB-CLOUD-001", "High")]),
    ("g.tf", 'resource "google_compute_firewall" "f" {\n  source_ranges = ["0.0.0.0/0"]\n  deny {\n    protocol = "all"\n  }\n}\n', []),
    ("az.tf", 'resource "azurerm_network_security_rule" "r" {\n  description = "do not deny the office"\n  direction = "Inbound"\n  access = "Allow"\n'
              '  source_address_prefix = "Internet"\n  destination_port_range = "1433"\n}\n', [("WEB-CLOUD-001", "High")]),
    ("s3.tf",'resource "aws_s3_bucket_acl" "a" {\n  acl = "public-read"\n}\n', [("WEB-CLOUD-002", "High")]),
    ("sql.bicep", "resource f 'x' = {\n  properties: {\n    startIpAddress: '0.0.0.0'\n    endIpAddress: '255.255.255.255'\n  }\n}\n", [("WEB-CLOUD-002", "High")]),
    ("st.bicep", "resource s 'x' = {\n  properties: {\n    supportsHttpsTrafficOnly: false\n    minimumTlsVersion: 'TLS1_0'\n  }\n}\n",
     [("WEB-CLOUD-003", "Medium"), ("WEB-CLOUD-003", "Medium")]),
    ("db.tf", 'resource "aws_db_instance" "d" {\n  storage_encrypted = false\n}\n', [("WEB-CLOUD-003", "Medium")]),
    ("iam.tf", 'resource "aws_iam_policy" "p" {\n  policy = <<EOF\n{"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}\nEOF\n}\n', [("WEB-CLOUD-004", "High")]),
    ("ok.tf", '# acl = "public-read"\n/* publicly_accessible = true */\nresource "x" "y" {\n  name = "a // not a comment"\n}\n', []),
])
def test_terraform_and_bicep(name, text, expected):
    findings, _ = scan({name: text})
    assert ids(findings) == expected
    assert all(f["fix"] and f["alternative"] for f in findings)


POD = """apiVersion: apps/v1
kind: Deployment
metadata: {name: panda}
spec:
  template:
    spec:
      hostNetwork: true
      containers:
        - name: web
          image: panda/web:latest
          securityContext: {privileged: true, runAsUser: 0}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: all}
roleRef: {name: cluster-admin, kind: ClusterRole}
"""
SAFE_POD = """apiVersion: v1
kind: Pod
metadata: {name: panda}
spec:
  automountServiceAccountToken: false
  containers:
    - name: web
      image: registry.example.invalid:5000/panda/web:1.4.2
      securityContext: {runAsNonRoot: true, allowPrivilegeEscalation: false, readOnlyRootFilesystem: true,
                        capabilities: {drop: [ALL]}, seccompProfile: {type: RuntimeDefault}}
      resources: {limits: {memory: 128Mi, cpu: 250m}}
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: default-deny}
spec: {podSelector: {}, policyTypes: [Ingress, Egress]}
"""


def test_kubernetes():
    findings, _ = scan({"k8s/app.yaml": POD})
    assert ids(findings) == [("WEB-CLOUD-004", "High"), ("WEB-CLOUD-005", "High"), ("WEB-CLOUD-005", "Medium"), ("WEB-CLOUD-006", "Low"),
                             ("WEB-K8S-003", "Low"), ("WEB-K8S-004", "Low"), ("WEB-K8S-008", "Low")]   # token, no network policy, hardening
    assert scan({"k8s/app.yaml": SAFE_POD})[0] == []


def test_a_template_that_cannot_be_read_is_never_a_pass():
    findings, _ = scan({"chart/pod.yaml": "apiVersion: v1\nkind: Pod\nspec:\n  {{- include \"x\" . }}\n  a: [\n"})
    assert ids(findings) == [("WEB-COV-001", "Medium")]


@pytest.mark.parametrize("name,text,secret", [
    ("main.tf", 'resource "x" "y" {\n  password = "made-up-pass-5521"\n}\n', "made-up-pass-5521"),
    ("prod.tfvars", 'db_password = "made-up-pass-5521"\n', "made-up-pass-5521"),
    ("a.bicep", "var adminPassword = 'made-up-pass-5521'\n", "made-up-pass-5521"),
    ("s.yaml", "apiVersion: v1\nkind: Secret\nmetadata: {name: a}\ndata:\n  anything: bWFkZS11cC12YWx1ZQ==\n", "bWFkZS11cC12YWx1ZQ=="),
    ("s.yaml", "apiVersion: v1\nkind: Secret\nstringData:\n  cert: |\n    made-up-line-one\n    made-up-line-two\n", "made-up-line-two"),
    ("s.yaml", "apiVersion: v1\nkind: Secret\ndata: {a: made-up-inline-77}\n", "made-up-inline-77"),
    ("d.yaml", "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: a\n      image: a:1\n      env:\n        - name: DB_PASSWORD\n          value: made-up-pass-5521\n", "made-up-pass-5521"),
])
def test_secrets_are_hidden_before_saving_and_reported(name, text, secret):
    findings, content = scan({name: text})
    assert secret not in json.dumps(content) and secret not in json.dumps(findings)
    assert ("WEB-SEC-001", "High") in ids(findings)
    # a Secret object is also reported for being in the code; a bare Pod also gets the Kubernetes hardening notes
    assert {r for r, _ in ids(findings)} - {"WEB-SEC-001", "WEB-K8S-005", "WEB-K8S-003", "WEB-K8S-004", "WEB-K8S-008"} == set()


def test_references_and_names_are_not_treated_as_secrets():
    text = 'resource "x" "y" {\n  password = var.db_password\n  secret_name = "panda-secret-name"\n  token = "${var.token}"\n}\n'
    findings, content = scan({"main.tf": text})
    assert findings == [] and "panda-secret-name" in content["files"][0]["text"]


def test_the_line_of_a_hidden_secret_is_right_in_a_later_document():
    text = "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\n---\napiVersion: v1\nkind: Secret\ndata:\n  k: bWFkZS11cA==\n"
    assert scan({"two.yaml": text})[1]["files"][0]["secretLines"] == [8]


def test_a_state_file_is_reported_and_never_stored():
    findings, content = scan({"infra/terraform.tfstate": '{"password": "made-up-pass-5521"}', "infra/.terraform/x.tf": "acl = \"public-read\"\n"})
    assert ids(findings) == [("WEB-CLOUD-007", "High")] and "made-up-pass-5521" not in json.dumps(content)


def test_a_secret_value_followed_by_a_comment_is_still_hidden():
    text = ("apiVersion: v1\nkind: Pod\nmetadata: {name: a}\nspec:\n  containers:\n    - name: a\n      image: a:1\n      env:\n"
            "        - name: DB_PASSWORD\n          value: made-up-pass-6631   # note\n")
    findings, content = scan({"d.yaml": text})
    assert "made-up-pass-6631" not in json.dumps(content) and ("WEB-SEC-001", "High") in ids(findings)
