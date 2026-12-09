"""Gaps found by scanning real, deliberately weak public projects. The snippets here are made up, in the same shapes."""
import pytest

from test_apispec import ids, scan

POLICY = 'resource "aws_iam_policy" "p" {\n  policy = <<EOF\n{"Statement": [{"Effect": "Allow", "Action": [%s], "Resource": "%s"}]}\nEOF\n}\n'


@pytest.mark.parametrize("name,text,expected", [
    # a role that allows every action
    ("role.tf", 'resource "azurerm_role_definition" "r" {\n  permissions {\n    actions = ["*"]\n    not_actions = []\n  }\n}\n', [("WEB-CLOUD-004", "High")]),
    ("role.bicep", "resource r 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {\n  properties: {\n    permissions: [ {\n      actions: ['*']\n    } ]\n  }\n}\n",
     [("WEB-CLOUD-004", "High")]),
    ("role.tf", 'resource "azurerm_role_definition" "r" {\n  permissions {\n    actions = ["Microsoft.Storage/storageAccounts/read"]\n  }\n}\n', []),
    # a whole service on every resource, judged statement by statement
    ("iam.tf", POLICY % ('"s3:*", "ec2:*"', "*"), [("WEB-CLOUD-004", "Medium")]),
    ("iam.tf", POLICY % ('"s3:*"', "arn:aws:s3:::my-bucket/*"), []),
    ("iam.tf", POLICY % ('"logs:CreateLogGroup"', "*"), []),
    ("iam.tf", 'data "aws_iam_policy_document" "d" {\n  statement {\n    actions = ["es:*"]\n    resources = ["*"]\n  }\n  statement {\n    actions = ["logs:Put"]\n'
               '    resources = ["arn:aws:logs:*"]\n  }\n}\n', [("WEB-CLOUD-004", "Medium")]),
    # a principal that lets anyone in
    ("es.tf", 'data "aws_iam_policy_document" "d" {\n  statement {\n    principals {\n      type = "AWS"\n      identifiers = ["*"]\n    }\n  }\n}\n',
     [("WEB-CLOUD-002", "Medium")]),
    ("b.tf", 'resource "aws_s3_bucket_policy" "p" {\n  policy = <<EOF\n{"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject"}]}\nEOF\n}\n',
     [("WEB-CLOUD-002", "Medium")]),
    ("b.tf", 'resource "aws_s3_bucket_policy" "p" {\n  policy = <<EOF\n{"Statement": [{"Effect": "Allow", "Principal": {"Service": "logs.amazonaws.com"}}]}\nEOF\n}\n', []),
    # allowed-address lists that include every address
    ("gke.tf", 'resource "google_container_cluster" "c" {\n  master_authorized_networks_config {\n    cidr_blocks {\n      cidr_block = "0.0.0.0/0"\n    }\n  }\n}\n',
     [("WEB-CLOUD-001", "High")]),
    ("gke.tf", 'resource "google_container_cluster" "c" {\n  master_authorized_networks_config {\n    cidr_blocks {\n      cidr_block = "203.0.113.0/24"\n    }\n  }\n}\n', []),
    ("eks.tf", 'resource "aws_eks_cluster" "c" {\n  vpc_config {\n    public_access_cidrs = ["0.0.0.0/0"]\n  }\n}\n', [("WEB-CLOUD-001", "High")]),
    ("rds.tf", 'resource "alicloud_db_instance" "d" {\n  security_ips = [\n    "0.0.0.0",\n    "10.23.12.24/24"\n  ]\n}\n', [("WEB-CLOUD-001", "High")]),
    ("rds.tf", 'resource "alicloud_db_instance" "d" {\n  security_ips = ["10.23.12.24/24"]\n}\n', []),
])
def test_gaps_found_in_real_projects(name, text, expected):
    findings, _ = scan({name: text})
    assert ids(findings) == expected


HELM = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {{ .Values.name }}\n  namespace: {{ .Release.Namespace }}\n"


def test_helm_templates_are_one_note_not_one_per_file():
    findings, _ = scan({f"chart/templates/{n}.yaml": HELM for n in ("a", "b", "c")})
    coverage = [f for f in findings if f["ruleId"] == "WEB-COV-001"]
    assert len(coverage) == 1 and "3 Helm template file(s)" in coverage[0]["detail"] and "helm template" in coverage[0]["detail"]


def test_a_broken_kubernetes_file_without_templates_is_still_reported_by_name():
    findings, _ = scan({"k8s/bad.yaml": "apiVersion: v1\nkind: Pod\nspec: [unclosed\n"})
    coverage = [f for f in findings if f["ruleId"] == "WEB-COV-001"]
    assert len(coverage) == 1 and "k8s/bad.yaml" in coverage[0]["detail"] and "template file(s)" not in coverage[0]["detail"]


@pytest.mark.parametrize("line,flagged", [
    ('  FORGOT_PASSWORD: "FORGOT_PASSWORD",', False),
    ('  VALIDATE_ACCESS_TOKEN: "VALIDATE_ACCESS_TOKEN",', False),
    ('  RESET_PASSWORD: "api/v2/user/reset-password",', False),
    ('  FORGOT_PASSWORD: "/api/auth/forget-password",', False),
    ('  apiKey: "panda-made-up-key-9f8e7d6c5b4a",', True),
    ('  password: "Tr0ub4dor&3xKq",', True),
    ('  secret: "aB3dE5gH7jK9mN1pQ3sT5vW7yZ",', True),
])
def test_names_and_paths_are_not_mistaken_for_secrets(line, flagged):
    findings, _ = scan({"src/constants.ts": f"export const KEYS = {{\n{line}\n}};\n"})
    assert (any(f["ruleId"] == "WEB-SEC-001" for f in findings)) is flagged
