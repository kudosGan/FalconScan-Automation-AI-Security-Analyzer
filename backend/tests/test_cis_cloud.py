"""CIS AWS and Azure Foundations checks of Terraform and Bicep files. Made-up Panda Test files only."""
import io
import pathlib
import zipfile

import pytest

import dispatch
import rules
import webscan

SAMPLES = pathlib.Path(__file__).resolve().parents[2] / "samples" / "cloud"


def scan(files: dict):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for path, text in files.items():
            z.writestr(path, text)
    content = webscan.read_project_zip("c.zip", buf.getvalue())["flows"][0]["content"]
    return dispatch.scan_any("c - web code.json", content)["findings"]


def ids(findings) -> set:
    return {f["ruleId"] for f in findings}


def sample(kind: str) -> dict:
    return {f"infra/{p.name}": p.read_text() for p in (SAMPLES / kind).iterdir()}


def test_every_checkable_cis_item_is_shown_by_the_risky_samples():
    found = ids(scan(sample("risky")))
    assert all(r in rules.BY_ID for v in rules.CIS_CLOUD.values() for r in v)
    assert [k for k, v in rules.CIS_CLOUD.items() if v and not found & set(v)] == []
    assert {f"WEB-CLOUD-{n:03d}" for n in range(8, 16)} <= found
    other = [k for k, v in rules.CIS_CLOUD.items() if not v]
    assert len(other) == 4 and all("MFA" in k or "alarm" in k or "alert" in k for k in other)


def test_the_fixed_samples_are_clean():
    assert scan(sample("fixed")) == []


def tf(body: str) -> set:
    return ids(scan({"main.tf": body}))


@pytest.mark.parametrize("length,reuse,flagged", [(8, 24, True), (14, 3, True), (14, 24, False), (16, 24, False)])
def test_password_policy(length, reuse, flagged):
    body = f'resource "aws_iam_account_password_policy" "p" {{\n  minimum_password_length = {length}\n  password_reuse_prevention = {reuse}\n}}\n'
    assert ("WEB-CLOUD-008" in tf(body)) == flagged


def test_a_kms_key_needs_rotation():
    assert "WEB-CLOUD-013" in tf('resource "aws_kms_key" "k" {\n  description = "x"\n}\n')
    assert "WEB-CLOUD-013" not in tf('resource "aws_kms_key" "k" {\n  enable_key_rotation = true\n}\n')


def test_imdsv2_in_a_nested_block_counts_and_is_not_a_secret():
    found = scan({"main.tf": 'resource "aws_instance" "i" {\n  metadata_options {\n    http_tokens = "required"\n  }\n}\n'})
    assert found == []


def test_flow_logs_and_versioning_may_be_separate_resources():
    vpc = 'resource "aws_vpc" "v" {\n  cidr_block = "10.0.0.0/16"\n}\n'
    assert "WEB-CLOUD-012" in tf(vpc)
    assert "WEB-CLOUD-012" not in tf(vpc + 'resource "aws_flow_log" "f" {\n  vpc_id = aws_vpc.v.id\n}\n')


def test_cloudtrail_with_logging_off_is_high():
    body = ('resource "aws_cloudtrail" "t" {\n  is_multi_region_trail = true\n  enable_log_file_validation = true\n'
            '  kms_key_id = "k"\n  enable_logging = false\n}\n')
    assert ("WEB-CLOUD-012", "High") in {(f["ruleId"], f["severity"]) for f in scan({"main.tf": body})}


def test_values_from_variables_are_not_judged():
    body = 'resource "aws_db_instance" "d" {\n  deletion_protection = var.protect\n  auto_minor_version_upgrade = var.minor\n}\n'
    assert tf(body) == set()
