"""Dockerfile and Docker Compose checks (CIS Docker Benchmark). Made-up Panda Test files only."""
import io
import json
import pathlib
import zipfile

import pytest

import dispatch
import rules
import webscan

SAMPLES = pathlib.Path(__file__).resolve().parents[2] / "samples" / "containers"


def scan(files: dict):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for path, text in files.items():
            z.writestr(path, text)
    got = webscan.read_project_zip("c.zip", buf.getvalue())
    if not got["flows"]:
        return [], None
    content = got["flows"][0]["content"]
    return dispatch.scan_any("c - web code.json", content)["findings"], content


def ids(findings) -> set:
    return {f["ruleId"] for f in findings}


def sample(kind: str) -> dict:
    return {p.name: p.read_text() for p in (SAMPLES / kind).iterdir()}


def test_every_checkable_cis_docker_item_is_shown_by_the_risky_sample():
    found = ids(scan(sample("risky"))[0])
    assert len(rules.CIS_DOCKER) == 11 and all(r in rules.BY_ID for v in rules.CIS_DOCKER.values() for r in v)
    missed = [item for item, rule_ids in rules.CIS_DOCKER.items() if rule_ids and not found & set(rule_ids)]
    assert missed == []
    assert [i for i, r in rules.CIS_DOCKER.items() if not r] == [
        "4.4 Ensure images are scanned and rebuilt to include security patches", "4.5 Ensure Content trust for Docker is Enabled"]


def test_risky_compose_shows_the_runtime_problems():
    found = scan(sample("risky"))[0]
    compose = {f["ruleId"] for f in found if "docker-compose.yml" in f["detail"]}
    assert {"WEB-CLOUD-001", "WEB-CLOUD-005", "WEB-CLOUD-006", "WEB-CTR-001", "WEB-CTR-008", "WEB-CTR-009", "WEB-SEC-001"} <= compose
    assert "WEB-COV-001" not in ids(found)


def test_the_fixed_samples_are_clean():
    assert scan(sample("fixed"))[0] == []


def test_secrets_in_container_files_are_hidden_before_saving():
    _, content = scan(sample("risky"))
    saved = json.dumps(content)
    assert "pandatest-fake-token-9f8e7d6c" not in saved and "PandaTestFakeDbPass77" not in saved


def test_only_the_last_stage_user_counts_and_stage_names_are_not_images():
    multi = "FROM golang:1.22 AS build\nRUN go build -o /app\nFROM build AS test\nFROM gcr.io/distroless/static:nonroot\nUSER nonroot\n" \
            "COPY --from=build /app /app\nHEALTHCHECK CMD [\"/app\", \"health\"]\n"
    assert scan({"Dockerfile": multi})[0] == []
    back_to_root = "FROM alpine:3.19\nUSER app\nUSER root\nHEALTHCHECK CMD true\n"
    assert ids(scan({"Dockerfile": back_to_root})[0]) == {"WEB-CTR-001"}


@pytest.mark.parametrize("line,flagged", [("ADD app.tar.gz /opt/", False), ("ADD src/ /app/", True), ("COPY src/ /app/", False)])
def test_add_is_reported_except_for_local_archives(line, flagged):
    text = f"FROM alpine:3.19\n{line}\nUSER app\nHEALTHCHECK CMD true\n"
    assert ("WEB-CTR-004" in ids(scan({"Dockerfile": text})[0])) == flagged


def test_update_with_install_in_one_step_is_fine():
    ok = "FROM debian:12\nRUN apt-get update && apt-get install -y curl\nUSER app\nHEALTHCHECK CMD true\n"
    assert scan({"Dockerfile": ok})[0] == []


@pytest.mark.parametrize("name", ["Dockerfile", "Dockerfile.prod", "api/web.dockerfile", "Containerfile"])
def test_dockerfile_names(name):
    assert "WEB-CTR-001" in ids(scan({name: "FROM alpine:3.19\nHEALTHCHECK CMD true\n"})[0])


@pytest.mark.parametrize("port,flagged", [("5432:5432", True), ("127.0.0.1:5432:5432", False), ("8080:80", False), ("5432", False)])
def test_published_database_ports(port, flagged):
    compose = f"services:\n  db:\n    image: postgres:16\n    ports: [\"{port}\"]\n"
    assert ("WEB-CLOUD-001" in ids(scan({"compose.yaml": compose})[0])) == flagged


def test_a_compose_file_is_found_by_content_too():
    text = "services:\n  web:\n    image: nginx:1.25\n    privileged: true\n"
    assert "WEB-CLOUD-005" in ids(scan({"deploy/stack.yml": text})[0])


def test_other_yaml_is_still_left_out():
    findings, content = scan({"index.html": "<p>x</p>", "config.yml": "services:\n  - name: x\n"})
    assert [f["path"] for f in content["files"]] == ["index.html"] and findings == []
