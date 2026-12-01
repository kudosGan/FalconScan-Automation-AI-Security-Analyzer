"""Supply chain checks (packages and build pipelines). All names and credentials here are made up."""
import io
import json
import zipfile

import pytest

import dispatch
import webscan


def scan(files: dict) -> dict:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for path, text in files.items():
            z.writestr(path, text)
    doc = webscan.read_project_zip("shop.zip", buf.getvalue())["flows"][0]
    return {**dispatch.scan_any(doc["filename"], doc["content"]), "stored": json.dumps(doc["content"])}


def supply(files: dict) -> set:
    result = scan({"index.html": "<p>shop</p>", **files})
    return {(f["ruleId"], f["severity"]) for f in result["findings"] if f["ruleId"].startswith(("WEB-DEP-", "WEB-CI-"))}


def workflow(body: str) -> dict:
    return {".github/workflows/ci.yml": body}


LOCK = {"package-lock.json": "{}"}


@pytest.mark.parametrize("files,expected", [
    ({"package.json": '{"dependencies": {"left": "git+https://git.test/left.git"}}', **LOCK}, ("WEB-DEP-001", "Medium")),
    ({"package.json": '{"dependencies": {"left": "someone/left"}}', **LOCK}, ("WEB-DEP-001", "Medium")),
    ({"package.json": '{"dependencies": {"left": "*"}}', **LOCK}, ("WEB-DEP-002", "Low")),
    ({"package.json": '{"devDependencies": {"left": ">=2.0.0"}}', **LOCK}, ("WEB-DEP-002", "Low")),
    ({"Shop/Shop.csproj": '<Project><ItemGroup><PackageReference Include="Left" Version="2.*" /></ItemGroup></Project>'}, ("WEB-DEP-002", "Low")),
    ({".npmrc": "registry=http://packages.test/"}, ("WEB-DEP-003", "High")),
    ({"nuget.config": '<configuration><packageSources><add key="x" value="http://packages.test/v3" /></packageSources></configuration>'}, ("WEB-DEP-003", "High")),
    ({"package.json": '{"dependencies": {"left": "^1.2.0"}}'}, ("WEB-DEP-004", "Low")),
    (workflow("steps:\n  - uses: someone/deploy@v2\n"), ("WEB-CI-001", "Medium")),
    (workflow("on: pull_request_target\nsteps:\n  - uses: actions/checkout@v4\n    with:\n      ref: ${{ github.event.pull_request.head.sha }}\n"), ("WEB-CI-002", "High")),
    (workflow('steps:\n  - run: echo "${{ github.event.pull_request.title }}"\n'), ("WEB-CI-003", "High")),
    (workflow("steps:\n  - run: |\n      echo start\n      git checkout ${{ github.head_ref }}\n"), ("WEB-CI-003", "High")),
    (workflow("steps:\n  - run: curl -sSf https://files.test/install.sh | sh\n"), ("WEB-CI-004", "Medium")),
    ({"Dockerfile": "FROM node:22\nRUN wget -qO- https://files.test/x.sh | bash\n"}, ("WEB-CI-004", "Medium")),
    (workflow("permissions: write-all\n"), ("WEB-CI-005", "Medium")),
    ({"azure-pipelines.yml": "steps:\n  - script: curl https://files.test/a.sh | sudo bash\n"}, ("WEB-CI-004", "Medium")),
])
def test_risky_packages_and_pipelines_are_reported(files, expected):
    assert expected in supply(files), supply(files)


@pytest.mark.parametrize("files", [
    {"package.json": '{"dependencies": {"left": "^1.2.0", "right": "2.0.1", "local": "file:../local", "mono": "workspace:*"}}', **LOCK},
    {"web/package.json": '{"dependencies": {"left": "~1.2.0"}}', "yarn.lock": "# lock"},
    {"package.json": '{"name": "empty", "scripts": {"build": "vite build"}}'},
    {"Shop/Shop.csproj": '<Project><PropertyGroup><Version>1.0.*</Version></PropertyGroup><PackageReference Include="Left" Version="2.1.0" /></Project>'},
    {".npmrc": "registry=https://packages.test/\n# registry=http://old.test/"},
    workflow("on: pull_request\npermissions:\n  contents: read\nsteps:\n  - uses: actions/checkout@v4\n  - uses: someone/deploy@0123456789abcdef0123456789abcdef01234567\n  - uses: ./local\n"),
    workflow('steps:\n  - env:\n      TITLE: ${{ github.event.pull_request.title }}\n    run: echo "$TITLE"\n'),
    workflow("on: pull_request_target\nsteps:\n  - uses: actions/labeler@v5\n"),
    workflow("# - run: curl https://files.test/x | sh\nsteps:\n  - run: curl -o x.sh https://files.test/x.sh\n"),
])
def test_ordinary_packages_and_pipelines_are_not_reported(files):
    assert supply(files) == set()


def test_a_code_document_saved_before_lock_files_were_recorded_says_nothing_about_them():
    content = {"format": "web-source", "name": "old", "files": [{"path": "package.json", "text": '{"dependencies": {"left": "^1.0.0"}}'}]}
    assert not [f for f in dispatch.scan_any("old.json", content)["findings"] if f["ruleId"] == "WEB-DEP-004"]


def test_secrets_in_pipeline_and_package_files_are_not_stored():
    files = {
        **workflow("env:\n  DEPLOY_TOKEN: made-up-token-8842xyz\n  OTHER_TOKEN: ${{ secrets.OTHER }}\n"),
        "Dockerfile": "FROM node:22\nENV API_KEY=made-up-key-5521abc\n",
        ".npmrc": "//packages.test/:_authToken=made-up-npm-7719qrs\n",
        "nuget.config": '<configuration><packageSourceCredentials><x><add key="ClearTextPassword" value="made-up-nuget-pass" /></x></packageSourceCredentials></configuration>',
        "index.html": "<p>x</p>",
    }
    result = scan(files)
    text = json.dumps(result)
    for secret in ("made-up-token-8842xyz", "made-up-key-5521abc", "made-up-npm-7719qrs", "made-up-nuget-pass"):
        assert secret not in text
    assert [f["ruleId"] for f in result["findings"]].count("WEB-SEC-001") == 4
    assert "secrets.OTHER" in result["stored"]


def test_a_short_sign_in_password_is_hidden_only_where_it_is_compared():
    result = scan({"login.js": 'const title = "cat1 shop";\nif (password === "cat1") return admin;', "index.html": "<p>x</p>"})
    doc = json.loads(result["stored"])
    stored = next(f for f in doc["files"] if f["path"] == "login.js")["text"]
    assert 'password === "***redacted***"' in stored and 'const title = "cat1 shop"' in stored
    assert {"WEB-BD-001", "WEB-SEC-001"} <= {f["ruleId"] for f in result["findings"]}


def test_outside_addresses_are_listed_for_a_supplier_review():
    result = scan({"a.js": "fetch('https://api.payments.test/v1'); const ns = 'http://www.w3.org/2000/svg';"})
    assert result["metadata"]["Outside addresses named in the files"] == "api.payments.test"
