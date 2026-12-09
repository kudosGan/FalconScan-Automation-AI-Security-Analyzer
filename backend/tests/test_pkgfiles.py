"""Package files of Python, Java, Go, Ruby, PHP and Rust projects. OSV.dev is replaced by a stand-in; nothing leaves the computer."""
import json

import pytest

import sbom
import vulnlib
import webscan
from test_vulnlib import FakeOsv, names, project

REQUIREMENTS = """# Panda Test shop
-r other.txt
-e .
flask==2.0.1
Django[argon2]==3.2.4 ; python_version >= "3.8" \\
    --hash=sha256:abc
requests>=2.0
numpy==1.*
pkg-with-range==1.0,<2
mine @ git+https://example.test/mine.git
urllib3===1.26.5  # pinned
"""
PIPFILE_LOCK = json.dumps({"default": {"flask": {"version": "==2.0.1", "index": "pypi"}, "inner": {"version": "==1.0", "index": "private"},
                                       "local": {"path": "./local"}, "gitdep": {"git": "https://example.test/g.git", "ref": "abc"}},
                           "develop": {"pytest": {"version": "==7.0.0"}}})
POETRY_LOCK = """[[package]]
name = "flask"
version = "2.0.1"

[[package]]
name = "fromgit"
version = "0.1.0"
[package.source]
type = "git"
url = "https://example.test/x.git"

[[package]]
name = "inhouse"
version = "3.0.0"
[package.source]
type = "legacy"
url = "https://packages.mycompany.test/simple"
"""
UV_LOCK = """[[package]]
name = "flask"
version = "2.0.1"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "shop"
version = "0.1.0"
source = { virtual = "." }

[[package]]
name = "inhouse"
version = "3.0.0"
source = { registry = "https://packages.mycompany.test/simple" }
"""
POM = """<project>
  <properties><log4j.version>2.14.1</log4j.version></properties>
  <dependencyManagement><dependencies>
    <dependency><groupId>org.bom</groupId><artifactId>bom</artifactId><version>9.0</version><type>pom</type><scope>import</scope></dependency>
  </dependencies></dependencyManagement>
  <dependencies>
    <dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>${log4j.version}</version></dependency>
    <dependency><groupId>com.example</groupId><artifactId>unversioned</artifactId></dependency>
    <dependency><groupId>com.example</groupId><artifactId>loose</artifactId><version>${missing}</version></dependency>
    <!-- <dependency><groupId>old</groupId><artifactId>gone</artifactId><version>1.0</version></dependency> -->
  </dependencies>
  <build><plugins><plugin><dependencies>
    <dependency><groupId>tool</groupId><artifactId>plugin-only</artifactId><version>1.0</version></dependency>
  </dependencies></plugin></plugins></build>
</project>"""
GRADLE_LOCK = "# lock\norg.springframework:spring-core:5.3.0=compileClasspath,runtimeClasspath\nempty=annotationProcessor\n"
GRADLE_BUILD = """plugins { id 'java' }
dependencies {
    implementation 'com.google.guava:guava:30.0-jre'
    api("org.yaml:snakeyaml:1.26")
    // implementation 'old:gone:1.0'
    testImplementation "junit:junit:4.+"
}"""
GO_MOD = """module example.test/shop

go 1.21

require (
	github.com/gin-gonic/gin v1.7.0
	golang.org/x/text v0.3.5 // indirect
	example.test/localthing v0.0.0
)

require github.com/pkg/errors v0.9.1

replace example.test/localthing => ../localthing
replace github.com/gin-gonic/gin v1.7.0 => github.com/fork/gin v1.7.1
"""
GEMFILE_LOCK = """GEM
  remote: https://rubygems.org/
  specs:
    nokogiri (1.15.4-x86_64-linux)
      racc (~> 1.4)
    rails (6.0.0)

GIT
  remote: https://example.test/own.git
  specs:
    own (1.0.0)

GEM
  remote: https://gems.mycompany.test/
  specs:
    inhouse (2.0.0)

DEPENDENCIES
  rails (= 6.0.0)
"""
COMPOSER_LOCK = json.dumps({"packages": [{"name": "monolog/monolog", "version": "v2.0.0", "dist": {"type": "zip"}},
                                          {"name": "mine/local", "version": "1.0.0", "dist": {"type": "path"}},
                                          {"name": "x/branch", "version": "dev-main"}],
                            "packages-dev": [{"name": "phpunit/phpunit", "version": "9.5.0"}]})
CARGO_LOCK = """[[package]]
name = "shop"
version = "0.1.0"

[[package]]
name = "serde"
version = "1.0.100"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "gitdep"
version = "0.2.0"
source = "git+https://example.test/g.git#abc"

[[package]]
name = "inhouse"
version = "0.3.0"
source = "registry+https://crates.mycompany.test/index"
"""


@pytest.mark.parametrize("files,expected", [
    ({"requirements.txt": REQUIREMENTS}, {("PyPI", "flask", "2.0.1"), ("PyPI", "Django", "3.2.4"), ("PyPI", "urllib3", "1.26.5")}),
    ({"api/requirements-dev.txt": "pytest==7.0.0\n"}, {("PyPI", "pytest", "7.0.0")}),
    ({"Pipfile.lock": PIPFILE_LOCK}, {("PyPI", "flask", "2.0.1"), ("PyPI", "pytest", "7.0.0")}),
    ({"poetry.lock": POETRY_LOCK}, {("PyPI", "flask", "2.0.1")}),
    ({"uv.lock": UV_LOCK}, {("PyPI", "flask", "2.0.1")}),
    ({"pom.xml": POM}, {("Maven", "org.apache.logging.log4j:log4j-core", "2.14.1")}),
    ({"gradle.lockfile": GRADLE_LOCK}, {("Maven", "org.springframework:spring-core", "5.3.0")}),
    ({"app/build.gradle": GRADLE_BUILD}, {("Maven", "com.google.guava:guava", "30.0-jre"), ("Maven", "org.yaml:snakeyaml", "1.26")}),
    ({"go.mod": GO_MOD}, {("Go", "github.com/fork/gin", "1.7.1"), ("Go", "golang.org/x/text", "0.3.5"), ("Go", "github.com/pkg/errors", "0.9.1")}),
    ({"Gemfile.lock": GEMFILE_LOCK}, {("RubyGems", "nokogiri", "1.15.4"), ("RubyGems", "rails", "6.0.0")}),
    ({"composer.lock": COMPOSER_LOCK}, {("Packagist", "monolog/monolog", "2.0.0"), ("Packagist", "phpunit/phpunit", "9.5.0")}),
    ({"Cargo.lock": CARGO_LOCK}, {("crates.io", "serde", "1.0.100")}),
])
def test_exact_versions_are_read_from_each_kind_of_file(files, expected):
    assert names(project(files)) == expected


def test_packages_from_other_registries_are_held_back_not_sent():
    content = project({"poetry.lock": POETRY_LOCK, "Gemfile.lock": GEMFILE_LOCK, "Cargo.lock": CARGO_LOCK})
    held = {tuple(p) for p in content["privateList"]}
    assert held == {("PyPI", "inhouse", "3.0.0"), ("RubyGems", "inhouse", "2.0.0"), ("crates.io", "inhouse", "0.3.0")}
    assert not any(p[1] == "inhouse" for p in content["packages"])


def test_a_file_that_cannot_be_read_is_reported_and_the_rest_still_counts():
    content = project({"poetry.lock": "not [ toml", "Cargo.lock": CARGO_LOCK, "composer.lock": "{broken"})
    assert names(content) == {("crates.io", "serde", "1.0.100")}
    assert sorted(content["packageProblems"]) == ["composer.lock could not be read", "poetry.lock could not be read"]


def test_environment_folders_are_not_read():
    content = project({"requirements.txt": "flask==2.0.1\n", ".venv/lib/site-packages/x/requirements.txt": "evil==1.0\n", "venv/requirements.txt": "evil==1.0\n"})
    assert names(content) == {("PyPI", "flask", "2.0.1")}


def test_the_lookup_sends_the_names_osv_uses_and_reports_the_flaw(monkeypatch):
    monkeypatch.delenv("FALCON_LIBRARY_LOOKUP", raising=False)
    monkeypatch.delenv("FALCON_LIBRARY_PRIVATE_PREFIXES", raising=False)
    monkeypatch.setenv("FALCON_KEV_LOOKUP", "off")
    fake = FakeOsv({"org.apache.logging.log4j:log4j-core": ["GHSA-jfh8-c2jp-5v3q"], "flask": ["PYSEC-2023-62"]},
                   {"GHSA-jfh8-c2jp-5v3q": {"summary": "Remote code execution in Log4j", "database_specific": {"severity": "CRITICAL"},
                                            "affected": [{"package": {"ecosystem": "Maven", "name": "org.apache.logging.log4j:log4j-core"},
                                                          "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "2.15.0"}]}]}]},
                    "PYSEC-2023-62": {"summary": "Cookie leak", "database_specific": {}}})
    monkeypatch.setattr(vulnlib, "_call", fake)
    content = project({"pom.xml": POM, "requirements.txt": REQUIREMENTS}, libraryLookup=True)
    findings = []
    steps: list = []
    webscan._check_libraries(content, lambda *a: findings.append(a), steps)
    sent = {(q["package"]["ecosystem"], q["package"]["name"], q["version"]) for url, payload in fake.calls if payload for q in payload["queries"]}
    assert ("Maven", "org.apache.logging.log4j:log4j-core", "2.14.1") in sent and ("PyPI", "flask", "2.0.1") in sent
    by_name = {f[3].split(" ")[0]: f for f in findings if f[1] == "WEB-LIB-001"}
    log4j = by_name["org.apache.logging.log4j:log4j-core"]
    assert log4j[0] == "High" and "fixed in 2.15.0" in log4j[3] and "(Maven)" in log4j[3]
    assert "flask" in by_name


def test_the_parts_list_uses_the_right_package_addresses():
    content = project({"pom.xml": POM, "go.mod": GO_MOD, "requirements.txt": "flask==2.0.1\n", "composer.lock": COMPOSER_LOCK,
                       "Gemfile.lock": GEMFILE_LOCK, "Cargo.lock": CARGO_LOCK})
    bom = sbom.build("Panda Test Shop", [content])["bom"]
    purls = {c["purl"] for c in bom["components"] if "purl" in c}
    assert {"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "pkg:golang/github.com/pkg/errors@v0.9.1", "pkg:pypi/flask@2.0.1",
            "pkg:composer/monolog/monolog@2.0.0", "pkg:gem/rails@6.0.0", "pkg:cargo/serde@1.0.100"} <= purls
    maven = next(c for c in bom["components"] if c["name"] == "log4j-core")
    assert maven["group"] == "org.apache.logging.log4j"
