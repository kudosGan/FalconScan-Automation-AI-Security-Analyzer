"""PHP web code checks (plain PHP, Laravel, WordPress) and Blade templates. Made-up Panda Test code only; nothing is run."""
import io
import json
import os
import pathlib
import zipfile

import pytest

import dispatch
import webscan

SAMPLES = pathlib.Path(__file__).resolve().parents[2] / "samples" / "php"


def scan(files: dict):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for path, text in files.items():
            z.writestr(path, text)
    content = webscan.read_project_zip("p.zip", buf.getvalue())["flows"][0]["content"]
    return dispatch.scan_any("p - web code.json", content)["findings"], content


def ids(findings) -> set:
    return {f["ruleId"] for f in findings}


def sample(kind: str) -> dict:
    base = SAMPLES / kind
    return {str(p.relative_to(base)).replace(os.sep, "/"): p.read_text() for p in base.rglob("*") if p.is_file()}


def php(code: str) -> set:
    return ids(scan({"x.php": "<?php\n" + code + "\n"})[0])


def test_the_risky_sample_shows_every_kind_of_problem():
    found, content = scan(sample("risky"))
    assert {"WEB-SQL-001", "WEB-BD-002", "WEB-BD-001", "WEB-CODE-001", "WEB-API-004", "WEB-NET-002", "WEB-CODE-003", "WEB-CODE-007",
            "WEB-JS-002", "WEB-CODE-010", "WEB-CODE-008", "WEB-CODE-005", "WEB-CODE-006", "WEB-CODE-004", "WEB-CORS-001", "WEB-API-003",
            "WEB-SEC-001"} <= ids(found)
    assert "PandaTestFakeDbPass77" not in json.dumps(content)


def test_the_fixed_sample_is_clean():
    assert scan(sample("fixed"))[0] == []


def test_interpolated_and_joined_request_data_reach_the_query():
    assert "WEB-SQL-001" in php('$n = $_GET["n"];\n$db->query("SELECT * FROM t WHERE n = \'$n\'");')
    assert "WEB-SQL-001" in php('$q = "SELECT * FROM t WHERE n = \'" . $_POST["n"] . "\'";\nmysqli_query($c, $q);')


@pytest.mark.parametrize("code", [
    '$id = (int) $_GET["id"];\n$db->query("SELECT * FROM t WHERE id = $id");',
    '$id = intval($_GET["id"]);\n$db->query("SELECT * FROM t WHERE id = " . $id);',
])
def test_casting_to_a_number_ends_the_trace(code):
    assert "WEB-SQL-001" not in php(code)


def test_cleaners_inside_a_joined_string_count():
    assert php('echo "<p>" . htmlspecialchars($_GET["q"]) . "</p>";') == set()
    assert php('echo "<p>" . $_GET["q"] . "</p>";') == {"WEB-JS-002"}


def test_allow_list_lookups_are_safe_but_direct_includes_are_not():
    assert "WEB-BD-002" not in php('$pages = ["a" => "a.php"];\ninclude($pages[$_GET["p"]]);')
    assert "WEB-BD-002" in php('include($_GET["p"] . ".php");')


@pytest.mark.parametrize("code,flagged", [('unserialize($_COOKIE["c"]);', True),
                                          ('unserialize($_COOKIE["c"], ["allowed_classes" => false]);', False)])
def test_unserialize(code, flagged):
    assert ("WEB-CODE-001" in php(code)) == flagged


def test_functions_are_separate_blocks():
    code = ('function a() { $v = $_GET["v"]; return $v; }\n'
            'function b() { $v = "fixed"; system("echo " . $v); }')
    found = php(code)
    assert "WEB-BD-002" not in found and "WEB-CODE-011" in found


def test_laravel_routes_inside_an_auth_group_are_fine():
    open_routes, _ = scan({"routes/api.php": "<?php\nRoute::post('/orders', [O::class, 'store']);\n"})
    guarded, _ = scan({"routes/api.php": "<?php\nRoute::middleware('auth:sanctum')->group(function () {\n  Route::post('/orders', [O::class, 'store']);\n});\n"})
    assert "WEB-API-003" in ids(open_routes) and "WEB-API-003" not in ids(guarded)


def test_blade_raw_output():
    found, _ = scan({"resources/views/a.blade.php": "<p>{{ $name }}</p>\n<div>{!! $bio !!}</div>\n{!! csrf_field() !!}\n"})
    assert [f["ruleId"] for f in found] == ["WEB-JS-002"] and "$bio" in found[0]["detail"]


@pytest.mark.parametrize("name,flagged", [(".env", True), (".env.example", False)])
def test_env_debug(name, flagged):
    found, _ = scan({name: "APP_DEBUG=true\n", "index.php": "<?php echo 1;\n"})
    assert ("WEB-CODE-004" in ids(found)) == flagged


def test_comments_are_not_judged():
    assert php('// system($_GET["c"]);\n# eval($_POST["x"]);\n/* unserialize($_GET["y"]); */') == set()
