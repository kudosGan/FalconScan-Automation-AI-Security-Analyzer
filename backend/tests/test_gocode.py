"""Go web code checks (net/http, Gin, Echo). Made-up Panda Test code only; nothing is built or run."""
import io
import pathlib
import zipfile

import pytest

import dispatch
import webscan

SAMPLES = pathlib.Path(__file__).resolve().parents[2] / "samples" / "go"


def scan(files: dict):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for path, text in files.items():
            z.writestr(path, text)
    content = webscan.read_project_zip("g.zip", buf.getvalue())["flows"][0]["content"]
    return dispatch.scan_any("g - web code.json", content)["findings"]


def ids(findings) -> set:
    return {f["ruleId"] for f in findings}


def go(body: str, imports: str = '"net/http"') -> set:
    return ids(scan({"main.go": f"package main\n\nimport (\n\t{imports}\n)\n\n{body}\n"}))


def test_the_risky_sample_shows_every_kind_of_problem():
    found = ids(scan({"main.go": (SAMPLES / "risky" / "main.go").read_text()}))
    assert {"WEB-SQL-001", "WEB-BD-002", "WEB-BD-001", "WEB-API-004", "WEB-NET-002", "WEB-CODE-003", "WEB-CODE-007", "WEB-JS-002",
            "WEB-API-002", "WEB-CODE-008", "WEB-CODE-005", "WEB-CODE-006", "WEB-CODE-004", "WEB-CORS-001", "WEB-API-003", "WEB-SEC-001"} <= found


def test_the_fixed_sample_is_clean():
    assert scan({"main.go": (SAMPLES / "fixed" / "main.go").read_text()}) == []


def test_request_data_is_followed_through_short_declarations():
    body = ('func h(w http.ResponseWriter, r *http.Request) {\n\tid := r.URL.Query().Get("id")\n\tq := fmt.Sprintf("SELECT * FROM t WHERE id = %s", id)\n'
            '\tdb.Query(q)\n}')
    assert "WEB-SQL-001" in go(body)


def test_atoi_ends_the_trace():
    body = ('func h(w http.ResponseWriter, r *http.Request) {\n\tn, _ := strconv.Atoi(r.FormValue("n"))\n'
            '\tq := fmt.Sprintf("SELECT * FROM t LIMIT %d", n)\n\tdb.Query(q)\n}')
    found = go(body)
    assert "WEB-SQL-001" not in found and "WEB-SQL-002" in found


def test_decoded_json_bodies_are_request_data():
    body = ('func h(w http.ResponseWriter, r *http.Request) {\n\tvar in struct{ URL string }\n\tjson.NewDecoder(r.Body).Decode(&in)\n'
            '\thttp.Get(in.URL)\n}')
    assert "WEB-API-004" in go(body)


@pytest.mark.parametrize("call,flagged", [('exec.Command("ping", "-c", "1", host)', False),
                                          ('exec.Command("sh", "-c", "ping "+host)', True),
                                          ('exec.Command(host)', True)])
def test_commands(call, flagged):
    body = f'func h(w http.ResponseWriter, r *http.Request) {{\n\thost := r.FormValue("host")\n\t{call}.Run()\n}}'
    assert ("WEB-BD-002" in go(body)) == flagged


def test_gin_closures_inside_main_are_followed():
    body = ('func main() {\n\tr := gin.New()\n\tr.Use(authRequired())\n\tr.GET("/f", func(c *gin.Context) {\n'
            '\t\tc.File("/srv/" + c.Query("name"))\n\t})\n}')
    assert "WEB-CODE-003" in go(body, '"github.com/gin-gonic/gin"')


def test_math_rand_only_counts_for_secrets():
    assert "WEB-CODE-006" not in go('func roll() int {\n\tdice := rand.Intn(6)\n\treturn dice\n}', '"math/rand"')
    assert "WEB-CODE-006" in go('func newSession() int {\n\tsessionKey := rand.Int63()\n\treturn int(sessionKey)\n}', '"math/rand"')


def test_jwt_parse_needs_a_method_check():
    unchecked = 'func v(s string) { jwt.Parse(s, func(t *jwt.Token) (interface{}, error) { return key, nil }) }'
    checked = ('func v(s string) { jwt.Parse(s, func(t *jwt.Token) (interface{}, error) { return key, nil }, '
               'jwt.WithValidMethods([]string{"RS256"})) }')
    assert "WEB-API-002" in go(unchecked, '"github.com/golang-jwt/jwt/v5"') and "WEB-API-002" not in go(checked, '"github.com/golang-jwt/jwt/v5"')


def test_go_tests_are_checked_for_secrets_only():
    assert scan({"main_test.go": 'package main\nfunc TestX(t *testing.T) { exec.Command("sh", "-c", os.Args[1]) }\n'}) == []


def test_comments_are_not_judged():
    assert go('// InsecureSkipVerify: true\n/* exec.Command("sh", "-c", r.FormValue("x")) */\nfunc main() {}') == set()
