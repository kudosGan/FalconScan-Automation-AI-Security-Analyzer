"""Web application scanning: project code and read-only checks of a running site. All projects, sites and keys here are made up."""
import base64
import datetime
import io
import ipaddress
import json
import socket
import ssl
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from fastapi.testclient import TestClient

import dispatch
import falconscan
import fixer
import gate
import main
import scheduler
import store
import webfetch
import webscan

SECRET = "Zx9-made-up-Secret-Value-42"
DB_PASSWORD = "FakeDbPass9981"


def zip_of(files: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, content in files.items():
            z.writestr(name, content)
    return buf.getvalue()


RISKY = {
    "app/package.json": '{"dependencies": {"next": "14.0.0", "react": "18.0.0"}}',
    "app/package-lock.json": "{}",
    "app/.env.local": f"API_SECRET={SECRET}\nNEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY=pk_test_visible_by_design\nDATABASE_URL=postgres://app:{DB_PASSWORD}@db.internal/app\n",
    "app/next.config.js": "module.exports = { productionBrowserSourceMaps: true, images: { dangerouslyAllowSVG: true } }",
    "app/components/Comment.tsx": "export default ({ html }) => <div dangerouslySetInnerHTML={{ __html: html }} />",
    "app/components/Link.jsx": "export default () => <a href={`javascript:run(${x})`}>go</a>",
    "app/lib/client.ts": "const key = process.env.NEXT_PUBLIC_ADMIN_SECRET;\nfetch('http://api.partner-site.net/v1');\nconst agent = { rejectUnauthorized: false };\n",
    "app/public/index.html": '<script src="https://cdn.somewhere.net/lib.js"></script><svg xmlns="http://www.w3.org/2000/svg"></svg>',
    "app/public/widget.js": "eval(input); box.innerHTML = value; localStorage.setItem('authToken', t); parent.postMessage(data, '*');",
    "app/app/api/orders/route.ts": "export async function POST(req) { return save(await req.json()) }",
    "app/server.js": "app.use(cors())",
    "app/node_modules/bad/index.js": "eval(x)",
    "app/.next/static/chunk.js": "eval(x)",
}


def source(files=RISKY):
    got = webscan.read_project_zip("shop.zip", zip_of(files))
    return got, (got["flows"][0] if got["flows"] else None)


def rules_of(result):
    return {f["ruleId"] for f in result["findings"]}


def test_a_react_and_next_project_is_scanned_without_libraries_or_build_output():
    got, doc = source()
    result = dispatch.scan_any(doc["filename"], doc["content"])
    assert rules_of(result) == {"WEB-SEC-001", "WEB-ENV-001", "WEB-NET-001", "WEB-NET-002", "WEB-JS-001", "WEB-JS-002", "WEB-JS-003", "WEB-JS-004",
                                "WEB-REACT-001", "WEB-REACT-002", "WEB-NEXT-001", "WEB-NEXT-002", "WEB-CORS-001", "WEB-HTML-001"}
    paths = [f["path"] for f in doc["content"]["files"]]
    assert not [p for p in paths if "node_modules" in p or ".next/" in p]
    assert {"node_modules/", ".next/"} <= {s["file"] for s in got["skipped"]}
    assert result["metadata"]["Framework seen"] == "Next.js" and result["metadata"]["Library vulnerabilities"].startswith("Not checked")
    assert not any("w3.org" in f["detail"] or "PUBLISHABLE" in f["detail"] for f in result["findings"])


def test_secrets_are_removed_before_anything_is_stored_or_shown():
    got, doc = source()
    for text in (json.dumps(got), json.dumps(dispatch.scan_any(doc["filename"], doc["content"]))):
        assert SECRET not in text and DB_PASSWORD not in text
    env = next(f for f in doc["content"]["files"] if f["path"].endswith(".env.local"))
    assert env["secretLines"] == [1, 3] and "pk_test_visible_by_design" in env["text"]


def test_safe_code_has_no_findings():
    _, doc = source({
        "src/App.tsx": "import DOMPurify from 'dompurify';\nexport const A = ({h}) => <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(h) }} />;\n"
                       "const url = process.env.NEXT_PUBLIC_API_URL; // eval(x) in a comment\nfetch('http://localhost:3000/api');\n",
        "app/api/items/route.ts": "import { getServerSession } from 'next-auth';\nexport async function POST() { const s = await getServerSession(); }",
        "app/api/health/route.ts": "export async function GET() { return Response.json({ok: true}) }",
        "index.html": '<script src="/main.js"></script><script src="https://cdn.x.net/a.js" integrity="sha384-abc" crossorigin></script>',
        ".env.example": "API_SECRET=\nDATABASE_URL=${DATABASE_URL}\nTOKEN=<your token>\n",
        "styles.css": "body { background: url('/a.png'); }",
        "src/Login.tsx": '<input type="password" autoComplete={isNew ? "new-password" : "current-password"} />',
        "dist-site/assets/app.js": "eval(x)",
    })
    assert dispatch.scan_any(doc["filename"], doc["content"])["findings"] == []


def test_a_project_with_no_source_is_not_called_clean():
    got, doc = source({"dist/index.js": "eval(x)", "readme.md": "hi", "package.json": "{}"})
    assert doc is None and got["warning"] == webscan.NOTHING_READ


def test_too_large_a_file_is_reported_and_too_large_a_project_is_refused(monkeypatch):
    monkeypatch.setattr(webscan, "MAX_FILE_BYTES", 100)
    _, doc = source({"a.js": "const a = 1;", "big.js": "x" * 500})
    result = dispatch.scan_any(doc["filename"], doc["content"])
    assert rules_of(result) == {"WEB-COV-001"} and "big.js" in result["findings"][0]["detail"]
    monkeypatch.setattr(webscan, "MAX_TOTAL_BYTES", 20)
    with pytest.raises(ValueError, match="Nothing was scanned"):
        source({"a.js": "const a = 1;", "b.js": "const b = 2;"})


def test_command_line_scans_a_code_folder_before_release(tmp_path, capsys):
    for name, text in RISKY.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    assert falconscan.main(["--web-code", str(tmp_path / "app")]) == 1
    out = capsys.readouterr().out
    assert "WEB-SEC-001" in out and SECRET not in out
    assert falconscan.main(["--web-code", str(tmp_path / "missing")]) == 2


# ---- the address guard ------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("url", ["http://127.0.0.1/", "http://localhost:8000/", "http://10.0.0.5/", "http://192.168.1.1/", "http://172.16.0.1/",
                                 "http://[::1]/", "http://[::ffff:127.0.0.1]/", "http://2130706433/", "http://100.64.0.1/", "http://[fd00::1]/",
                                 "http://[64:ff9b::7f00:1]/", "http://[2002:0a00:0005::1]/"])
def test_private_and_local_addresses_are_refused_by_default(url, monkeypatch):
    monkeypatch.delenv("FALCON_WEB_PRIVATE_HOSTS", raising=False)
    with pytest.raises(webfetch.FetchError):
        webfetch.Session().get(url)


@pytest.mark.parametrize("url,host", [("http://169.254.169.254/latest/meta-data/", "169.254.169.254"), ("http://[fe80::1]/", "fe80::1"),
                                      ("http://100.100.100.200/", "100.100.100.200"), ("http://0.0.0.0/", "0.0.0.0"), ("http://168.63.129.16/", "168.63.129.16"),
                                      ("http://[64:ff9b::a9fe:a9fe]/", "64:ff9b::a9fe:a9fe")])
def test_metadata_and_link_local_addresses_are_refused_even_when_listed(url, host, monkeypatch):
    monkeypatch.setenv("FALCON_WEB_PRIVATE_HOSTS", host)
    with pytest.raises(webfetch.FetchError, match="never scanned"):
        webfetch.Session().get(url)


@pytest.mark.parametrize("url", ["ftp://example.com/", "file:///etc/passwd", "gopher://x/", "http://user:pw@example.com/", "http://exa mple.com/",
                                 "http://example.com:99999/", "//example.com/", "javascript:alert(1)", ""])
def test_other_kinds_of_address_are_refused(url):
    with pytest.raises(webfetch.FetchError):
        webfetch.parse(url)


def test_a_name_that_gives_any_private_address_is_refused(monkeypatch):
    answers = [(socket.AF_INET, 1, 6, "", ("93.184.216.34", 80)), (socket.AF_INET, 1, 6, "", ("127.0.0.1", 80))]
    monkeypatch.setattr(webfetch.socket, "getaddrinfo", lambda *a, **k: answers)
    with pytest.raises(webfetch.FetchError, match="private or local"):
        webfetch.resolve("sneaky.test", 80)


def test_redirects_stay_on_the_same_site():
    assert webfetch.same_site("http://a.test/", "https://a.test/x") and webfetch.same_site("https://a.test/", "https://www.a.test/")
    assert not webfetch.same_site("https://a.test/", "http://a.test/") and not webfetch.same_site("https://a.test/", "https://b.test/")
    assert not webfetch.same_site("http://a.test/", "http://a.test:6379/") and not webfetch.same_site("https://a.test/", "http://127.0.0.1/")


def test_stored_addresses_lose_their_query():
    assert webfetch.shown("https://a.test/p?token=abc#x") == "https://a.test/p"


# ---- a made-up site running on this computer ----------------------------------------------------------------------------

BAD_SITE = {
    "/": (200, {"Content-Type": "text/html", "Server": "nginx/1.2.3", "X-Powered-By": "Express", "Set-Cookie": "sessionid=COOKIEVALUE123; Path=/"},
          '<html><script src="/app.js"></script><script src="https://cdn.elsewhere.net/x.js"></script><script src="/@vite/client"></script>'
          '<form action="http://old.example.net/login" method="post"><input type="password" name="p"></form></html>'),
    "/app.js": (200, {"Content-Type": "application/javascript"}, f'const apiKey = "{SECRET}";\n//# sourceMappingURL=app.js.map'),
    "/app.js.map": (200, {"Content-Type": "application/json"}, '{"version":3,"sources":["a.ts"],"mappings":""}'),
    "/.env": (200, {"Content-Type": "text/plain"}, f"DB_PASSWORD={DB_PASSWORD}\n"),
    "/.git/HEAD": (200, {"Content-Type": "text/plain"}, "ref: refs/heads/main\n"),
}
GOOD_SITE = {"/": (200, {"Content-Type": "text/html", "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'", "X-Content-Type-Options": "nosniff",
                         "Referrer-Policy": "no-referrer", "Set-Cookie": "sessionid=abc; Secure; HttpOnly; SameSite=Lax"}, "<html>hello</html>")}


@pytest.fixture
def serve(monkeypatch):
    servers, seen = [], []

    def start(pages, cors_echo=False, context=None):
        class Handler(BaseHTTPRequestHandler):
            server_version, sys_version = "web", ""            # no version number in the Server header

            def do_GET(self):
                seen.append((self.command, self.path, dict(self.headers)))
                status, headers, body = pages.get(self.path.split("?")[0], (404, {"Content-Type": "text/html"}, "<html>not found</html>"))
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                if cors_echo and self.headers.get("Origin"):
                    self.send_header("Access-Control-Allow-Origin", self.headers["Origin"])
                    self.send_header("Access-Control-Allow-Credentials", "true")
                self.end_headers()
                self.wfile.write(body.encode())

            def log_message(self, *a):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        server.handle_error = lambda *a: None
        if context:
            server.socket = context.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        host = f"127.0.0.1:{server.server_port}"
        monkeypatch.setenv("FALCON_WEB_PRIVATE_HOSTS", host)
        return f"{'https' if context else 'http'}://{host}/", seen

    yield start
    for s in servers:
        s.shutdown()
        s.server_close()


def target(url, env="Production", **extra):
    return {"format": "web-site", "url": url, "environment": env, "phase": "After release", "authorized": True, **extra}


def test_a_weak_site_is_reported_and_nothing_secret_is_kept(serve):
    url, seen = serve(BAD_SITE, cors_echo=True)
    result = dispatch.scan_any("site.json", target(url + "?token=QUERYSECRET"))
    assert {"WEB-SITE-006", "WEB-SITE-008", "WEB-SITE-009", "WEB-SITE-010", "WEB-SITE-011", "WEB-SITE-012", "WEB-SITE-013", "WEB-SITE-015",
            "WEB-SITE-016", "WEB-SITE-017", "WEB-SITE-018", "WEB-HTML-001"} <= rules_of(result)
    # the page was asked for with the query, so look for the two private files on a request without it
    assert "WEB-SITE-019" in rules_of(result) and "WEB-SITE-001" in rules_of(result)
    text = json.dumps(result)
    for hidden in (SECRET, DB_PASSWORD, "COOKIEVALUE123", "QUERYSECRET"):
        assert hidden not in text
    assert {m for m, _, _ in seen} == {"GET"} and len(seen) <= webfetch.MAX_REQUESTS
    assert all("Cookie" not in h and "Authorization" not in h for _, _, h in seen)


def test_a_development_site_is_judged_as_development(serve):
    url, _ = serve(BAD_SITE)
    result = dispatch.scan_any("site.json", target(url, "Development"))
    by = {f["ruleId"]: f["severity"] for f in result["findings"]}
    assert by["WEB-SITE-001"] == "Low" and by["WEB-SITE-018"] == "Low" and "WEB-SITE-016" not in by and by["WEB-SITE-019"] == "High"
    assert result["metadata"]["Environment"] == "Development" and result["name"].endswith("(Development site)")


def test_a_well_set_up_page_only_reports_the_lack_of_encryption(serve):
    url, _ = serve(GOOD_SITE)
    result = dispatch.scan_any("site.json", target(url, "Development"))
    assert [(f["ruleId"], f["severity"]) for f in result["findings"] if f["ruleId"] != "WEB-SITE-012"] == [("WEB-SITE-001", "Low")]


def test_an_untrusted_certificate_is_reported_and_the_check_continues(serve, tmp_path):
    crypto = pytest.importorskip("cryptography")
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    who = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(who).issuer_name(who).public_key(key.public_key()).serial_number(1)
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=90))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False).sign(key, hashes.SHA256()))
    pem = tmp_path / "c.pem"
    pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM) + key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(pem)
    url, _ = serve(GOOD_SITE, context=context)
    result = dispatch.scan_any("site.json", target(url))
    assert {"WEB-SITE-003", "WEB-SITE-005"} <= rules_of(result)


def test_a_redirect_to_another_site_is_not_followed(serve):
    url, seen = serve({"/": (302, {"Location": "http://169.254.169.254/latest/"}, "")})
    with pytest.raises(ValueError, match="redirects to a different site"):
        dispatch.scan_any("site.json", target(url))
    assert len(seen) == 1


def test_permission_must_be_confirmed(serve):
    url, seen = serve(GOOD_SITE)
    for bad in ({**target(url), "authorized": False}, {**target(url), "authorized": "yes"}, {k: v for k, v in target(url).items() if k != "authorized"}):
        with pytest.raises(ValueError, match="permission"):
            dispatch.scan_any("site.json", bad)
    assert seen == []
    assert falconscan.main(["--web-url", url]) == 2 and seen == []


def test_a_site_that_cannot_be_checked_fails_the_gate(serve, monkeypatch, capsys):
    url, _ = serve({"/": (503, {"Content-Type": "text/html"}, "down")})
    results = gate.scan_items([{"file": "s.json", "content": target(url)}], None)
    verdict = gate.evaluate(results, {"failOn": "High"})
    assert results[0]["notScanned"] and "503" in results[0]["error"] and not verdict["passed"]
    assert falconscan.main(["--web-url", url, "--i-am-authorized"]) == 1
    assert "1 item(s) NOT scanned" in capsys.readouterr().out
    monkeypatch.delenv("FALCON_WEB_PRIVATE_HOSTS")
    blocked = gate.scan_items([{"file": "s.json", "content": target(url)}], None)
    assert blocked[0]["notScanned"] and "private or local" in blocked[0]["error"]


def test_a_schedule_visits_the_site_again_each_time(serve):
    pages = dict(GOOD_SITE)
    url, seen = serve(pages)
    store.save_application({"id": "w1", "name": "Shop", "flows": [{"filename": "shop (Development).json", "content": target(url, "Development")}]}, "alan")
    s = scheduler.create("Shop nightly", "application", "w1", 1440, "High", "alan")
    assert scheduler.run(s["id"])["lastStatus"] == "Gate passed"        # only the Low and Medium findings of a local http test site
    first = len(seen)
    pages["/.git/HEAD"] = (200, {"Content-Type": "text/plain"}, "ref: refs/heads/main\n")
    assert scheduler.run(s["id"])["lastStatus"].startswith("Gate failed") and len(seen) > first
    assert "WEB-SITE-019" in rules_of(store.list_assessments()[0]["response"]["results"][0])
    pages["/"] = (500, {}, "boom")
    assert "NOT scanned" in scheduler.run(s["id"])["lastStatus"]


def test_each_site_visit_is_recorded_in_the_audit_log(serve):
    import audit
    url, _ = serve(GOOD_SITE)
    client = TestClient(main.app)
    body = {"files": [{"filename": "live.json", "content": target(url + "?token=QUERYSECRET")}]}
    client.post("/scan/upload", json=body)
    client.post("/gate", json=body)
    entries = audit.entries(action="web.site.check")
    assert len(entries) == 2 and all("QUERYSECRET" not in e["target"] and e["target"].startswith("http://127.0.0.1") for e in entries)


# ---- the API --------------------------------------------------------------------------------------------------------------

def test_the_api_reads_code_and_scans_a_site_and_there_is_no_auto_fix(serve):
    client = TestClient(main.app)
    got = client.post("/web/extract", json={"filename": "shop.zip", "contentBase64": base64.b64encode(zip_of(RISKY)).decode()})
    assert got.status_code == 200 and SECRET not in got.text
    url, _ = serve(GOOD_SITE)
    r = client.post("/scan/upload", json={"files": [got.json()["flows"][0], {"filename": "live.json", "content": target(url)}]}).json()
    assert [x.get("error") for x in r["results"]] == [None, None]
    assert client.post("/web/extract", json={"filename": "x.zip", "contentBase64": base64.b64encode(b"junk").decode()}).status_code == 400
    with pytest.raises(ValueError, match="no automatic fix"):
        fixer.fix_flow("a.json", target(url), None)
