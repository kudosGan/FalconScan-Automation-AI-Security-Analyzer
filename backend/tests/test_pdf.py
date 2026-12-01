import pathlib
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import pytest
from fastapi.testclient import TestClient

import main
import pdf

HTML = "<!doctype html><html><body><h1>Security Assessment Report</h1><p>Hello</p><script>document.title='x'</script></body></html>"
needs_browser = pytest.mark.skipif(pdf.find_browser() is None, reason="no Edge or Chrome installed")


@needs_browser
def test_html_becomes_a_pdf():
    try:
        data = pdf.html_to_pdf(HTML)
    except RuntimeError:
        pytest.fail(f"browser said: {pdf.last_problem}", pytrace=False)
    assert data.startswith(b"%PDF") and len(data) > 1000


@needs_browser
def test_pdf_endpoint_returns_a_pdf_file():
    r = TestClient(main.app).post("/report/pdf", json={"html": HTML})
    assert r.status_code == 200 and r.headers["content-type"] == "application/pdf" and r.content.startswith(b"%PDF")


def test_missing_browser_is_a_clear_error(monkeypatch):
    monkeypatch.setattr(pdf, "find_browser", lambda: None)
    r = TestClient(main.app).post("/report/pdf", json={"html": HTML})
    assert r.status_code == 501 and "Print > Save as PDF" in r.json()["detail"]


def test_oversized_report_is_refused(monkeypatch):
    monkeypatch.setattr(pdf, "MAX_HTML_BYTES", 10)
    assert TestClient(main.app).post("/report/pdf", json={"html": HTML}).status_code == 413


def test_browser_override_must_exist(monkeypatch):
    monkeypatch.setenv("FALCON_BROWSER", "C:/nope/browser.exe")
    assert pdf.find_browser() is None


def test_page_is_locked_down_before_printing():
    out = pdf.lock_down("<html><head><title>x</title></head><body><script>alert(1)</script></body></html>")
    assert "Content-Security-Policy" in out and "default-src 'none'" in out and out.index("Content-Security-Policy") < out.index("<script>")
    assert "Content-Security-Policy" in pdf.lock_down("<p>no head at all</p>")


@pytest.mark.parametrize("hostile", [
    "<!-- <head> --><html><body><script>x()</script>", "<html><script>var a = '<head>';</script>", "<textarea><head></textarea>",
    "<!doctype html><!-- <head> -->", "\ufeff  <!DOCTYPE html><html><head></head>"])
def test_the_page_rule_comes_before_anything_the_report_contains(hostile):
    assert pdf.lock_down(hostile).startswith('<!doctype html><meta charset="utf-8"><meta http-equiv="Content-Security-Policy"')


def test_redirect_tags_in_a_report_are_disabled():
    out = pdf.lock_down("<head><META HTTP-EQUIV='refresh' content='0;url=file:///etc/passwd'></head>")
    assert out.lower().count("http-equiv") == 1 and "data-removed='refresh'" in out


@needs_browser
@pytest.mark.parametrize("case", ["comment", "frame_file", "redirect_file", "redirect_web", "string"])
def test_a_hostile_report_reaches_nothing(case, tmp_path, monkeypatch):
    """A small server on this computer records anything the printing browser asks for, including from a made-up local file.
    The browser's web block is switched off here: it would also hide the sign that a local file had been opened, so the page
    rules are tested on their own."""
    monkeypatch.setattr(pdf, "_CONTAINMENT", [])
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.path)
            self.send_response(200)
            self.end_headers()

        def log_message(self, *a):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_address[1]}"
    private = tmp_path / "private.html"
    private.write_text(f"<img src='{url}/local-file-was-opened'>", encoding="utf-8")
    html = {
        "comment": f"<!-- <head> --><html><body><img src='{url}/img'><iframe src='{url}/frame'></iframe><script>new Image().src='{url}/script'</script>",
        "frame_file": f"<!-- <head> --><iframe src='{private.as_uri()}'></iframe>",
        "redirect_file": f"<head><meta http-equiv='refresh' content='0;url={private.as_uri()}'></head>",
        "redirect_web": f"<head><meta http-equiv='refresh' content='0;url={url}/redirected'></head>",
        "string": f"<script>var s = '<head>';</script><img src='{url}/img'><iframe src='{private.as_uri()}'></iframe>",
    }[case]
    try:
        try:
            assert pdf.html_to_pdf(html + "<p>report</p>").startswith(b"%PDF")
        except RuntimeError:
            pytest.fail(f"browser said: {pdf.last_problem}", pytrace=False)
    finally:
        server.shutdown()
    assert [p for p in seen if p != "/favicon.ico"] == []


@needs_browser
def test_the_browser_web_block_works_without_the_page_rules(monkeypatch):
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.path)
            self.send_response(200)
            self.end_headers()

        def log_message(self, *a):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_address[1]}"
    monkeypatch.setattr(pdf, "lock_down", lambda html: html)
    try:
        try:
            pdf.html_to_pdf(f"<img src='{url}/img'><iframe src='{url}/frame'></iframe><p>report</p>")
        except RuntimeError:
            pytest.fail(f"browser said: {pdf.last_problem}", pytrace=False)
    finally:
        server.shutdown()
    assert [p for p in seen if p != "/favicon.ico"] == []
