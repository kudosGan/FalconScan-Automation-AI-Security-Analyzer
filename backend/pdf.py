"""Turn a report's HTML into a PDF with the print engine of a browser already installed on this machine.

No Python PDF library is needed. Microsoft Edge ships with Windows; Chrome or Chromium also work. Set FALCON_BROWSER
to the browser's full path to choose one.

The HTML comes from whoever asks for a PDF, so it is treated as hostile. It must not be able to make the server's browser
open a file on the server or contact another address, because whatever it loads would appear in the PDF sent back:
  * a Content-Security-Policy that allows only inline styles and data: pictures is written BEFORE all of the given text. It is
    never inserted into that text, where a comment or a string could swallow it;
  * every "http-equiv" in the given text is disabled, because a redirect tag is not covered by the policy;
  * the browser also runs with web traffic sent to a closed port. (Turning scripts off in the browser also stops printing.)
"""
import logging
import os
import pathlib
import re
import shutil
import subprocess
import tempfile

MAX_HTML_BYTES = 15 * 1024 * 1024
TIMEOUT_SECONDS = 90
last_problem = ""          # what the browser said the last time it produced nothing (shown by the tests and the server log)

_CANDIDATES = [
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
]
_NAMES = ["msedge", "microsoft-edge", "google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome"]


def find_browser() -> str | None:
    chosen = os.environ.get("FALCON_BROWSER")
    if chosen:
        return chosen if pathlib.Path(chosen).is_file() else None
    for c in _CANDIDATES:
        if pathlib.Path(c).is_file():
            return c
    return next((p for n in _NAMES if (p := shutil.which(n))), None)


_POLICY = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:"
_CSP = f'<meta http-equiv="Content-Security-Policy" content="{_POLICY}">'


def lock_down(html: str) -> str:
    """Block scripts, redirects, frames and every load from outside in the page being printed."""
    # An attribute name cannot be written in code form (such as &#104;), so replacing the plain word is complete.
    harmless = re.sub(r"(?i)http-equiv", "data-removed", html)
    harmless = re.sub(r"(?i)^[\s\ufeff]*<!doctype[^>]*>", "", harmless, count=1)
    return f'<!doctype html><meta charset="utf-8">{_CSP}\n{harmless}'


# A second layer, in case a way around the page rules is ever found. It cannot stop file loads; the page rules do that.
_CONTAINMENT = ["--proxy-server=http://127.0.0.1:9", "--proxy-bypass-list=<-loopback>"]


def html_to_pdf(html: str) -> bytes:
    """Return PDF bytes. Raises RuntimeError with a plain message when no browser is available or printing fails."""
    if len(html.encode("utf-8")) > MAX_HTML_BYTES:
        raise ValueError("The report is too large to convert.")
    browser = find_browser()
    if not browser:
        raise RuntimeError("No Edge or Chrome browser was found on the server. Set FALCON_BROWSER to its path, "
                           "or use Open and choose Print > Save as PDF.")
    with tempfile.TemporaryDirectory(prefix="falconpdf-") as tmp:
        root = pathlib.Path(tmp)
        src, out = root / "report.html", root / "report.pdf"
        src.write_text(lock_down(html), encoding="utf-8")
        cmd = [browser, "--headless=new", "--disable-gpu", "--no-first-run", "--disable-extensions",
               "--no-pdf-header-footer", *_CONTAINMENT, f"--user-data-dir={root / 'profile'}",
               f"--print-to-pdf={out}", src.as_uri()]
        try:
            done = subprocess.run(cmd, capture_output=True, timeout=TIMEOUT_SECONDS, check=False)
        except subprocess.TimeoutExpired:
            raise RuntimeError("The browser took too long to produce the PDF.")
        except OSError as e:
            raise RuntimeError(f"Could not start the browser: {e}")
        if not out.is_file() or out.stat().st_size == 0:
            global last_problem
            lines = [x.strip() for x in done.stderr.decode("utf-8", "replace").split("\n") if x.strip()]
            important = [x for x in lines if re.search(r"(?i)sandbox|fatal|error|denied|failed", x)] or lines
            last_problem = f"{browser} ended with code {done.returncode}: " + " | ".join(important[:3])[:600]
            logging.getLogger("falconscan.pdf").warning(last_problem)       # for the administrator; not sent to the person asking
            raise RuntimeError("The browser did not produce a PDF.")
        data = out.read_bytes()
    if not data.startswith(b"%PDF"):
        raise RuntimeError("The browser output was not a PDF.")
    return data
