"""Signing in for one penetration run. See activetest for when a run is allowed at all.

Four ways, each for a dedicated TEST account:
  cookie  the person signed in themselves and gives the session cookie
  bearer  the person gives an access token
  form    Falcon Scan fills in the site's sign-in form once
  json    Falcon Scan sends the name and password to a sign-in API once

The cookie, token, user name and password live only in memory for the run. They are never saved, logged or put in a result.
They are sent only to the approved site itself, over HTTPS (plain HTTP is accepted only on this same computer, for practice
sites). A sign-in is tried once and never repeated, so a wrong password cannot lock the account. Signing in is the only
time anything other than GET is sent. Single sign-on and multi-factor prompts are not handled: use a cookie or token.
"""
import html.parser
import json
import re
from urllib.parse import urlencode, urljoin, urlsplit

import webfetch

TYPES = ("none", "cookie", "bearer", "form", "json")
LOOPBACK = ("localhost", "127.0.0.1", "::1")
MAX_SECRET = 8000
COOKIE_PAIR = re.compile(r"^[A-Za-z0-9!#$%&'*+\-.^_`|~]{1,200}=[^;\x00-\x20\x7f\",\\]{0,4096}$|^[A-Za-z0-9!#$%&'*+\-.^_`|~]{1,200}=\"[^;\x00-\x20\x7f\",\\]{0,4096}\"$")
TOKEN = re.compile(r"^[A-Za-z0-9._~+/=\-]{8,8000}$")
FIELD = re.compile(r"^[A-Za-z0-9_.\-\[\]$:]{1,100}$")


class SignInError(ValueError):
    """Messages never contain the secret that was given."""


def check_transport(site: str) -> None:
    scheme, host, _, _ = webfetch.parse(site)
    if scheme != "https" and host not in LOOPBACK:
        raise SignInError("Signed-in testing needs https://, so the session and password are encrypted. Plain http:// is accepted only for a site on this computer.")


def _cookies(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in text.strip().removeprefix("Cookie:").split(";"):
        part = part.strip()
        if not part:
            continue
        if not COOKIE_PAIR.match(part):
            raise SignInError("The session cookie should look like name=value, with several separated by semicolons.")
        name, value = part.split("=", 1)
        out[name] = value
    if not out:
        raise SignInError("Enter the session cookie.")
    return out


def _path(site: str, text: str, what: str) -> str:
    """A path on the approved site, as a full address."""
    text = str(text or "").strip()
    if not text.startswith("/") or text.startswith("//") or "\\" in text or any(c <= " " for c in text) or len(text) > 500:
        raise SignInError(f"The {what} starts with one / and belongs to the site, for example /account")
    return urljoin(site, text)


class _Forms(html.parser.HTMLParser):
    """The forms of a sign-in page: [{action, method, inputs: [(type, name, value)]}]."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms, self.current = [], None

    def handle_starttag(self, tag, attrs):
        a = {k: v or "" for k, v in attrs}
        if tag == "form":
            self.current = {"action": a.get("action", ""), "method": a.get("method", "get").lower(), "inputs": []}
            self.forms.append(self.current)
        elif tag == "input" and self.current is not None:
            self.current["inputs"].append(((a.get("type") or "text").lower(), a.get("name", ""), a.get("value", "")))

    def handle_endtag(self, tag):
        if tag == "form":
            self.current = None


class Session:
    """One signed-in (or anonymous) visitor. get() adds the sign-in to a request for the approved site and nowhere else."""

    def __init__(self, site: str, origin_of, fetch, send):
        self.site, self._origin_of = site, origin_of
        self._fetch, self._send = fetch, send          # fetch(url, headers) and send(url, headers, body), both paced and counted by the run
        self.cookies: dict[str, str] = {}
        self.token = ""
        self.secrets: set[str] = set()

    def _headers(self) -> dict:
        out = {}
        if self.cookies:
            out["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        if self.token:
            out["Authorization"] = f"Bearer {self.token}"
        return out

    def _check(self, url: str) -> None:
        if self._origin_of(url) != self._origin_of(self.site):
            raise SignInError("Refused to send the sign-in to a different address.")

    def get(self, url: str) -> dict:
        self._check(url)
        return self._fetch(url, self._headers())

    def _keep_cookies(self, response: dict) -> None:
        for name, value in response["headers"]:
            if name != "set-cookie":
                continue
            pair = value.split(";", 1)[0].strip()
            if "=" not in pair:
                continue
            key, val = pair.split("=", 1)
            if not val:
                self.cookies.pop(key.strip(), None)
            elif COOKIE_PAIR.match(f"{key.strip()}={val}"):
                self.cookies[key.strip()] = val
                if len(val) >= 8:
                    self.secrets.add(val)

    def _post(self, url: str, body: bytes, content_type: str, referer: str) -> dict:
        self._check(url)
        headers = {**self._headers(), "Content-Type": content_type, "Origin": self.site.rstrip("/"), "Referer": referer}
        response = self._send(url, headers, body)
        self._keep_cookies(response)
        return response

    # ---- the four ways ------------------------------------------------------------------------------------------------
    def use_cookie(self, text: str) -> None:
        if len(text) > MAX_SECRET:
            raise SignInError("The session cookie is too long.")
        self.cookies = _cookies(text)
        self.secrets |= {v.strip('"') for v in self.cookies.values() if len(v) >= 8}

    def use_token(self, text: str) -> None:
        token = re.sub(r"(?i)^\s*(authorization:\s*)?bearer\s+", "", text).strip()
        if not TOKEN.match(token):
            raise SignInError("That does not look like an access token.")
        self.token = token
        self.secrets.add(token)

    def use_form(self, spec: dict, username: str, password: str) -> None:
        page_url = _path(self.site, spec.get("loginPage"), "sign-in page")
        page = self._fetch(page_url, {})
        for _ in range(3):
            if page["status"] in (301, 302, 303, 307, 308):
                target = urljoin(page_url, webfetch.header(page, "location"))
                self._check(target)
                self._keep_cookies(page)
                page_url, page = target, self._fetch(target, self._headers())
        self._keep_cookies(page)
        parser = _Forms()
        parser.feed(page["body"])
        form = next((f for f in parser.forms if any(t == "password" for t, _, _ in f["inputs"])), None)
        if form is None:
            raise SignInError("No sign-in form with a password box was found on that page. Pages built by scripts need the API way, a cookie or a token.")
        if form["method"] != "post":
            raise SignInError("The sign-in form does not use POST, so the password would be put in the address. Nothing was sent.")
        password_field = str(spec.get("passwordField") or "") or next(n for t, n, _ in form["inputs"] if t == "password")
        user_field = str(spec.get("userField") or "") or next((n for t, n, _ in form["inputs"] if t in ("text", "email") and n), "")
        if not user_field or not password_field:
            raise SignInError("The user name or password box could not be recognised. Give the field names.")
        data = {n: v for t, n, v in form["inputs"] if t == "hidden" and n}          # such as the form's anti-forgery value
        data.update({user_field: username, password_field: password})
        action = urljoin(page_url, form["action"] or page_url)
        if self._origin_of(action) != self._origin_of(self.site):
            raise SignInError("The sign-in form sends to a different address, which looks like single sign-on. Sign in yourself and use a cookie or token.")
        before = dict(self.cookies)
        response = self._post(action, urlencode(data).encode(), "application/x-www-form-urlencoded", page_url)
        if response["status"] >= 400:
            raise SignInError(f"The sign-in was refused (answer {response['status']}). It was tried once and will not be repeated.")
        for _ in range(3):                                     # follow the site's own redirects after signing in, to collect its cookies
            location = webfetch.header(response, "location")
            if response["status"] not in (301, 302, 303, 307, 308) or not location:
                break
            target = urljoin(action, location)
            if self._origin_of(target) != self._origin_of(self.site):
                break
            response = self._fetch(target, self._headers())
            self._keep_cookies(response)
        if self.cookies == before:
            raise SignInError("The site did not start a session. Check the test account. It was tried once and will not be repeated.")

    def use_json(self, spec: dict, username: str, password: str) -> None:
        url = _path(self.site, spec.get("loginPage"), "sign-in address")
        user_field, password_field = str(spec.get("userField") or "username"), str(spec.get("passwordField") or "password")
        if not FIELD.match(user_field) or not FIELD.match(password_field):
            raise SignInError("The field names are not valid.")
        response = self._post(url, json.dumps({user_field: username, password_field: password}).encode(), "application/json", self.site)
        if response["status"] >= 300:
            raise SignInError(f"The sign-in was refused (answer {response['status']}). It was tried once and will not be repeated.")
        path = str(spec.get("tokenField") or "")
        if path:
            try:
                value = json.loads(response["body"])
                for key in path.split("."):
                    value = value[key]
            except (ValueError, KeyError, TypeError):
                raise SignInError("The sign-in answer did not hold a token where you said it would be.")
            self.use_token(str(value))
        elif not self.cookies:
            raise SignInError("The sign-in set no cookie. Say which field of the answer holds the token.")


def sign_in(session: Session, spec: dict) -> None:
    """Sign the session in the way the person chose. Every secret given is remembered only so it can be kept out of results."""
    kind = str(spec.get("type") or "none")
    if kind not in TYPES or kind == "none":
        raise SignInError("Choose how to sign in.")
    if kind == "cookie":
        session.use_cookie(str(spec.get("value") or ""))
    elif kind == "bearer":
        session.use_token(str(spec.get("value") or ""))
    else:
        username, password = str(spec.get("username") or ""), str(spec.get("password") or "")
        if not username or not password or len(username) > 300 or len(password) > 1000:
            raise SignInError("Enter the test account's user name and password.")
        # The password is hidden from results as a last guard, and so is a user name that is an email address. A plain name such as
        # "admin" is left, because hiding it would also blank it inside page addresses.
        session.secrets |= {x for x in (password, username if "@" in username else "") if len(x) >= 4}
        (session.use_form if kind == "form" else session.use_json)(spec, username, password)


def signed_in(session: Session, anonymous: Session, spec: dict) -> bool:
    """True when the check page shows this session something a visitor who is not signed in does not get."""
    url = _path(session.site, spec.get("checkPage"), "signed-in check page")
    text = str(spec.get("checkText") or "")
    mine = session.get(url)
    if mine["status"] != 200 or (text and text not in mine["body"]):
        return False
    theirs = anonymous.get(url)
    if text:
        return text not in theirs["body"] or theirs["status"] != 200
    return theirs["status"] != 200
