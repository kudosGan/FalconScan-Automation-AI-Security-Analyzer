"""Fetching a website for a check, without letting the scanner be used to reach things it should not.

The address comes from a user, and the request is made by the server, so:
  * only http and https, with no user name or password in the address;
  * the name is looked up once, every address it gives must be a public one, and the connection is made to the address that was
    checked (so the name cannot be changed between the check and the connection);
  * private, local and other internal addresses are refused unless an administrator lists the host in FALCON_WEB_PRIVATE_HOSTS
    (for example "localhost:3000,dev.intranet.example"); link-local and cloud metadata addresses are always refused;
  * redirects are followed only within the same site, and each one is checked again;
  * only GET requests, with limits on time, size and number. Proxy settings from the environment are not used.
"""
import http.client
import ipaddress
import os
import socket
import ssl
import time
from urllib.parse import urljoin, urlsplit, urlunsplit

USER_AGENT = "FalconScan-WebCheck/1.0 (read-only security check)"
TIMEOUT = 10
TOTAL_SECONDS = 60
MAX_BODY = 2 * 1024 * 1024
MAX_REQUESTS = 30
MAX_REDIRECTS = 5
ALWAYS_BLOCKED = {ipaddress.ip_address(a) for a in ("100.100.100.200", "fd00:ec2::254", "168.63.129.16")}    # cloud metadata and platform services


class FetchError(ValueError):
    pass


def private_hosts() -> set[str]:
    return {h.strip().lower() for h in os.environ.get("FALCON_WEB_PRIVATE_HOSTS", "").split(",") if h.strip()}


def parse(url: str) -> tuple[str, str, int, str]:
    """(scheme, host, port, path with query). Raises FetchError for anything that is not a plain web address."""
    url = (url or "").strip()
    if len(url) > 2000 or any(c <= " " for c in url) or "\\" in url:
        raise FetchError("That is not a valid web address.")
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise FetchError("That is not a valid web address.")
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise FetchError("The address must start with http:// or https://.")
    if parts.username is not None or parts.password is not None:
        raise FetchError("Remove the user name and password from the address.")
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    return parts.scheme, parts.hostname.lower(), port or (443 if parts.scheme == "https" else 80), path


def shown(url: str) -> str:
    """The address as it may be stored and displayed: without query or fragment, which can carry tokens."""
    p = urlsplit(url)
    return urlunsplit((p.scheme, p.netloc.split("@")[-1], p.path or "/", "", ""))


NAT64 = ipaddress.ip_network("64:ff9b::/96")


def _inner(a):
    """The IPv4 address carried inside an IPv6 one (mapped, 6to4 or NAT64), which is where the connection would really end up."""
    if a.version == 6:
        if a.ipv4_mapped:
            return a.ipv4_mapped
        if a.sixtofour:
            return a.sixtofour
        if a in NAT64:
            return ipaddress.ip_address(int(a) & 0xFFFFFFFF)
    return a


def _check_address(ip: str, allowed_private: bool) -> bool:
    """True when the address is private. Raises when it may not be contacted."""
    a = _inner(ipaddress.ip_address(ip.split("%")[0]))
    if a.is_link_local or a.is_multicast or a.is_unspecified or a in ALWAYS_BLOCKED:
        raise FetchError("That address is on a network range that is never scanned.")
    if a.is_global:
        return False
    if not allowed_private:
        raise FetchError("That address is on a private or local network. An administrator can allow it by adding the host to "
                         "FALCON_WEB_PRIVATE_HOSTS on the server (for example localhost:3000).")
    return True


def resolve(host: str, port: int) -> tuple[str, bool]:
    """(address to connect to, whether it is private). Every address the name gives has to be acceptable."""
    listed = private_hosts()
    allowed = host in listed or f"{host}:{port}" in listed
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        raise FetchError(f"The name '{host}' could not be found.")
    private = [_check_address(i[4][0], allowed) for i in infos]
    return infos[0][4][0], any(private)


class _Pinned(http.client.HTTPConnection):
    def __init__(self, host, port, ip, context=None):
        super().__init__(host, port, timeout=TIMEOUT)
        self._ip, self._context = ip, context
        self.certificate = None

    def connect(self):
        sock = socket.create_connection((self._ip, self.port), self.timeout)
        if self._context is not None:
            sock = self._context.wrap_socket(sock, server_hostname=self.host)
            self.certificate = sock.getpeercert()
        self.sock = sock


class Session:
    """The requests of one site check, sharing one time and request budget."""

    def __init__(self, max_requests: int | None = None, total_seconds: float | None = None, require_certificate: bool = False):
        self.max_requests, self.total_seconds = max_requests, total_seconds
        self.require_certificate = require_certificate       # stop, instead of recording the problem and carrying on
        self.started, self.count = time.monotonic(), 0
        self.certificate_problem: str | None = None
        self.certificate: dict | None = None

    def get(self, url: str, headers: dict | None = None, body: bytes | None = None) -> dict:
        """One request, no redirects: {url, status, headers: [(name, value)], body, truncated, private}.
        Checks only ever GET. A body, which makes it a POST, is used for one thing: signing in for a penetration run."""
        scheme, host, port, path = parse(url)
        self.count += 1
        limit, seconds = self.max_requests or MAX_REQUESTS, self.total_seconds or TOTAL_SECONDS
        if self.count > limit or time.monotonic() - self.started > seconds:
            raise FetchError("The check reached its limit of time or requests.")
        ip, private = resolve(host, port)
        context = ssl.create_default_context() if scheme == "https" else None
        if context is not None and self.certificate_problem:
            context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        conn = _Pinned(host, port, ip, context)
        try:
            try:
                conn.connect()
            except ssl.SSLCertVerificationError as e:
                if self.require_certificate:
                    raise FetchError("The site's certificate is not trusted, so nothing was sent.")
                # Record the problem, then carry on without verification so the other read-only checks still run. Nothing secret is sent.
                self.certificate_problem = e.verify_message or "the certificate is not trusted"
                context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
                conn = _Pinned(host, port, ip, context)
                conn.connect()
            if conn.certificate:
                self.certificate = conn.certificate
            default = port == (443 if scheme == "https" else 80)
            netloc = f"[{host}]" if ":" in host else host
            conn.putrequest("GET" if body is None else "POST", path, skip_host=True, skip_accept_encoding=True)
            for k, v in {"Host": netloc if default else f"{netloc}:{port}", "User-Agent": USER_AGENT, "Accept": "*/*",
                         "Accept-Encoding": "identity", "Connection": "close", **(headers or {}),
                         **({} if body is None else {"Content-Length": str(len(body))})}.items():
                conn.putheader(k, v)
            conn.endheaders(body)
            r = conn.getresponse()
            chunks, size = [], 0
            while size <= MAX_BODY:
                if time.monotonic() - self.started > seconds:
                    raise FetchError("The site took too long to answer.")
                chunk = r.read1(65536)
                if not chunk:
                    break
                chunks.append(chunk)
                size += len(chunk)
            return {"url": url, "status": r.status, "headers": [(k.lower(), v) for k, v in r.getheaders()],
                    "body": b"".join(chunks)[:MAX_BODY].decode("utf-8", "replace"), "truncated": size > MAX_BODY, "private": private}
        except FetchError:
            raise
        except (OSError, http.client.HTTPException, ValueError) as e:
            raise FetchError(f"The site could not be reached ({type(e).__name__}).")
        finally:
            conn.close()

    def follow(self, url: str, headers: dict | None = None) -> tuple[dict, list[str], str | None]:
        """(last response, addresses visited, an off-site address that was not followed)."""
        visited = [url]
        for _ in range(MAX_REDIRECTS + 1):
            r = self.get(url, headers)
            location = header(r, "location")
            if r["status"] not in (301, 302, 303, 307, 308) or not location:
                return r, visited, None
            target = urljoin(url, location)
            if not same_site(url, target):
                return r, visited, shown(target)
            url = target
            visited.append(url)
        raise FetchError("The site redirects too many times.")


def header(response: dict, name: str) -> str:
    return ", ".join(v for k, v in response["headers"] if k == name)


def same_site(a: str, b: str) -> bool:
    """The same host (with or without "www."), on the same port or moving between the two standard ports. Never https to http."""
    try:
        s1, h1, p1, _ = parse(a)
        s2, h2, p2, _ = parse(b)
    except FetchError:
        return False
    if h1.removeprefix("www.") != h2.removeprefix("www.") or (s1 == "https" and s2 == "http"):
        return False
    return p1 == p2 or {p1, p2} <= {80, 443}
