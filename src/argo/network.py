import hashlib
import http.client
import ipaddress
import socket
import ssl
import threading
import time
from urllib.parse import urljoin, urlsplit

from argo.contracts import Engagement
from argo.scope import ScopeError, check_authorization, check_path, origin

MANAGEMENT_PORTS = {22, 2375, 2376, 11434}
PROBE_ORIGIN = "https://argo-cors-probe.invalid"
MAX_REDIRECTS = 3
MAX_RETRIES = 2
REDIRECT_STATUSES = {301, 302, 303, 307, 308}
TRANSIENT_STATUSES = {502, 503, 504}
PERMITTED_METHODS = {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH"}
WRITE_METHODS = {"POST", "PUT", "PATCH"}
MAX_WRITE_BODY_BYTES = 16384
DESTRUCTIVE_SEGMENTS = {"delete", "deletes", "destroy", "remove", "removes", "logout", "pay", "payment", "payments", "checkout", "reset-password", "change-password", "delete-account"}
EVIDENCE_HEADERS = {
    "cache-control",
    "content-type",
    "content-length",
    "content-security-policy",
    "strict-transport-security",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "access-control-allow-origin",
    "access-control-allow-credentials",
    "x-argo-lab",
    "server",
}


class PinnedHTTP(http.client.HTTPConnection):
    def __init__(self, host, port, address, timeout):
        super().__init__(host, port, timeout=timeout)
        self.address = address

    def connect(self):
        self.sock = socket.create_connection((self.address, self.port), self.timeout)
        if ipaddress.ip_address(self.sock.getpeername()[0]) != ipaddress.ip_address(self.address):
            self.close()
            raise ScopeError("Connected peer differs from approved address")


class PinnedHTTPS(PinnedHTTP):
    def connect(self):
        super().connect()
        self.sock = ssl.create_default_context().wrap_socket(self.sock, server_hostname=self.host)


class HTTPBroker:
    def __init__(self, engagement: Engagement, check=lambda: None, allowed_origin=None):
        if allowed_origin is not None:
            allowed_origin = origin(allowed_origin)
        if allowed_origin is not None and allowed_origin not in engagement.scope.web_origins:
            raise ScopeError("Block origin is outside the authorized scope")
        self.engagement = engagement
        self.allowed_origin = allowed_origin
        self.check = check
        self.requests = 0
        self.last = {}
        self.deadline = time.monotonic() + engagement.limits.max_tool_seconds

    def get(self, url: str, redirects: int = 3, cors_probe=False) -> dict:
        return self.request(url, "GET", redirects, cors_probe)

    def request(
        self, url: str, method: str = "GET", redirects: int = 3, cors_probe=False, retries: int = 1,
        extra_headers: dict | None = None, header_origin: str | None = None,
        body: bytes | str | None = None, idempotency_key: str | None = None,
        include_set_cookie: bool = False,
    ) -> dict:
        self.check()
        check_authorization(self.engagement)
        if extra_headers is not None:
            if not isinstance(extra_headers, dict) or not 1 <= len(extra_headers) <= 2:
                raise ScopeError("Invalid injected headers")
            for name, value in extra_headers.items():
                if (
                    name not in {"Authorization", "X-Api-Key", "X-Portal-Preview"}
                    or not isinstance(value, str)
                    or not 1 <= len(value) <= 4096
                    or any(character in value for character in "\r\n\x00")
                ):
                    raise ScopeError("Invalid injected headers")
        if not (self.engagement.actions.web_observe or self.engagement.actions.web_validate):
            raise ScopeError("Web actions are not enabled")
        if type(redirects) is not int or not 0 <= redirects <= MAX_REDIRECTS:
            raise ScopeError("Invalid redirect budget")
        if type(retries) is not int or not 0 <= retries <= MAX_RETRIES:
            raise ScopeError("Invalid retry budget")
        if method not in PERMITTED_METHODS or method not in self.engagement.scope.http_methods:
            raise ScopeError("HTTP method is not permitted by the engagement")
        if method in WRITE_METHODS:
            if not self.engagement.scope.active_non_destructive:
                raise ScopeError("Write methods require active_non_destructive engagement scope")
            if body is None or idempotency_key is None:
                raise ScopeError("Write methods require a JSON body and an Idempotency-Key")
            raw = body.encode() if isinstance(body, str) else body
            if not isinstance(raw, (bytes, bytearray)) or not 1 <= len(raw) <= MAX_WRITE_BODY_BYTES:
                raise ScopeError("Write body must be 1-16384 bytes")
            import json as _json
            try:
                parsed = _json.loads(bytes(raw))
            except Exception:
                raise ScopeError("Write body must be valid JSON") from None
            if not isinstance(parsed, (dict, list)):
                raise ScopeError("Write body must be a JSON object or array")
            if not isinstance(idempotency_key, str) or not 8 <= len(idempotency_key) <= 128 or any(c in idempotency_key for c in "\r\n\x00 "):
                raise ScopeError("Invalid Idempotency-Key")
            redirects = 0
            retries = 0
        elif body is not None or idempotency_key is not None:
            raise ScopeError("Body and Idempotency-Key are only allowed for write methods")
        parsed = urlsplit(url)
        endpoint = origin(f"{parsed.scheme}://{parsed.netloc}")
        if endpoint not in self.engagement.scope.web_origins:
            raise ScopeError("HTTP origin is outside the authorized scope")
        if self.allowed_origin is not None and endpoint != self.allowed_origin:
            raise ScopeError("Origin is outside this block's authorized origin " + self.allowed_origin)
        applied = extra_headers if extra_headers is not None and (header_origin is None or endpoint == header_origin) else None
        if parsed.username is not None or parsed.password is not None or parsed.fragment:
            raise ScopeError("Request credentials, fragments, or method are not permitted")
        check_path(parsed.path or "/", self.engagement.scope.excluded_path_prefixes)
        if method in WRITE_METHODS and any(seg.lower() in DESTRUCTIVE_SEGMENTS for seg in parsed.path.split("/")):
            raise ScopeError("Write methods are blocked on destructive-looking paths")
        host, port = parsed.hostname, parsed.port or (443 if parsed.scheme == "https" else 80)
        if port in MANAGEMENT_PORTS:
            raise ScopeError("Host management service is never a web target")
        addresses = {info[4][0] for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)}
        if not addresses:
            raise ScopeError("Target did not resolve")
        for item in addresses:
            address = ipaddress.ip_address(item)
            mapped = getattr(address, "ipv4_mapped", None)
            address = mapped or address
            if address.is_link_local or address.is_multicast or address.is_unspecified or address.is_reserved:
                raise ScopeError("Forbidden network address")
            if address.is_private:
                if host == "localhost" and address.is_loopback:
                    continue
                try:
                    if ipaddress.ip_address(host) == address:
                        continue
                except ValueError:
                    pass
                raise ScopeError("Private targets must be explicitly scoped by IP")
        if self.requests >= self.engagement.limits.max_total_target_requests:
            raise ScopeError("Aggregate target request budget exhausted")
        pause = 1 / self.engagement.limits.max_requests_per_second_per_target - (
            time.monotonic() - self.last.get(endpoint, 0)
        )
        while pause > 0:
            self.check()
            time.sleep(min(pause, 0.05))
            pause -= 0.05
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise ScopeError("HTTP adapter deadline exceeded")
        self.requests += 1
        self.last[endpoint] = time.monotonic()
        cls = PinnedHTTPS if parsed.scheme == "https" else PinnedHTTP
        connection = cls(host, port, sorted(addresses)[0], min(5, remaining))
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        expired = threading.Event()

        def interrupt_socket():
            expired.set()
            if connection.sock:
                try:
                    connection.sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

        watchdog = threading.Timer(min(5, remaining), interrupt_socket)
        watchdog.daemon = True
        watchdog.start()
        failure = None
        try:
            write_headers = {}
            if method in WRITE_METHODS:
                write_headers = {"Content-Type": "application/json", "Idempotency-Key": idempotency_key}
            connection.request(
                method,
                path,
                body=raw if method in WRITE_METHODS else None,
                headers={
                    "User-Agent": "Argo-Security/0.1",
                    "Accept": "application/json,text/html",
                    "Accept-Encoding": "identity",
                    **write_headers,
                    **({"Origin": PROBE_ORIGIN} if cors_probe else {}),
                    **(applied or {}),
                },
            )
            response = connection.getresponse()
            body = response.read(65537)
            headers = {
                k.lower(): v
                for k, v in response.getheaders()
                if k.lower() not in ({"authorization", "proxy-authorization"} | (set() if include_set_cookie else {"set-cookie"}))
            }
            status = response.status
        except (OSError, http.client.HTTPException) as exc:
            failure = type(exc).__name__
        finally:
            watchdog.cancel()
            connection.close()
        self.check()
        if expired.is_set():
            raise ScopeError("HTTP request deadline exceeded")
        if failure is not None:
            if retries > 0:
                return self.request(url, method, redirects, cors_probe, retries - 1, extra_headers, header_origin, body, idempotency_key, include_set_cookie)
            raise ScopeError("HTTP transport failed: " + failure)
        if status in REDIRECT_STATUSES and "location" in headers:
            if redirects <= 0:
                raise ScopeError("Redirect budget exhausted")
            target = "GET" if status == 303 and method != "HEAD" else method
            return self.request(
                urljoin(url, headers["location"]), target, redirects - 1, cors_probe, retries,
                extra_headers, header_origin,
            )
        if status in TRANSIENT_STATUSES and retries > 0:
            return self.request(url, method, redirects, cors_probe, retries - 1, extra_headers, header_origin, body, idempotency_key, include_set_cookie)
        if len(body) > 65536:
            raise ScopeError("HTTP response exceeds evidence limit")
        return {
            "url": url,
            "method": method,
            "status": status,
            "headers": {k: v for k, v in headers.items() if k in EVIDENCE_HEADERS or (include_set_cookie and k.lower() == "set-cookie")},
            "body": body,
            "body_sha256": hashlib.sha256(body).hexdigest(),
            "peer_ip": sorted(addresses)[0],
        }
