import hashlib
import http.client
import ipaddress
import socket
import ssl
import threading
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urljoin, urlsplit

from argo.contracts import SUPPORTED_HTTP_METHODS, WRITE_METHODS, Engagement
from argo.scope import ScopeError, check_authorization, check_path, origin

MANAGEMENT_PORTS = {22, 2375, 2376, 11434}
CARRIER_GRADE_NAT = ipaddress.ip_network("100.64.0.0/10")
PROBE_ORIGIN = "https://argo-cors-probe.invalid"
MAX_REDIRECTS = 3
MAX_RETRIES = 2
REDIRECT_STATUSES = {301, 302, 303, 307, 308}
TRANSIENT_STATUSES = {502, 503, 504}
RATE_LIMIT_STATUSES = {429}
RATE_LIMIT_SIGNAL_STATUSES = {403, 503}
RATE_LIMIT_HEADERS = ("retry-after", "x-ratelimit-reset", "x-rate-limit-reset")
RATE_LIMIT_SIGNATURES = (
    b"rate limit",
    b"rate-limit",
    b"ratelimit",
    b"too many requests",
    b"slow down",
    b"captcha",
    b"challenge-platform",
)
BACKOFF_LEVELS = 4
BACKOFF_BASE_SECONDS = 1.0
BACKOFF_MAX_WAIT = 30.0
BACKOFF_CLEAN_RESPONSES = 20
BACKOFF_IDLE_SECONDS = 30.0
PERMITTED_METHODS = set(SUPPORTED_HTTP_METHODS)
REQUEST_CONTENT_TYPES = {"application/json", "application/x-www-form-urlencoded", "text/plain"}
MAX_REQUEST_BODY = 8192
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


def parse_retry_after(value, now=None):
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.isdigit():
        return min(float(text), BACKOFF_MAX_WAIT)
    try:
        moment = parsedate_to_datetime(text)
    except (TypeError, ValueError):
        return None
    if moment is None:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    reference = now or datetime.now(timezone.utc)
    return min(max(0.0, (moment - reference).total_seconds()), BACKOFF_MAX_WAIT)


def rate_limited(status, headers, body):
    if status in RATE_LIMIT_STATUSES:
        return True
    if status not in RATE_LIMIT_SIGNAL_STATUSES:
        return False
    if any(name in headers for name in RATE_LIMIT_HEADERS):
        return True
    lowered = (body or b"").lower()
    return any(signature in lowered for signature in RATE_LIMIT_SIGNATURES)


def carrier_grade_nat(address):
    """100.64.0.0/10 is neither private nor reserved to Python, but it is carrier
    space: Tailscale and provider CGNAT live there, so a name that resolves into it
    reaches infrastructure the engagement never authorized."""
    return isinstance(address, ipaddress.IPv4Address) and address in CARRIER_GRADE_NAT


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
        self.backoff = {}
        self.deadline = time.monotonic() + engagement.limits.max_tool_seconds

    def host_backoff(self, endpoint: str) -> dict:
        return self.backoff.setdefault(
            endpoint, {"level": 0, "clean": 0, "until": 0.0, "last_limit": 0.0}
        )

    def _wait(self, seconds: float):
        remaining = seconds
        while remaining > 0:
            self.check()
            if self.deadline - time.monotonic() <= 0:
                raise ScopeError("HTTP adapter deadline exceeded")
            slice_seconds = min(remaining, 0.05)
            time.sleep(slice_seconds)
            remaining -= slice_seconds

    def _pending_backoff(self, endpoint: str) -> float:
        state = self.host_backoff(endpoint)
        now = time.monotonic()
        if state["level"] and now - state["last_limit"] >= BACKOFF_IDLE_SECONDS:
            state.update(level=0, clean=0, until=0.0)
        return max(0.0, state["until"] - now)

    def _note_response(self, endpoint: str, status: int, headers: dict, body: bytes):
        state = self.host_backoff(endpoint)
        now = time.monotonic()
        if not rate_limited(status, headers, body):
            state["clean"] += 1
            if state["level"] and state["clean"] >= BACKOFF_CLEAN_RESPONSES:
                state.update(level=0, clean=0, until=0.0)
            return
        state["level"] = min(state["level"] + 1, BACKOFF_LEVELS)
        gap = BACKOFF_BASE_SECONDS * 2 ** (state["level"] - 1)
        announced = parse_retry_after(headers.get("retry-after"))
        if announced is not None:
            gap = max(gap, announced)
        state["until"] = now + min(gap, BACKOFF_MAX_WAIT)
        state["last_limit"] = now
        state["clean"] = 0

    def get(self, url: str, redirects: int = 3, cors_probe=False) -> dict:
        return self.request(url, "GET", redirects, cors_probe)

    def request(
        self, url: str, method: str = "GET", redirects: int = 3, cors_probe=False, retries: int = 1,
        extra_headers: dict | None = None, header_origin: str | None = None,
        body: str | bytes | None = None, content_type: str | None = None,
        idempotency_key: str | None = None, include_set_cookie: bool = False,
    ) -> dict:
        self.check()
        check_authorization(self.engagement)
        write = method in WRITE_METHODS
        payload = None
        if body is not None:
            if not write:
                raise ScopeError("A request body requires a non-destructive write method")
            if isinstance(body, str):
                payload = body.encode("utf-8")
            elif isinstance(body, bytes):
                payload = body
            else:
                raise ScopeError("Request body must be text")
            if len(payload) > MAX_REQUEST_BODY:
                raise ScopeError("Request body exceeds the write limit")
        if content_type is not None:
            if not write or content_type.split(";")[0].strip().lower() not in REQUEST_CONTENT_TYPES:
                raise ScopeError("Unsupported request content type")
        if idempotency_key is not None:
            if (
                not write
                or not isinstance(idempotency_key, str)
                or not 8 <= len(idempotency_key) <= 128
                or any(character in idempotency_key for character in "\r\n\x00 ")
            ):
                raise ScopeError("Invalid Idempotency-Key")
        if write:
            # A write is sent once, to the authorized origin only: no redirect and no retry may
            # replay it somewhere else or twice.
            redirects = 0
            retries = 0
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
            carrier = carrier_grade_nat(address)
            if address.is_private or carrier:
                if host == "localhost" and address.is_loopback:
                    continue
                try:
                    if ipaddress.ip_address(host) == address:
                        continue
                except ValueError:
                    pass
                raise ScopeError(
                    "Carrier-grade NAT targets must be explicitly scoped by IP"
                    if carrier
                    else "Private targets must be explicitly scoped by IP"
                )
        if self.requests >= self.engagement.limits.max_total_target_requests:
            raise ScopeError("Aggregate target request budget exhausted")
        pause = 1 / self.engagement.limits.max_requests_per_second_per_target - (
            time.monotonic() - self.last.get(endpoint, 0)
        )
        if pause > 0:
            self._wait(pause)
        backoff = self._pending_backoff(endpoint)
        if backoff > 0:
            self._wait(backoff)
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
            request_headers = {
                "User-Agent": "Argo-Security/0.1",
                "Accept": "application/json,text/html",
                "Accept-Encoding": "identity",
                **({"Origin": PROBE_ORIGIN} if cors_probe else {}),
                **({"Content-Type": content_type} if content_type else {}),
                **({"Idempotency-Key": idempotency_key} if idempotency_key else {}),
                **(applied or {}),
            }
            if payload is None:
                connection.request(method, path, headers=request_headers)
            else:
                connection.request(method, path, body=payload, headers=request_headers)
            response = connection.getresponse()
            body = response.read(65537)
            headers = {
                k.lower(): v
                for k, v in response.getheaders()
                if k.lower() not in (
                    {"authorization", "proxy-authorization"}
                    | (set() if include_set_cookie else {"set-cookie"})
                )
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
                return self.request(url, method, redirects, cors_probe, retries - 1, extra_headers, header_origin)
            raise ScopeError("HTTP transport failed: " + failure)
        self._note_response(endpoint, status, headers, body)
        if status in REDIRECT_STATUSES and "location" in headers and not write:
            if redirects <= 0:
                raise ScopeError("Redirect budget exhausted")
            target = "GET" if status == 303 and method != "HEAD" else method
            return self.request(
                urljoin(url, headers["location"]), target, redirects - 1, cors_probe, retries,
                extra_headers, header_origin,
            )
        if status in TRANSIENT_STATUSES and retries > 0:
            return self.request(url, method, redirects, cors_probe, retries - 1, extra_headers, header_origin)
        if len(body) > 65536:
            raise ScopeError("HTTP response exceeds evidence limit")
        result = {
            "url": url,
            "method": method,
            "status": status,
            "headers": {
                k: v
                for k, v in headers.items()
                if k in EVIDENCE_HEADERS or (include_set_cookie and k.lower() == "set-cookie")
            },
            "body": body,
            "body_sha256": hashlib.sha256(body).hexdigest(),
            "peer_ip": sorted(addresses)[0],
        }
        if write:
            result["request_body_sha256"] = hashlib.sha256(payload or b"").hexdigest()
            result["followed_redirects"] = 0
        return result
