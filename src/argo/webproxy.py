"""Local HTTP proxy that carries scanner traffic through HTTPBroker.

Scanners run in a container attached only to an internal bridge network; on
Linux the proxy binds that bridge's gateway, on Docker Desktop a relay container
forwards to its loopback listener. Every request the scanner makes is an HTTP proxy request
that HTTPBroker validates against origin scope, excluded paths, permitted methods,
pinned addresses and the aggregate request budget before opening a connection.
"""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from argo.evidence import redact
from argo.scope import ScopeError

SCANNER_METHODS = {"GET", "HEAD", "OPTIONS"}
MAX_DENIALS = 50


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "Argo-Broker-Proxy"

    def log_message(self, *args):
        pass

    def _reply(self, status, body, headers=None, head=False, content_type="application/json"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        if head and headers and headers.get("content-length", "").isdigit():
            self.send_header("Content-Length", headers["content-length"])
        else:
            self.send_header("Content-Length", str(len(body)))
        for name, value in (headers or {}).items():
            if name.lower() not in {"content-type", "content-length", "transfer-encoding", "connection"}:
                self.send_header(name, value)
        self.end_headers()
        if not head and body:
            self.wfile.write(body)

    def _deny(self, status, reason):
        self.server.proxy.record_denial(self.command, self.path, reason)
        self._reply(status, json.dumps({"error": reason}).encode(), head=self.command == "HEAD")

    def _relay(self):
        if self.command not in SCANNER_METHODS:
            self._deny(405, "HTTP method is not permitted by the engagement")
            return
        try:
            response = self.server.proxy.forward(self.command, self.path)
        except ScopeError as exc:
            message = str(exc)
            status = 429 if "budget exhausted" in message else 504 if "deadline" in message else 403
            self._deny(status, message)
            return
        self._reply(
            response["status"],
            response["body"],
            headers=response["headers"],
            head=self.command == "HEAD",
            content_type=response["headers"].get("content-type", "application/octet-stream"),
        )

    do_GET = _relay
    do_HEAD = _relay
    do_OPTIONS = _relay

    def _method_denied(self):
        self._deny(405, "HTTP method is not permitted by the engagement")

    do_POST = do_PUT = do_PATCH = do_DELETE = do_TRACE = _method_denied

    def do_CONNECT(self):
        self._deny(501, "HTTPS CONNECT is not supported through the broker proxy")


class BrokerProxy:
    def __init__(self, broker, host="127.0.0.1", port=0):
        self.broker = broker
        self.host, self.port = host, port
        self.server = None
        self.thread = None
        self._lock = threading.Lock()
        self._forward_lock = threading.Lock()
        self.denied_count = 0
        self.denied = []

    def forward(self, method, target):
        if method not in SCANNER_METHODS:
            raise ScopeError("HTTP method is not permitted by the engagement")
        if (
            not isinstance(target, str)
            or len(target) > 4096
            or not target.startswith(("http://", "https://"))
            or any(ord(c) < 33 or ord(c) == 127 for c in target)
        ):
            raise ScopeError("Proxy requests require an absolute HTTP(S) URL")
        with self._forward_lock:
            return self.broker.request(target, method=method)

    def record_denial(self, method, target, reason):
        with self._lock:
            self.denied_count += 1
            if len(self.denied) < MAX_DENIALS:
                self.denied.append(
                    {
                        "method": str(method)[:16],
                        "target": redact(str(target))[:300],
                        "reason": redact(str(reason))[:200],
                    }
                )

    @property
    def url(self):
        host = self.host
        return f"http://{host}:{self.port}"

    def start(self):
        self.server = ThreadingHTTPServer((self.host, self.port), _Handler)
        self.server.proxy = self
        self.port = self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        return self

    def stop(self):
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
            self.server = None
        if self.thread is not None:
            self.thread.join(timeout=2)
            self.thread = None
