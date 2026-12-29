"""Local HTTP proxy that carries scanner traffic through HTTPBroker.

Scanners run in a container attached only to an internal bridge network; on
Linux the proxy binds that bridge's gateway, on Docker Desktop a relay container
forwards to its loopback listener. Every request the scanner makes is an HTTP proxy request
that HTTPBroker validates against origin scope, excluded paths, permitted methods,
pinned addresses and the aggregate request budget before opening a connection.

HTTPS targets are reached with an explicit CONNECT to an approved origin. The
proxy terminates TLS with a short-lived certificate authority whose public
certificate is mounted into the scanner container, then reads each plain HTTP
request and passes it through the same HTTPBroker, so scope, exclusions,
methods and the request budget apply to encrypted traffic as well.
"""

import hashlib
import http.client
import ipaddress
import json
import os
import shutil
import ssl
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from argo.evidence import redact
from argo.scope import ScopeError, origin

SCANNER_METHODS = {"GET", "HEAD", "OPTIONS"}
MAX_DENIALS = 50
MAX_INNER_HEADER = 8192
MAX_INNER_BODY = 65536
TLS_IDLE_SECONDS = 60
TRUSTSTORE_PASSWORD = "argoproxy"


def _openssl(arguments):
    result = subprocess.run(["openssl"] + arguments, capture_output=True, timeout=30)
    if result.returncode:
        raise RuntimeError("openssl failed: " + redact(result.stderr.decode(errors="replace"))[:200])


class _TLSMaterial:
    """Short-lived CA and per-host certificates for broker TLS termination."""

    def __init__(self):
        self.root = tempfile.mkdtemp(prefix="argo-proxy-tls-")
        self.private = os.path.join(self.root, "private")
        self.public = os.path.join(self.root, "public")
        os.makedirs(self.private, mode=0o700)
        os.makedirs(self.public, mode=0o755)
        os.chmod(self.root, 0o755)
        os.chmod(self.private, 0o700)
        os.chmod(self.public, 0o755)
        self.ca_cert = os.path.join(self.public, "ca.pem")
        self._ca_key = os.path.join(self.private, "ca.key")
        self._hosts = {}
        self._lock = threading.Lock()
        self._ready = False

    def prepare(self):
        with self._lock:
            if self._ready:
                return
            config = os.path.join(self.private, "ca.cnf")
            with open(config, "w", encoding="ascii") as handle:
                handle.write(
                    "[req]\ndistinguished_name=dn\n[dn]\n[v3_ca]\n"
                    "basicConstraints=critical,CA:TRUE\n"
                    "keyUsage=critical,keyCertSign,cRLSign\n"
                    "subjectKeyIdentifier=hash\n"
                )
            _openssl(
                [
                    "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", self._ca_key, "-out", self.ca_cert,
                    "-days", "2", "-sha256", "-subj", "/CN=Argo Broker Proxy CA",
                    "-config", config, "-extensions", "v3_ca",
                ]
            )
            os.chmod(self.ca_cert, 0o644)
            self._ready = True

    def certificate(self, host):
        self.prepare()
        with self._lock:
            if host in self._hosts:
                return self._hosts[host]
            tag = hashlib.sha256(host.encode("ascii")).hexdigest()[:16]
            key = os.path.join(self.private, tag + ".key")
            csr = os.path.join(self.private, tag + ".csr")
            cert = os.path.join(self.private, tag + ".pem")
            request_config = os.path.join(self.private, tag + ".req.cnf")
            extension_config = os.path.join(self.private, tag + ".ext.cnf")
            try:
                ipaddress.ip_address(host)
                alternate = "IP:" + host
            except ValueError:
                alternate = "DNS:" + host
            with open(request_config, "w", encoding="ascii") as handle:
                handle.write("[req]\ndistinguished_name=dn\n[dn]\n")
            with open(extension_config, "w", encoding="ascii") as handle:
                handle.write(
                    "[v3_leaf]\nbasicConstraints=critical,CA:FALSE\n"
                    "keyUsage=critical,digitalSignature,keyEncipherment\n"
                    "extendedKeyUsage=serverAuth\n"
                    "subjectAltName=" + alternate + "\n"
                )
            _openssl(
                [
                    "req", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", csr,
                    "-subj", "/CN=" + host, "-config", request_config,
                ]
            )
            _openssl(
                [
                    "x509", "-req", "-in", csr, "-CA", self.ca_cert, "-CAkey", self._ca_key,
                    "-CAcreateserial", "-out", cert, "-days", "2", "-sha256",
                    "-extfile", extension_config, "-extensions", "v3_leaf",
                ]
            )
            os.chmod(key, 0o600)
            os.chmod(cert, 0o644)
            self._hosts[host] = (cert, key)
            return cert, key

    def close(self):
        shutil.rmtree(self.root, ignore_errors=True)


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
        proxy = self.server.proxy
        try:
            endpoint = proxy.connect_target(self.path)
            parts = urlsplit(endpoint)
            cert, key = proxy.certificate(parts.hostname)
        except ScopeError as exc:
            self._deny(403, str(exc))
            return
        except (OSError, RuntimeError, subprocess.SubprocessError):
            self._deny(502, "Proxy TLS certificate unavailable")
            return
        self.close_connection = True
        try:
            self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            self.wfile.flush()
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)
            tls = context.wrap_socket(self.connection, server_side=True)
        except (OSError, ssl.SSLError):
            return
        try:
            self._relay_tls(proxy, tls, endpoint, parts.hostname, parts.port)
        except (OSError, ssl.SSLError, ValueError):
            pass
        finally:
            try:
                tls.close()
            except OSError:
                pass

    def _tls_reply(self, writer, status, content_type, body, head=False, keep=False):
        reason = http.client.responses.get(status, "OK")
        lines = [
            f"HTTP/1.1 {status} {reason}",
            f"Content-Type: {content_type}",
            f"Content-Length: {len(body)}",
            "Connection: keep-alive" if keep else "Connection: close",
        ]
        writer.write(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"))
        if not head and body:
            writer.write(body)
        writer.flush()

    def _relay_tls(self, proxy, tls, endpoint, host, port):
        tls.settimeout(TLS_IDLE_SECONDS)
        reader = tls.makefile("rb")
        writer = tls.makefile("wb")
        try:
            while True:
                line = reader.readline(MAX_INNER_HEADER + 1)
                if not line:
                    return
                if len(line) > MAX_INNER_HEADER or not line.endswith(b"\n"):
                    self._tls_reply(writer, 400, "text/plain", b"bad request\n")
                    return
                parts = line.decode("latin-1").strip().split(" ")
                if len(parts) != 3 or not parts[2].startswith("HTTP/"):
                    self._tls_reply(writer, 400, "text/plain", b"bad request\n")
                    return
                method, target, version = parts
                headers = {}
                while True:
                    header = reader.readline(MAX_INNER_HEADER + 1)
                    if not header:
                        return
                    if header in (b"\r\n", b"\n"):
                        break
                    if len(header) > MAX_INNER_HEADER:
                        self._tls_reply(writer, 400, "text/plain", b"bad request\n")
                        return
                    name, _, value = header.decode("latin-1").partition(":")
                    headers[name.strip().lower()] = value.strip()
                length_text = headers.get("content-length", "0")
                if not length_text.isdigit() or int(length_text) > MAX_INNER_BODY:
                    self._tls_reply(writer, 400, "text/plain", b"bad request\n")
                    return
                if int(length_text):
                    reader.read(int(length_text))
                keep = version == "HTTP/1.1" and headers.get("connection", "").lower() != "close"
                if method not in SCANNER_METHODS:
                    proxy.record_denial(method, target, "HTTP method is not permitted by the engagement")
                    self._tls_reply(
                        writer, 405, "application/json",
                        json.dumps({"error": "HTTP method is not permitted by the engagement"}).encode(),
                        keep=keep,
                    )
                    if keep:
                        continue
                    return
                host_header = headers.get("host", "")
                try:
                    parsed_host = urlsplit("//" + host_header)
                    header_name = (parsed_host.hostname or "").lower()
                    header_port = parsed_host.port or 443
                except ValueError:
                    header_name, header_port = "", 0
                if header_name != host.lower() or header_port != port:
                    proxy.record_denial(method, target, "Host header does not match the CONNECT target")
                    self._tls_reply(
                        writer, 403, "application/json",
                        json.dumps({"error": "Host header does not match the CONNECT target"}).encode(),
                        keep=keep,
                    )
                    if keep:
                        continue
                    return
                if target.startswith("/"):
                    url = endpoint + target
                elif target.startswith("https://"):
                    inner = urlsplit(target)
                    if (inner.hostname or "").lower() != host.lower() or (inner.port or 443) != port or inner.username:
                        proxy.record_denial(method, target, "Proxy requests must stay on the CONNECT origin")
                        self._tls_reply(
                            writer, 403, "application/json",
                            json.dumps({"error": "Proxy requests must stay on the CONNECT origin"}).encode(),
                            keep=keep,
                        )
                        if keep:
                            continue
                        return
                    path = inner.path or "/"
                    if inner.query:
                        path += "?" + inner.query
                    url = endpoint + path
                else:
                    self._tls_reply(writer, 403, "application/json", b'{"error":"Invalid request target"}', keep=keep)
                    if keep:
                        continue
                    return
                try:
                    response = proxy.forward(method, url)
                except ScopeError as exc:
                    message = str(exc)
                    status = 429 if "budget exhausted" in message else 504 if "deadline" in message else 403
                    proxy.record_denial(method, url, message)
                    self._tls_reply(
                        writer, status, "application/json",
                        json.dumps({"error": message}).encode(), head=method == "HEAD", keep=keep,
                    )
                    if keep:
                        continue
                    return
                head = method == "HEAD"
                response_headers = response["headers"]
                content_type = response_headers.get("content-type", "application/octet-stream")
                body = response["body"]
                declared = response_headers.get("content-length", "")
                if head and declared.isdigit():
                    size = declared
                else:
                    size = str(len(body))
                lines = [
                    f"HTTP/1.1 {response['status']} {http.client.responses.get(response['status'], 'OK')}",
                    f"Content-Type: {content_type}",
                    f"Content-Length: {size}",
                    "Connection: keep-alive" if keep else "Connection: close",
                ]
                for name, value in response_headers.items():
                    if name.lower() not in {"content-type", "content-length", "transfer-encoding", "connection"}:
                        lines.append(f"{name}: {value}")
                writer.write(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"))
                if not head and body:
                    writer.write(body)
                writer.flush()
                if not keep:
                    return
        finally:
            reader.close()
            writer.close()


class BrokerProxy:
    def __init__(self, broker, host="127.0.0.1", port=0):
        self.broker = broker
        self.host, self.port = host, port
        self.server = None
        self.thread = None
        self._lock = threading.Lock()
        self._forward_lock = threading.Lock()
        self._tls = None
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

    def connect_target(self, target):
        if not isinstance(target, str) or len(target) > 512 or any(ord(c) < 33 or ord(c) == 127 for c in target):
            raise ScopeError("Invalid CONNECT target")
        host, separator, port_text = target.rpartition(":")
        if not separator or not host or not port_text.isdigit():
            raise ScopeError("CONNECT requires an approved host and port")
        port = int(port_text)
        if not 1 <= port <= 65535:
            raise ScopeError("Invalid CONNECT port")
        endpoint = origin(f"https://{host}:{port}")
        if endpoint not in self.broker.engagement.scope.web_origins:
            raise ScopeError("HTTPS origin is outside the authorized scope")
        return endpoint

    def certificate(self, host):
        with self._lock:
            if self._tls is None:
                self._tls = _TLSMaterial()
            return self._tls.certificate(host)

    def tls_material(self):
        with self._lock:
            if self._tls is None:
                self._tls = _TLSMaterial()
            material = self._tls
        material.prepare()
        return {"directory": material.public, "ca": material.ca_cert}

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

    def denial_report(self):
        with self._lock:
            return [dict(item) for item in self.denied], self.denied_count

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
        with self._lock:
            if self._tls is not None:
                self._tls.close()
                self._tls = None
