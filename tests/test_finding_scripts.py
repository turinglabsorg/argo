import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from argo.evidence import EvidenceStore
from argo.finding_scripts import build_verification

ROLES = ("positive_control", "negative_control", "regression")


def _make_store(tmp_path):
    store = EvidenceStore(tmp_path / "state", "engagement-1", "0" * 64, 250)
    return store


def _serve(mapping, headers=None, bodies=None):
    headers = headers or {}
    bodies = bodies or {}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(mapping.get(self.path, 404))
            for name, value in headers.get(self.path, {}).items():
                self.send_header(name, value)
            body = bodies.get(self.path, b"")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, *args):
            pass
    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def test_generated_script_exit_codes(tmp_path):
    # Build a finding whose probes point at a live local server.
    server = _serve({"/me": 200, "/denied": 403, "/victim": 200})
    try:
        port = server.server_address[1]
        store = _make_store(tmp_path)
        probes = {
            "positive_control": {"role": "owner", "method": "GET", "url": f"http://127.0.0.1:{port}/me", "expect": "allowed"},
            "negative_control": {"role": "anonymous", "method": "GET", "url": f"http://127.0.0.1:{port}/denied", "expect": "denied"},
            "regression": {"role": "anonymous", "method": "GET", "url": f"http://127.0.0.1:{port}/victim", "expect": "denied"},
        }
        evidence_id = store.add("agent_tool", {"tool": "findings.web_test", "result": {"probes": probes}})
        store.close()
        finding = {"id": "b" * 16, "asset": f"http://127.0.0.1:{port}/victim", "rule": "nuclei.test",
                   "title": "IDOR probe", "severity": "high", "status": "confirmed",
                   "verification": {"state": "reproduced", "test_evidence_id": evidence_id, "tests": {r: r for r in ROLES}}}
        index = build_verification(store.path, [finding], store.run_id)
        assert index["findings"][0]["verifiable"] is True
        script = store.path / index["findings"][0]["script"].removeprefix("verification/") if False else store.path / "verification" / Path(index["findings"][0]["script"]).name
        proc = subprocess.run([sys.executable, str(script)], capture_output=True, text=True, timeout=30)
        assert proc.returncode == 1 and "CONFIRMED" in proc.stdout
        # Same probes, secure server: regression denied -> refuted.
        secure = _serve({"/me": 200, "/denied": 403, "/victim": 403})
        try:
            port2 = secure.server_address[1]
            text = script.read_text().replace(str(port), str(port2))
            script2 = store.path / "verification" / "verify_secure.py"
            script2.write_text(text)
            proc = subprocess.run([sys.executable, str(script2)], capture_output=True, text=True, timeout=30)
            assert proc.returncode == 0 and "REFUTED" in proc.stdout
        finally:
            secure.shutdown()
    finally:
        server.shutdown()


def test_unverifiable_finding_gets_honest_script(tmp_path):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    finding = {"id": "c" * 16, "asset": "src/app.py", "rule": "agent.observation", "title": "Suspected issue",
               "severity": "low", "status": "suspected", "verification": {"state": "pending"}}
    index = build_verification(run_dir, [finding], "run-1")
    assert index["findings"][0]["verifiable"] is False
    proc = subprocess.run([sys.executable, str(run_dir / "verification" / ("verify_" + "c" * 16 + ".py"))], capture_output=True, text=True)
    assert proc.returncode == 2 and "no findings.web_test" in proc.stdout
    assert json.loads((run_dir / "verification" / "index.json").read_text())["findings"][0]["finding_id"] == "c" * 16


def test_generated_script_checks_header_assertions(tmp_path):
    vulnerable = _serve({"/me": 200, "/denied": 403, "/victim": 200})
    try:
        port = vulnerable.server_address[1]
        store = _make_store(tmp_path)
        probes = {
            "positive_control": {"role": "anonymous", "method": "GET", "url": f"http://127.0.0.1:{port}/me", "expect": "allowed"},
            "negative_control": {"role": "anonymous", "method": "GET", "url": f"http://127.0.0.1:{port}/denied", "expect": "denied"},
            "regression": {"role": "anonymous", "method": "GET", "url": f"http://127.0.0.1:{port}/victim", "expect": "allowed",
                           "required_headers": ["content-security-policy"]},
        }
        evidence_id = store.add("agent_tool", {"tool": "findings.web_test", "result": {"probes": probes}})
        store.close()
        finding = {"id": "d" * 16, "asset": f"http://127.0.0.1:{port}/victim", "rule": "zap.missing-csp",
                   "title": "Missing Content-Security-Policy", "severity": "medium", "status": "confirmed",
                   "verification": {"state": "reproduced", "test_evidence_id": evidence_id, "tests": {r: r for r in ROLES}}}
        index = build_verification(store.path, [finding], store.run_id)
        script = store.path / "verification" / Path(index["findings"][0]["script"]).name
        proc = subprocess.run([sys.executable, str(script)], capture_output=True, text=True, timeout=30)
        assert proc.returncode == 1 and "CONFIRMED" in proc.stdout and "missing:content-security-policy" in proc.stdout
        secure = _serve({"/me": 200, "/denied": 403, "/victim": 200},
                        {"/victim": {"Content-Security-Policy": "default-src 'none'"}})
        try:
            port2 = secure.server_address[1]
            script2 = store.path / "verification" / "verify_secure_csp.py"
            script2.write_text(script.read_text().replace(str(port), str(port2)))
            proc = subprocess.run([sys.executable, str(script2)], capture_output=True, text=True, timeout=30)
            assert proc.returncode == 0 and "REFUTED" in proc.stdout
        finally:
            secure.shutdown()
    finally:
        vulnerable.shutdown()


def test_generated_script_checks_body_assertions(tmp_path):
    vulnerable = _serve({"/me": 200, "/denied": 403, "/victim": 200}, bodies={"/victim": b"<html>no integrity here</html>"})
    try:
        port = vulnerable.server_address[1]
        store = _make_store(tmp_path)
        probes = {
            "positive_control": {"role": "anonymous", "method": "GET", "url": f"http://127.0.0.1:{port}/me", "expect": "allowed"},
            "negative_control": {"role": "anonymous", "method": "GET", "url": f"http://127.0.0.1:{port}/denied", "expect": "denied"},
            "regression": {"role": "anonymous", "method": "GET", "url": f"http://127.0.0.1:{port}/victim", "expect": "allowed",
                           "required_body_contains": ["integrity="]},
        }
        evidence_id = store.add("agent_tool", {"tool": "findings.web_test", "result": {"probes": probes}})
        store.close()
        finding = {"id": "e" * 16, "asset": f"http://127.0.0.1:{port}/victim", "rule": "zap.90003",
                   "title": "Sub Resource Integrity Attribute Missing", "severity": "medium", "status": "confirmed",
                   "verification": {"state": "reproduced", "test_evidence_id": evidence_id, "tests": {r: r for r in ROLES}}}
        index = build_verification(store.path, [finding], store.run_id)
        script = store.path / "verification" / Path(index["findings"][0]["script"]).name
        proc = subprocess.run([sys.executable, str(script)], capture_output=True, text=True, timeout=30)
        assert proc.returncode == 1 and "CONFIRMED" in proc.stdout and "missing:integrity=" in proc.stdout
        secure = _serve({"/me": 200, "/denied": 403, "/victim": 200},
                        bodies={"/victim": b'<script src="app.js" integrity="sha384-abc"></script>'})
        try:
            port2 = secure.server_address[1]
            script2 = store.path / "verification" / "verify_secure_sri.py"
            script2.write_text(script.read_text().replace(str(port), str(port2)))
            proc = subprocess.run([sys.executable, str(script2)], capture_output=True, text=True, timeout=30)
            assert proc.returncode == 0 and "REFUTED" in proc.stdout
        finally:
            secure.shutdown()
    finally:
        vulnerable.shutdown()
