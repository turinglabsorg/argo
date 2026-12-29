import threading
import time
from contextlib import contextmanager
from email.utils import formatdate
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import argo.network as network
from argo.contracts import Actions, Engagement, Limits, Scope
from argo.network import HTTPBroker
from argo.scope import ScopeError, authorize


@contextmanager
def site():
    hits = []

    class Handler(BaseHTTPRequestHandler):
        def answer(self, status, body=b"", headers=None):
            self.send_response(status)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            for name, value in (headers or {}).items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            hits.append((self.path, time.monotonic()))
            if self.path == "/limited":
                self.answer(503, b"unavailable", {"Retry-After": "2"})
            elif self.path == "/date":
                self.answer(503, b"unavailable", {"Retry-After": formatdate(time.time() + 2, usegmt=True)})
            elif self.path == "/far":
                self.answer(503, b"unavailable", {"Retry-After": "120"})
            elif self.path == "/busy":
                self.answer(429, b"slowed")
            elif self.path == "/challenge":
                self.answer(403, b"<html>Too Many Requests</html>")
            elif self.path == "/forbidden":
                self.answer(403, b"forbidden")
            else:
                self.answer(200, b"ok")

        def log_message(self, *_):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", hits
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def engage(endpoint, budget=50, rate=10, seconds=300, check=lambda: None):
    config = Engagement(
        id="host-backoff",
        purpose="Owned local fixture",
        scope=Scope(web_origins=[endpoint], http_methods=["GET", "HEAD", "OPTIONS"]),
        actions=Actions(local_audit=False, web_observe=True),
        limits=Limits(
            max_requests_per_second_per_target=rate,
            max_total_target_requests=budget,
            max_tool_seconds=seconds,
        ),
    )
    return authorize(config, "test", "fixture")


def stamps(hits, path):
    return [stamp for item, stamp in hits if item == path]


def test_retry_after_delays_the_next_hit_and_raises_the_level():
    with site() as (endpoint, hits):
        broker = HTTPBroker(engage(endpoint, budget=2))
        assert broker.get(endpoint + "/limited")["status"] == 503
        first, second = stamps(hits, "/limited")
        assert second - first >= 1.9
        state = broker.host_backoff(endpoint)
        assert state["level"] == 2
        assert 1.5 < state["until"] - time.monotonic() <= 2.0
        assert broker.requests == 2
        with pytest.raises(ScopeError, match="budget"):
            broker.get(endpoint + "/limited")


def test_http_date_retry_after_is_honoured_and_capped():
    with site() as (endpoint, _):
        broker = HTTPBroker(engage(endpoint))
        assert broker.request(endpoint + "/date", retries=0)["status"] == 503
        remaining = broker.host_backoff(endpoint)["until"] - time.monotonic()
        assert 0.9 < remaining <= 2.0
        assert broker.request(endpoint + "/far", retries=0)["status"] == 503
        remaining = broker.host_backoff(endpoint)["until"] - time.monotonic()
        assert 28.5 < remaining <= 30.0


def test_rate_limit_signal_decides_which_refusals_pause_the_host():
    with site() as (endpoint, _):
        broker = HTTPBroker(engage(endpoint))
        assert broker.request(endpoint + "/forbidden", retries=0)["status"] == 403
        assert broker.host_backoff(endpoint)["level"] == 0
        assert broker.request(endpoint + "/challenge", retries=0)["status"] == 403
        assert broker.host_backoff(endpoint)["level"] == 1
        assert broker.request(endpoint + "/busy", retries=0)["status"] == 429
        assert broker.host_backoff(endpoint)["level"] == 2


def test_clean_responses_return_the_host_to_the_baseline(monkeypatch):
    monkeypatch.setattr(network, "BACKOFF_BASE_SECONDS", 0.01)
    with site() as (endpoint, _):
        broker = HTTPBroker(engage(endpoint))
        for _ in range(network.BACKOFF_LEVELS):
            broker.request(endpoint + "/busy", retries=0)
        assert broker.host_backoff(endpoint)["level"] == network.BACKOFF_LEVELS
        for _ in range(network.BACKOFF_CLEAN_RESPONSES - 1):
            broker.request(endpoint + "/clean", retries=0)
        assert broker.host_backoff(endpoint)["level"] == network.BACKOFF_LEVELS
        started = time.monotonic()
        broker.request(endpoint + "/clean", retries=0)
        state = broker.host_backoff(endpoint)
        assert state["level"] == 0 and state["until"] == 0.0
        assert time.monotonic() - started < 0.5


def test_pause_adds_to_pacing_instead_of_replacing_it(monkeypatch):
    monkeypatch.setattr(network, "BACKOFF_BASE_SECONDS", 0.2)
    with site() as (endpoint, _):
        broker = HTTPBroker(engage(endpoint, rate=1))
        broker.request(endpoint + "/busy", retries=0)
        started = time.monotonic()
        broker.request(endpoint + "/clean", retries=0)
        assert time.monotonic() - started >= 0.65


def test_stop_request_interrupts_the_backoff_wait():
    class Stop(Exception):
        pass

    with site() as (endpoint, _):
        gate = {"armed": False, "calls": 0}

        def check():
            if gate["armed"]:
                gate["calls"] += 1
                if gate["calls"] >= 2:
                    raise Stop

        broker = HTTPBroker(engage(endpoint), check=check)
        broker.request(endpoint + "/far", retries=0)
        gate["armed"] = True
        started = time.monotonic()
        with pytest.raises(Stop):
            broker.request(endpoint + "/clean", retries=0)
        assert time.monotonic() - started < 0.5


def test_broker_deadline_interrupts_the_backoff_wait():
    with site() as (endpoint, _):
        broker = HTTPBroker(engage(endpoint, seconds=1))
        broker.request(endpoint + "/far", retries=0)
        started = time.monotonic()
        with pytest.raises(ScopeError, match="deadline"):
            broker.request(endpoint + "/clean", retries=0)
        assert time.monotonic() - started < 2.0
