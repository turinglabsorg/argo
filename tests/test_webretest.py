import json
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from test_providers import endpoint
from test_webmatrix import lab, matrix_engagement

from argo.confirmation import CLEAN, NONE, REVIEWER, confirmation_of, describe
from argo.evidence import EvidenceStore, read_evidence
from argo.finding_review import apply_review
from argo.formal_report import render_markdown
from argo.webagent import WebSession
from argo.webrepro import apply_web_result, run_web_probes, run_web_retest, web_verdict
from argo.webretest import ROLES, isolated_payload, select_retester

TITLE = "Sentinel finding title that the isolated lane must never see"
EXPLANATION = "Sentinel explanation text for the isolated lane"
REMEDIATION = "Sentinel remediation text"
APPROVAL = {"decision": "agree", "summary": "Probes bind to the claimed object",
            "test_assessment": "Controls and regression leave through the broker",
            "remaining_concerns": []}
ISOLATED_ANSWER = {"decision": "confirmed", "exchange": "exchange-3",
                   "reason": "the field appears in the recorded proof body"}


def web_finding(endpoint_url):
    return {
        "id": "a" * 16, "asset": endpoint_url + "/api/accounts/2", "rule": "argo.web.matrix-access",
        "title": TITLE, "severity": "medium", "explanation": EXPLANATION, "remediation": REMEDIATION,
        "status": "suspected", "evidence_ids": [], "verification": {},
    }


def leak_probes(endpoint_url):
    """Field and string leak on an allowed read; the baseline is the refused anonymous read."""
    return {
        "positive_control": {"role": "bob", "method": "GET", "url": endpoint_url + "/api/accounts/1", "expect": "allowed"},
        "negative_control": {"role": "anonymous", "method": "GET", "url": endpoint_url + "/api/accounts/2", "expect": "denied"},
        "regression": {
            "role": "bob", "method": "GET", "url": endpoint_url + "/api/accounts/2", "expect": "allowed",
            "forbidden_body_contains": ["000-00-0000"],
        },
    }


@contextmanager
def probe_session(tmp_path, endpoint_url, probes, name="run"):
    engagement = matrix_engagement(endpoint_url)
    store = EvidenceStore(tmp_path / name, engagement.id, "a" * 64, 10)
    session = WebSession(engagement, store)
    item = web_finding(endpoint_url)
    result = run_web_probes(session, item, {
        "finding_id": item["id"], "hypothesis": "alice reads bob's account",
        "expected_secure_behavior": "alice is refused and nothing internal is returned",
        "probes": probes,
    })
    evidence = store.add("agent_tool", {"action": {"tool": "findings.web_test"}, "result": result})
    apply_web_result(item, "findings.web_test", result, evidence)
    try:
        yield session, item, result, evidence
    finally:
        store.close()


def record_review(store, findings, item):
    def record(review_result):
        identity = store.add("agent_tool", {"action": {"tool": "security.review"}, "result": review_result})
        apply_review(findings, review_result, identity)
        return identity

    return record


def test_replay_confirms_a_verbatim_finding_on_the_live_lab(tmp_path, broker_hush):
    variant = {"value": "vulnerable"}
    with lab(variant) as endpoint_url:
        with probe_session(tmp_path, endpoint_url, leak_probes(endpoint_url)) as (session, item, result, evidence):
            retest = run_web_retest(session, item, {"finding_id": item["id"]})
            assert retest["replay"]["applicable"] and retest["replay"]["passed"]
            assert retest["replay"]["proof_probe"] == "regression"
            assert len(retest["replay"]["rounds"]) == 3
            assert all(entry["passed"] for entry in retest["replay"]["rounds"])
            assert retest["replay"]["rounds"][0]["exchanges"]["proof"]["matches"]["000-00-0000"]
            assert not any(retest["replay"]["rounds"][0]["exchanges"][role]["matches"]["000-00-0000"]
                           for role in ("baseline_before", "baseline_after"))
            assert retest["isolated"]["applicable"] is False
            assert retest["confirmation"] == CLEAN
            retest_evidence = session.store.add("agent_tool", {"action": {"tool": "findings.web_retest"}, "result": retest})
            for identity in retest["replay"]["evidence_ids"]:
                assert read_evidence(session.store.path, identity)["kind"] == "web_retest_probe"
            effective = {**item}
            from argo.webrepro import apply_web_retest
            apply_web_retest(effective, retest, retest_evidence)
            assert effective["verification"]["test_evidence_id"] == evidence
            assert len(effective["verification"]["retests"]) == 1
            assert "clean-room replay passed (3/3 rounds)" in describe(effective)
            candidate = web_verdict(effective, {
                "finding_id": effective["id"], "test_evidence_id": evidence, "interpretation": "reproduced",
                "explanation": "Controls passed and the regression probe returned forbidden content.",
            }, result)
            apply_web_result(effective, "findings.web_verdict", candidate, "c" * 64)
            assert effective["status"] == "confirmed" and effective["verification"]["state"] == "reproduced"
            assert confirmation_of(effective) == CLEAN
            assert describe(effective).startswith("clean-room replay passed (3/3 rounds)")


def test_replay_failure_never_refutes_and_falls_back_to_the_reviewer(tmp_path, broker_hush):
    variant = {"value": "vulnerable"}
    with lab(variant) as endpoint_url:
        with probe_session(tmp_path, endpoint_url, leak_probes(endpoint_url), name="fixed") as (session, item, result, evidence):
            variant["value"] = "secure"
            retest = run_web_retest(session, item, {"finding_id": item["id"]})
            assert retest["replay"]["applicable"] and not retest["replay"]["passed"]
            assert len(retest["replay"]["rounds"]) == 1
            assert "not in the fresh proof response" in retest["replay"]["reason"] or "status class" in retest["replay"]["reason"]
            assert retest["isolated"]["applicable"] is False
            assert "reviewer gate" in retest["isolated"]["reason"]
            assert retest["confirmation"] == REVIEWER
            from argo.webrepro import apply_web_retest
            apply_web_retest(item, retest, "b" * 64)
            assert item["status"] == "suspected"
            assert item["verification"]["state"] == "tested"
            assert confirmation_of(item) == NONE


def test_isolated_payload_carries_only_recorded_exchanges(tmp_path, broker_hush):
    variant = {"value": "vulnerable"}
    probes = leak_probes("")
    with lab(variant) as endpoint_url:
        probes = leak_probes(endpoint_url)
        with probe_session(tmp_path, endpoint_url, probes, name="iso") as (session, item, result, evidence):
            payload = isolated_payload(result, session.store.path)
            assert set(payload) == {"instruction", "exchanges", "expected_strings"}
            serialized = json.dumps(payload)
            for sentinel in (TITLE, EXPLANATION, REMEDIATION, item["id"]):
                assert sentinel not in serialized
            assert payload["expected_strings"] == ["000-00-0000"]
            assert [exchange["ref"] for exchange in payload["exchanges"]] == ["exchange-1", "exchange-2", "exchange-3"]
            assert [exchange["probe"] for exchange in payload["exchanges"]] == list(ROLES)
            proof = payload["exchanges"][2]
            assert proof["status"] == 200 and proof["body_bytes"] > 0
            assert proof["declared"] == [{"string": "000-00-0000", "expectation": "absent from the response body",
                                          "context": proof["declared"][0]["context"]}]
            assert "000-00-0000" in proof["declared"][0]["context"]
            assert payload["exchanges"][1]["status"] == 401


def test_isolated_lane_answers_with_a_recorded_exchange_and_sees_no_finding_text(tmp_path, broker_hush):
    variant = {"value": "vulnerable"}
    with lab(variant) as endpoint_url:
        probes = leak_probes(endpoint_url)
        for probe in probes.values():
            probe.pop("forbidden_body_contains", None)
        probes["regression"]["forbidden_fields"] = ["service_account_token"]
        with probe_session(tmp_path, endpoint_url, probes, name="iso-lane") as (session, item, result, evidence):
            with endpoint("ollama", replies=lambda _: ISOLATED_ANSWER) as (local, requests):
                select_retester(local)
                retest = run_web_retest(session, item, {"finding_id": item["id"]})
            assert retest["replay"]["applicable"] is False
            assert retest["isolated"]["applicable"] and retest["isolated"]["status"] == "complete"
            assert retest["isolated"]["decision"] == "confirmed"
            assert retest["isolated"]["exchange"] == "exchange-3"
            chats = [record["body"] for record in requests if record["path"] == "/api/chat"]
            assert chats
            assert TITLE not in json.dumps(chats[-1]) and EXPLANATION not in json.dumps(chats[-1])
            assert "service_account_token" in json.dumps(chats[-1])
            select_retester(None)


def test_retest_requires_unchanged_recorded_probe_evidence(tmp_path, broker_hush):
    from argo.webrepro import TOOLS

    assert TOOLS["findings.web_retest"]["required"] == ["finding_id"]
    variant = {"value": "vulnerable"}
    with lab(variant) as endpoint_url:
        with probe_session(tmp_path, endpoint_url, leak_probes(endpoint_url), name="guard") as (session, item, result, evidence):
            with pytest.raises(ValueError, match="latest unchanged findings.web_test evidence"):
                run_web_retest(session, {**item, "verification": {}}, {"finding_id": item["id"]})
            item["verification"]["state"] = "stale"
            with pytest.raises(ValueError, match="latest unchanged findings.web_test evidence"):
                run_web_retest(session, item, {"finding_id": item["id"]})


def test_report_labels_separate_clean_room_replay_from_reviewer_only():
    replay = {"applicable": True, "passed": True, "rounds": [{"round": n, "passed": True} for n in (1, 2, 3)]}
    base = {
        "id": "f" * 16, "title": "Cross-user object read", "severity": "high", "asset": "https://target.example/api/accounts/2",
        "explanation": "alice reads bob's record", "remediation": "authorize per subject",
        "evidence_ids": ["a" * 64], "verification": {"state": "reproduced"},
    }
    clean = {**base, "verification": {"state": "reproduced", "retests": [{"replay": replay, "confirmation": CLEAN}]}}
    reviewed = {**base, "id": "b" * 16, "verification": {"state": "reproduced", "reviews": [
        {"status": "complete", "decision": "agree", "proposed_verdict": "reproduced"}]}}
    assert confirmation_of(clean) == CLEAN
    assert confirmation_of(reviewed) == REVIEWER
    assert confirmation_of({**base, "verification": {"state": "inconclusive"}}) == NONE
    data = {
        "engagement_id": "report-fixture", "run_ids": ["run-1"], "origins": ["https://target.example"],
        "scans": [], "findings": [clean, reviewed], "coverage_gaps": [], "reviews": [],
    }
    document = render_markdown(data)
    assert "1 confirmed by clean-room replay, 1 by reviewer assessment only." in document
    assert "**Confirmation:** Confirmed by clean-room replay — clean-room replay passed (3/3 rounds)" in document
    assert "**Confirmation:** Confirmed by reviewer only" in document


def test_recording_refuses_a_string_outside_the_body_window(tmp_path, broker_hush):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            body = b"A" * 9000 + b"TAIL-SENTINEL"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    endpoint_url = f"http://127.0.0.1:{server.server_port}"
    try:
        engagement = matrix_engagement(endpoint_url)
        store = EvidenceStore(tmp_path / "window", engagement.id, "a" * 64, 10)
        session = WebSession(engagement, store)
        item = web_finding(endpoint_url)
        probes = {
            "positive_control": {"role": "anonymous", "method": "GET", "url": endpoint_url + "/big", "expect": "allowed",
                                 "forbidden_body_contains": ["TAIL-SENTINEL"]},
            "negative_control": {"role": "anonymous", "method": "GET", "url": endpoint_url + "/big", "expect": "denied"},
            "regression": {"role": "anonymous", "method": "GET", "url": endpoint_url + "/big", "expect": "allowed"},
        }
        with pytest.raises(ValueError, match="8 KiB"):
            run_web_probes(session, item, {
                "finding_id": item["id"], "hypothesis": "the tail string is disclosed",
                "expected_secure_behavior": "the response does not disclose the tail", "probes": probes,
            })
        store.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
