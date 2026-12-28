import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from test_providers import endpoint, local_inference
from test_webmatrix import lab, matrix_engagement

from argo.agent import run_agent
from argo.agent_findings import tool_findings
from argo.contracts import MatrixCheck
from argo.evidence import EvidenceStore, read_evidence, verify
from argo.finding_review import apply_review
from argo.webagent import WebSession
from argo.webmatrix import run_matrix
from argo.webrepro import (
    apply_web_result,
    ensure_web_review,
    run_web_probes,
    web_verdict,
    web_verdict_guidance,
)

ASSESSMENT = {
    "decision": "agree", "summary": "The scoped probe evidence supports the verdict",
    "test_assessment": "Controls and regression exercised through the broker", "remaining_concerns": [],
}


@pytest.fixture
def broker_hush(monkeypatch):
    secrets = {"ARGO_TEST_ALICE": "tok-alice", "ARGO_TEST_BOB": "tok-bob", "ARGO_TEST_ADMIN": "tok-admin"}

    def fake_hush(args, timeout, check, stdin=None):
        assert args[1:3] == ["run", "--name"]
        assert args[4:8] == ["--env", "ARGO_WEB_CREDENTIAL", "--redact", "--"]
        assert args[-3:] == ["-I", "-m", "argo.webauth_worker"]
        process = subprocess.run(
            [sys.executable, "-I", "-m", "argo.webauth_worker"], input=stdin, capture_output=True,
            timeout=timeout, env={**os.environ, "ARGO_WEB_CREDENTIAL": secrets[args[3]]},
        )
        return process.returncode, process.stdout, process.stderr

    monkeypatch.setattr("argo.webprobe.hush_binary", lambda: "hush")
    monkeypatch.setattr("argo.webprobe.command", fake_hush)
    return secrets


def probes_for_alice_bob():
    return {
        "positive_control": {"role": "bob", "method": "GET", "url": "", "expect": "allowed"},
        "negative_control": {"role": "anonymous", "method": "GET", "url": "", "expect": "denied"},
        "regression": {"role": "alice", "method": "GET", "url": "", "expect": "denied"},
    }


def finding_from_matrix(tmp_path, endpoint_url, mode):
    engagement = matrix_engagement(endpoint_url)
    store = EvidenceStore(tmp_path / ("matrix-" + mode), engagement.id, "a" * 64, 10)
    session = WebSession(engagement, store)
    result = run_matrix(session)
    store.close()
    record = {"action": {"tool": "web.matrix"}, "result": result}
    findings = tool_findings(record, "b" * 64)
    target = next(item for item in findings if item["rule"] == "argo.web.matrix-access" and "/api/accounts/2" in item["title"])
    return target


def argument_probes(endpoint_url):
    probes = probes_for_alice_bob()
    probes["positive_control"]["url"] = endpoint_url + "/api/accounts/2"
    probes["negative_control"]["url"] = endpoint_url + "/api/accounts/1"
    probes["regression"]["url"] = endpoint_url + "/api/accounts/2"
    return probes


def test_web_probes_reproduce_then_verify_fix_and_lock_original_probes(tmp_path, broker_hush):
    variant = {"value": "vulnerable"}
    with lab(variant) as endpoint_url:
        item = finding_from_matrix(tmp_path, endpoint_url, "vulnerable")
        engagement = matrix_engagement(endpoint_url)
        store = EvidenceStore(tmp_path / "run", engagement.id, "a" * 64, 10)
        session = WebSession(engagement, store)
        arguments = {
            "finding_id": item["id"], "hypothesis": "alice can read bob's account",
            "expected_secure_behavior": "alice receives 403 on bob's account",
            "probes": argument_probes(endpoint_url),
        }
        result = run_web_probes(session, item, arguments)
        assert result["cases"]["positive_control"]["outcome"] == "passed"
        assert result["cases"]["negative_control"]["outcome"] == "passed"
        assert result["cases"]["regression"]["outcome"] == "assertion_failed"
        evidence = store.add("agent_tool", {"action": {"tool": "findings.web_test"}, "result": result})
        apply_web_result(item, "findings.web_test", result, evidence)
        assert item["status"] == "suspected" and item["verification"]["state"] == "tested"
        verdict_arguments = {
            "finding_id": item["id"], "test_evidence_id": evidence,
            "interpretation": "reproduced", "explanation": "Controls passed and the cross-owner probe was allowed.",
        }
        assert "reproduced" in web_verdict_guidance(item, result)["allowed_interpretations"]
        approved = web_verdict(item, verdict_arguments, result)
        assert approved["state"] == "reproduced"
        apply_web_result(item, "findings.web_verdict", approved, "c" * 64)
        assert item["status"] == "confirmed"
        assert item["verification"]["reproduction"]["test_evidence_id"] == evidence
        assert item["verification"]["test_hashes"] == result["test_hashes"]

        with pytest.raises(ValueError, match="unchanged probes"):
            changed = {**arguments, "probes": {**arguments["probes"], "regression": {**arguments["probes"]["regression"], "expect": "allowed"}}}
            run_web_probes(session, item, changed)
        with pytest.raises(ValueError, match="cannot be relabeled refuted"):
            web_verdict(item, {**verdict_arguments, "interpretation": "refuted"}, result)
        variant["value"] = "secure"
        fixed_arguments = {**arguments, "probes": argument_probes(endpoint_url)}
        fixed_result = run_web_probes(session, item, fixed_arguments)
        assert all(case["outcome"] == "passed" for case in fixed_result["cases"].values())
        fixed_evidence = store.add("agent_tool", {"action": {"tool": "findings.web_test"}, "result": fixed_result})
        apply_web_result(item, "findings.web_test", fixed_result, fixed_evidence)
        if_fixed = web_verdict(item, {
            "finding_id": item["id"], "test_evidence_id": fixed_evidence,
            "interpretation": "fixed", "explanation": "The unchanged original probes now all pass on the fixed target.",
        }, fixed_result)
        assert if_fixed["state"] == "fixed"
        apply_web_result(item, "findings.web_verdict", if_fixed, "d" * 64)
        assert item["status"] == "confirmed"
        store.close()


def test_web_verdict_requires_passing_controls_and_matching_evidence(tmp_path, broker_hush):
    with lab("vulnerable") as endpoint_url:
        item = finding_from_matrix(tmp_path, endpoint_url, "vulnerable")
        engagement = matrix_engagement(endpoint_url)
        store = EvidenceStore(tmp_path / "controls", engagement.id, "a" * 64, 10)
        session = WebSession(engagement, store)
        probes = argument_probes(endpoint_url)
        probes["positive_control"] = {"role": "bob", "method": "GET", "url": endpoint_url + "/api/accounts/1", "expect": "allowed"}
        # On the vulnerable fixture bob can read account 1, so use a denied expectation that fails instead.
        probes["positive_control"] = {"role": "bob", "method": "GET", "url": endpoint_url + "/always-missing", "expect": "allowed"}
        result = run_web_probes(session, item, {
            "finding_id": item["id"], "hypothesis": "probe", "expected_secure_behavior": "denial", "probes": probes,
        })
        assert result["cases"]["positive_control"]["outcome"] == "assertion_failed"
        evidence = store.add("agent_tool", {"action": {"tool": "findings.web_test"}, "result": result})
        apply_web_result(item, "findings.web_test", result, evidence)
        with pytest.raises(ValueError, match="both passing controls"):
            web_verdict(item, {
                "finding_id": item["id"], "test_evidence_id": evidence,
                "interpretation": "reproduced", "explanation": "Positive control failed but claim asserted.",
            }, result)
        with pytest.raises(ValueError, match="latest unchanged"):
            web_verdict(item, {
                "finding_id": item["id"], "test_evidence_id": "e" * 64,
                "interpretation": "reproduced", "explanation": "Wrong evidence id.",
            }, result)
        wrong = {**result, "finding_id": "f" * 16}
        with pytest.raises(ValueError, match="different finding"):
            web_verdict(item, {
                "finding_id": item["id"], "test_evidence_id": evidence,
                "interpretation": "reproduced", "explanation": "Borrowed evidence.",
            }, wrong)
        with pytest.raises(ValueError, match="denied expectation"):
            bad = {"finding_id": item["id"], "hypothesis": "x", "expected_secure_behavior": "y",
                   "probes": {**probes, "negative_control": {"role": "anonymous", "method": "GET", "url": endpoint_url + "/api/accounts/1", "expect": "denied", "forbidden_fields": ["internal_note"]}}}
            run_web_probes(session, item, bad)
        with pytest.raises(ValueError, match="outside the authorized scope"):
            escaped = {"finding_id": item["id"], "hypothesis": "x", "expected_secure_behavior": "y",
                       "probes": {**probes, "negative_control": {"role": "anonymous", "method": "GET", "url": "http://127.0.0.1:9/api/accounts/1", "expect": "denied"}}}
            run_web_probes(session, item, escaped)
        store.close()


def test_web_review_gate_confirms_only_after_qwen_agreement(tmp_path, broker_hush, monkeypatch):
    with lab("vulnerable") as endpoint_url:
        item = finding_from_matrix(tmp_path, endpoint_url, "vulnerable")
        engagement = matrix_engagement(endpoint_url)
        store = EvidenceStore(tmp_path / "gate", engagement.id, "a" * 64, 10)
        session = WebSession(engagement, store)
        result = run_web_probes(session, item, {
            "finding_id": item["id"], "hypothesis": "alice can read bob's account",
            "expected_secure_behavior": "alice receives 403 on bob's account",
            "probes": argument_probes(endpoint_url),
        })
        evidence = store.add("agent_tool", {"action": {"tool": "findings.web_test"}, "result": result})
        apply_web_result(item, "findings.web_test", result, evidence)
        arguments = {
            "finding_id": item["id"], "test_evidence_id": evidence,
            "interpretation": "reproduced", "explanation": "Controls passed and the regression probe was allowed.",
        }
        candidate = web_verdict(item, arguments, result)
        records = []

        def record(review_result):
            identity = store.add("agent_tool", {"action": {"tool": "security.review"}, "result": review_result})
            records.append(identity)
            apply_review([item], review_result, identity)
            return identity

        disagreement = {"decision": "disagree", "summary": "The probes do not bind to the claimed object",
                        "test_assessment": "Control checks a missing route", "remaining_concerns": ["Use bob's own object as control"]}
        with endpoint("ollama", replies=lambda _: disagreement) as (local, requests):
            monkeypatch.setattr("argo.inference.ENDPOINT", local.base_url)
            with pytest.raises(ValueError, match="did not approve"):
                ensure_web_review(item, arguments, result, store.path, record, lambda: None, lambda **event: None)
        assert item["verification"]["state"] == "tested" and item["status"] == "suspected"
        saved = read_evidence(store.path, records[-1])["data"]["result"]
        assert saved["finding_review"]["phase"] == "finding" and saved["decision"] == "disagree"
        assert saved["review_context"]["mode"] == "web_probes"
        assert "tok-alice" not in json.dumps(read_evidence(store.path, records[-1]))

        rejected = records[-1]
        with endpoint("ollama", replies=lambda _: ASSESSMENT) as (local, requests):
            monkeypatch.setattr("argo.inference.ENDPOINT", local.base_url)
            review_identity = ensure_web_review(item, arguments, result, store.path, record, lambda: None, lambda **event: None)
        assert review_identity != rejected and records[-1] == review_identity
        assert item["verification"]["reviews"][-1]["decision"] == "agree"
        assert item["verification"]["reviews"][-1]["phase"] == "finding"
        chats = [r["body"] for r in requests if r["path"] == "/api/chat"]
        assert chats and "web_probes" in json.dumps(chats[0]["messages"])
        apply_web_result(item, "findings.web_verdict", candidate, "c" * 64)
        assert item["status"] == "confirmed" and item["verification"]["state"] == "reproduced"
        store.close()


@pytest.mark.live
def test_scripted_web_engagement_gate_and_report_separation(tmp_path, monkeypatch, broker_hush):
    with lab("vulnerable") as endpoint_url:
        rows = [
            MatrixCheck(id="bob-control", origin=endpoint_url, role="bob", path="/api/accounts/2", expect="allowed"),
            MatrixCheck(id="alice-bob", origin=endpoint_url, role="alice", path="/api/accounts/2", expect="denied"),
        ]
        engagement = matrix_engagement(endpoint_url, rows)
        calls = 0
        state = {}

        def respond(body):
            nonlocal calls
            if any(message["content"].startswith("Summarize an ongoing") for message in body["messages"]):
                return {"summary": "Web finding recorded. Verification probes and verdict pending."}
            calls += 1
            messages = body["messages"]
            status = json.loads(messages[-1]["content"].split("Controller status:\n")[1]) if "Controller status:\n" in messages[-1]["content"] else {}
            if calls == 1:
                return {"action": "web.matrix", "parameters": {}}
            if calls == 2:
                return {"action": "findings.web_test", "parameters": {
                    "finding_id": state["id"], "hypothesis": "alice can read bob's account",
                    "expected_secure_behavior": "alice receives 403 on bob's account",
                    "probes": argument_probes(endpoint_url),
                }}
            if calls == 3:
                assert status["finding_verification"]["counts"] == {"tested": 1}
                return {"action": "finish", "parameters": {"summary": "Premature finish must be rejected"}}
            if calls == 4:
                assert "Verify every finding" in json.dumps(messages)
                return {"action": "findings.web_verdict", "parameters": {
                    "finding_id": state["id"], "test_evidence_id": state["test_evidence_id"],
                    "interpretation": "reproduced", "explanation": "Controls passed and the cross-owner probe was allowed.",
                }}
            assert status["finding_verification"]["counts"] == {"reproduced": 1}
            return {"action": "finish", "parameters": {"summary": "Confirmed web finding through the gated probe flow"}}

        def progress(event):
            if event.get("findings"):
                state["findings"] = event["findings"]
                for item in event["findings"]:
                    if item["rule"] == "argo.web.matrix-access" and "alice" in item["title"]:
                        state["id"] = item["id"]
                        state["test_evidence_id"] = item["verification"].get("test_evidence_id")

        with endpoint("ollama", replies=lambda _: ASSESSMENT) as (local, _), endpoint("openai", replies=respond) as (coding, _):
            coding = coding.model_copy(update={"context_window": 65536})
            monkeypatch.setattr("argo.inference.ENDPOINT", local.base_url)
            result = run_agent(
                "Run the declared authorization matrix, verify findings and report", tmp_path / "runs",
                engagement=engagement, coding=coding, use_mcp=False, on_progress=progress, max_steps=6,
                config=local_inference(local.base_url),
            )
    assert result["status"] == "complete", result
    path = Path(result["report"]).parent
    report = json.loads((path / "report.json").read_text())
    item = next(f for f in report["findings"] if f["rule"] == "argo.web.matrix-access")
    assert item["status"] == "confirmed" and item["verification"]["state"] == "reproduced"
    assert item["verification"]["reviews"][-1]["decision"] == "agree"
    assert item["id"] in report["verification_groups"]["confirmed"]
    assert report["verification_groups"]["rejected"] == [] and report["verification_groups"]["hypotheses"] == []
    text = (path / "report.md").read_text()
    for heading in ("### Confirmed", "### Hypotheses", "### Rejected", "### Incomplete checks"):
        assert heading in text
    assert item["title"] in text.split("### Confirmed")[1].split("### Hypotheses")[0]
    assert verify(path)["status"] == "verified"
    tokens = {"tok-alice", "tok-bob", "tok-admin"}
    for file in path.rglob("*"):
        if file.is_file():
            content = file.read_bytes()
            for token in tokens:
                assert token.encode() not in content


def test_header_assertion_probes_decide_a_header_finding(tmp_path, broker_hush):
    from argo.lab import lab_server

    def run(fixed):
        with lab_server(fixed=fixed) as endpoint_url:
            engagement = matrix_engagement(endpoint_url)
            store = EvidenceStore(tmp_path / ("hdr-" + str(fixed)), engagement.id, "a" * 64, 10)
            session = WebSession(engagement, store)
            item = {
                "id": "e" * 32, "rule": "zap.missing-csp", "asset": endpoint_url + "/",
                "title": "Missing Content-Security-Policy", "severity": "medium",
                "status": "suspected", "verification": {},
            }
            arguments = {
                "finding_id": item["id"], "hypothesis": "HTML response lacks CSP",
                "expected_secure_behavior": "HTML response carries a Content-Security-Policy header",
                "probes": {
                    "positive_control": {"role": "anonymous", "method": "GET", "url": endpoint_url + "/", "expect": "allowed"},
                    "negative_control": {"role": "anonymous", "method": "GET", "url": endpoint_url + "/missing", "expect": "denied"},
                    "regression": {
                        "role": "anonymous", "method": "GET", "url": endpoint_url + "/", "expect": "allowed",
                        "required_headers": ["content-security-policy"],
                    },
                },
            }
            result = run_web_probes(session, item, arguments)
            store.close()
            return result

    vulnerable = run(False)
    assert vulnerable["cases"]["positive_control"]["outcome"] == "passed"
    assert vulnerable["cases"]["negative_control"]["outcome"] == "passed"
    assert vulnerable["cases"]["regression"]["outcome"] == "assertion_failed"
    assert vulnerable["probes"]["regression"]["required_headers"] == ["content-security-policy"]
    secure = run(True)
    assert secure["cases"]["regression"]["outcome"] == "passed"


def test_probe_header_assertions_must_be_recorded_headers(tmp_path, broker_hush):
    endpoint_url = "http://127.0.0.1:9"
    engagement = matrix_engagement(endpoint_url)
    store = EvidenceStore(tmp_path / "hdr", engagement.id, "a" * 64, 5)
    session = WebSession(engagement, store)
    item = {"id": "f" * 32, "rule": "zap.missing-header", "asset": endpoint_url + "/", "title": "Header finding",
            "severity": "low", "status": "suspected", "verification": {}}

    def probes(overrides):
        base = {
            "positive_control": {"role": "anonymous", "method": "GET", "url": endpoint_url + "/", "expect": "allowed"},
            "negative_control": {"role": "anonymous", "method": "GET", "url": endpoint_url + "/missing", "expect": "denied"},
            "regression": {"role": "anonymous", "method": "GET", "url": endpoint_url + "/", "expect": "allowed"},
        }
        base["regression"].update(overrides)
        return {"finding_id": item["id"], "hypothesis": "h", "expected_secure_behavior": "e", "probes": base}

    for overrides, message in (
        ({"required_headers": ["x-powered-by"]}, "does not record"),
        ({"required_headers": ["content-security-policy"], "forbidden_headers": ["content-security-policy"]}, "both requires and forbids"),
        ({"forbidden_header_values": [{"name": "server", "contains": "x"}]}, "cannot assert headers"),
    ):
        if "forbidden_header_values" in overrides:
            arguments = probes({})
            arguments["probes"]["negative_control"].update(overrides)
            with pytest.raises(ValueError, match=message):
                run_web_probes(session, item, arguments)
        else:
            with pytest.raises(ValueError, match=message):
                run_web_probes(session, item, probes(overrides))
    store.close()


def test_body_assertion_probes_decide_a_body_finding(tmp_path, broker_hush):
    from argo.lab import lab_server

    with lab_server() as endpoint_url:
        engagement = matrix_engagement(endpoint_url)
        store = EvidenceStore(tmp_path / "body", engagement.id, "a" * 64, 10)
        session = WebSession(engagement, store)
        item = {
            "id": "1" * 32, "rule": "zap.90003", "asset": endpoint_url + "/",
            "title": "Sub Resource Integrity Attribute Missing", "severity": "medium",
            "status": "suspected", "verification": {},
        }
        arguments = {
            "finding_id": item["id"], "hypothesis": "HTML script tags carry no integrity attribute",
            "expected_secure_behavior": "script tags carry integrity attributes",
            "probes": {
                "positive_control": {
                    "role": "anonymous", "method": "GET", "url": endpoint_url + "/", "expect": "allowed",
                    "required_body_contains": ["Argo isolated fixture"],
                },
                "negative_control": {"role": "anonymous", "method": "GET", "url": endpoint_url + "/missing", "expect": "denied"},
                "regression": {
                    "role": "anonymous", "method": "GET", "url": endpoint_url + "/", "expect": "allowed",
                    "forbidden_body_contains": ["Argo isolated fixture"],
                },
            },
        }
        result = run_web_probes(session, item, arguments)
        store.close()
    assert result["cases"]["positive_control"]["outcome"] == "passed"
    assert result["cases"]["negative_control"]["outcome"] == "passed"
    assert result["cases"]["regression"]["outcome"] == "assertion_failed"
    assert result["probes"]["regression"]["forbidden_body_contains"] == ["Argo isolated fixture"]


def test_probe_body_assertions_are_bounded_text(tmp_path, broker_hush):
    endpoint_url = "http://127.0.0.1:9"
    engagement = matrix_engagement(endpoint_url)
    store = EvidenceStore(tmp_path / "body", engagement.id, "a" * 64, 5)
    session = WebSession(engagement, store)
    item = {"id": "2" * 32, "rule": "zap.90003", "asset": endpoint_url + "/", "title": "Body finding",
            "severity": "medium", "status": "suspected", "verification": {}}

    def arguments(overrides, target="regression"):
        base = {
            "positive_control": {"role": "anonymous", "method": "GET", "url": endpoint_url + "/", "expect": "allowed"},
            "negative_control": {"role": "anonymous", "method": "GET", "url": endpoint_url + "/missing", "expect": "denied"},
            "regression": {"role": "anonymous", "method": "GET", "url": endpoint_url + "/", "expect": "allowed"},
        }
        base[target].update(overrides)
        return {"finding_id": item["id"], "hypothesis": "h", "expected_secure_behavior": "e", "probes": base}

    for overrides, message in (
        ({"required_body_contains": ["x" * 129]}, "1 to 128 characters"),
        ({"forbidden_body_contains": ["   "]}, "1 to 128 characters"),
        ({"required_body_contains": ["integrity="], "forbidden_body_contains": ["integrity="]}, "both requires and forbids"),
    ):
        with pytest.raises(ValueError, match=message):
            run_web_probes(session, item, arguments(overrides))
    with pytest.raises(ValueError, match="cannot assert body text"):
        run_web_probes(session, item, arguments({"required_body_contains": ["integrity="]}, target="negative_control"))
    store.close()
