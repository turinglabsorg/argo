import json
import sys
from pathlib import Path

import pytest

from argo.agent import run_agent
from argo.agent_findings import carried_findings
from argo.cli import main
from argo.contracts import Actions, Engagement, Scope
from argo.evidence import EvidenceStore
from argo.network import HTTPBroker
from argo.scope import ScopeError, authorize, normalize, origin
from argo.webagent import WebSession

PENDING = {
    "id": "0123456789abcdef", "asset": "https://app.example.test/api/orders", "rule": "agent.web.zap",
    "title": "Object access without role check", "severity": "high", "status": "suspected",
    "evidence_ids": ["a" * 64], "explanation": "A response carried another role's fields.",
    "remediation": "Enforce the role check on the object endpoint.",
}
RESOLVED = {**PENDING, "id": "fedcba9876543210", "status": "confirmed", "verification": {"state": "reproduced"}}


def engagement_for(origins=("https://app.example.test",)):
    return authorize(normalize(Engagement(
        id="ragusapass", purpose="Authorized web audit",
        scope=Scope(web_origins=list(origins)),
        actions=Actions(local_audit=False, web_observe=True, web_validate=True),
    )), "operator", "ticket-1", 24)


def write_run(root, run_id, report):
    run = Path(root) / run_id
    run.mkdir(parents=True)
    (run / "report.json").write_text(json.dumps(report))
    return run


def test_carried_findings_keeps_only_unresolved_and_binds_the_engagement(tmp_path):
    run_id = "1" * 32
    write_run(tmp_path, run_id, {
        "kind": "isolated_agent", "web": {"engagement": "ragusapass"},
        "findings": [PENDING, RESOLVED],
    })
    carried = carried_findings(tmp_path, run_id, "ragusapass")
    assert [item["id"] for item in carried] == [PENDING["id"]]
    with pytest.raises(ValueError, match="different engagement"):
        carried_findings(tmp_path, run_id, "other")
    with pytest.raises(ValueError, match="unavailable"):
        carried_findings(tmp_path, "2" * 32)


def test_carried_findings_rejects_duplicate_or_bad_ids(tmp_path):
    run_id = "3" * 32
    write_run(tmp_path, run_id, {"kind": "isolated_agent", "web": {"engagement": "ragusapass"}, "findings": [PENDING, PENDING]})
    with pytest.raises(ValueError, match="duplicate"):
        carried_findings(tmp_path, run_id, "ragusapass")
    write_run(tmp_path, "4" * 32, {"kind": "isolated_agent", "web": {"engagement": "ragusapass"},
                                   "findings": [{**PENDING, "id": "../bad"}]})
    with pytest.raises(ValueError, match="invalid or duplicate"):
        carried_findings(tmp_path, "4" * 32, "ragusapass")


def test_run_agent_validates_block_options(tmp_path):
    engagement = engagement_for(("https://app.example.test", "https://admin.example.test"))
    with pytest.raises(ValueError, match="verify phase"):
        run_agent("Check", tmp_path, phase="scan", carried_findings=[PENDING], use_mcp=False)
    with pytest.raises(ValueError, match="scope"):
        run_agent("Check", tmp_path, phase="scan", origin_filter="https://other.example.test",
                  engagement=engagement, use_mcp=False)
    with pytest.raises(ValueError, match="scan blocks"):
        run_agent("Check", tmp_path, phase="matrix", origin_filter="https://app.example.test",
                  engagement=engagement, use_mcp=False)
    with pytest.raises(ValueError, match="verify_limit requires"):
        run_agent("Check", tmp_path, phase="all", verify_limit=2, use_mcp=False)
    with pytest.raises(ValueError, match="between 1 and 50"):
        run_agent("Check", tmp_path, phase="verify", carried_findings=[PENDING], verify_limit=0, use_mcp=False)
    with pytest.raises(ValueError, match="scan blocks"):
        run_agent("Check", tmp_path, phase="matrix", nuclei_subset="http/exposures",
                  engagement=engagement, use_mcp=False)
    with pytest.raises(ValueError, match="template subdirectory"):
        run_agent("Check", tmp_path, phase="scan", nuclei_subset="../etc",
                  engagement=engagement, use_mcp=False)


def test_origin_filter_refuses_other_authorized_origins_before_any_request(tmp_path):
    engagement = engagement_for(("https://app.example.test", "https://admin.example.test"))
    broker = HTTPBroker(engagement, allowed_origin=origin("https://admin.example.test"))
    with pytest.raises(ScopeError, match="outside this block"):
        broker.request("https://app.example.test/", "GET")
    store = EvidenceStore(tmp_path, "isolated-agent", "0" * 64, 32)
    session = WebSession(engagement, store, origin_limit=origin("https://app.example.test"))
    with pytest.raises(ScopeError, match="outside this block"):
        session.request("https://admin.example.test/", "GET")
    with pytest.raises(ScopeError, match="outside this block"):
        session.crawl("https://admin.example.test/", 0, 1)
    store.close()


def test_cli_findings_from_and_origin_are_passed_to_the_run(tmp_path, monkeypatch):
    run_id = "5" * 32
    write_run(tmp_path / "runs", run_id, {
        "kind": "isolated_agent", "web": {"engagement": "ragusapass"}, "findings": [PENDING, RESOLVED],
    })
    captured = {}

    def run(task, root, **options):
        captured.update(options, root=root)
        return {"status": "complete"}

    monkeypatch.setattr("argo.cli.run_agent", run)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", [
        "argo", "--state-dir", str(tmp_path / "runs"), "agent", "Verify pending findings",
        "--phase", "verify", "--findings-from", run_id, "--no-mcp",
    ])
    assert main() == 0
    assert [item["id"] for item in captured["carried_findings"]] == [PENDING["id"]]
    assert captured["phase"] == "verify"
    assert captured["verify_limit"] is None


def test_cli_nuclei_subset_is_passed_to_the_run(tmp_path, monkeypatch):
    captured = {}

    def run(task, root, **options):
        captured.update(options, root=root)
        return {"status": "complete"}

    monkeypatch.setattr("argo.cli.run_agent", run)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", [
        "argo", "--state-dir", str(tmp_path / "runs"), "agent", "Scan exposures block",
        "--phase", "scan", "--nuclei-subset", "http/exposures", "--no-mcp",
    ])
    assert main() == 0
    assert captured["nuclei_subset"] == "http/exposures"
    assert captured["phase"] == "scan"


@pytest.mark.live
def test_verify_phase_carries_pending_findings_and_finishes_with_them(tmp_path, monkeypatch):
    from test_providers import endpoint

    engagement = engagement_for()
    actions = [{"action": "finish", "parameters": {"summary": "Carried findings remain for a further block."}}]
    with endpoint("openai", replies=actions) as (coding, _):
        result = run_agent(
            "Verify carried findings", tmp_path, coding=coding, use_mcp=False, skip_local_reviews=True,
            max_steps=2, phase="verify", carried_findings=[PENDING], engagement=engagement,
        )
    assert result["status"] == "complete", result
    report = json.loads((Path(result["report"]).parent / "report.json").read_text())
    assert [item["id"] for item in report["findings"]] == [PENDING["id"]]
    assert any("Carried 1 unresolved findings" in gap for gap in report["coverage_gaps"])
