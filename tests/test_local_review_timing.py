import json
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_providers import endpoint, local_inference

from argo.agent import run_agent
from argo.agent_models import review, review_limits
from argo.context_budget import ModelLimits
from argo.evidence import read_evidence, verify
from argo.providers import LIMIT_CACHE


def test_review_limits_follow_the_configured_endpoint():
    with endpoint("openai", metadata={"context_length": 65536}) as (profile, _):
        assert review_limits(profile).context_window == 65536
    with endpoint("openai") as (profile, _):
        assert review_limits(profile).context_window == 16384


def test_a_review_takes_its_window_from_the_endpoint_it_talks_to():
    stale = ModelLimits(context_window=1024)

    def reply(_):
        return {"summary": "Reviewed source", "suspected_findings": []}

    metadata = {"capabilities": ["completion", "thinking"], "model_info": {"qwen35.context_length": 65536}}
    with endpoint("ollama", replies=reply, metadata=metadata) as (profile, records):
        key = (profile.protocol, profile.base_url, profile.model, profile.credential, profile.context_window)
        LIMIT_CACHE[key] = (time.monotonic(), stale)
        review(profile, {"app.py": "value = 1"})
        chats = [record["body"] for record in records if record["path"] == "/api/chat"]
        probes = [record for record in records if record["path"] == "/api/show"]
        assert len(probes) == 1
        assert len(chats) == 1
        assert chats[0]["options"]["num_ctx"] == 65536


@pytest.mark.live
def test_long_specialist_review_completes_through_controller_and_saves_evidence(tmp_path, monkeypatch):
    clock = SimpleNamespace(value=10.0)
    monkeypatch.setattr("argo.agent.time", SimpleNamespace(monotonic=lambda: clock.value))

    def response(_):
        clock.value += 1900
        return {"summary": "Reviewed source", "suspected_findings": []}

    actions = [
        {"action": "security.review", "parameters": {"model": "analyst", "paths": ["app.py"]}},
        {"action": "finish", "parameters": {"summary": "Review complete"}},
    ]
    with endpoint("ollama", replies=response) as (local, _), endpoint("openai", replies=actions) as (coding, _):
        result = run_agent("Review source without edits", tmp_path, seed={"app.py": "value = 1"},
                           coordinator=coding, use_mcp=False, required_reviews=("analyst",), max_steps=2,
                           task_deadline=14400, config=local_inference(local))
    assert result["status"] == "complete"
    path = Path(result["report"]).parent
    report = json.loads((path / "report.json").read_text())
    assert report["coverage_gaps"] == []
    saved = read_evidence(path, report["tools"][0]["evidence_id"])["data"]["result"]
    assert saved["model"] == local.model and saved["summary"] == "Reviewed source"
    assert verify(path)["status"] == "verified"


@pytest.mark.live
@pytest.mark.parametrize("required,elapsed,accepted,mode", [
    (("analyst",), 2200, True, "offline"),
    (("deep",), 2200, True, "offline"),
    (("deep",), 14401, False, "offline"),
    ((), 2200, False, "offline"),
    ((), 2200, True, "connected"),
    ((), 14401, False, "connected"),
])
def test_required_review_budget_covers_source_reading_before_inference(tmp_path, monkeypatch, required, elapsed, accepted, mode):
    clock = SimpleNamespace(value=10.0)
    monkeypatch.setattr("argo.agent.time", SimpleNamespace(monotonic=lambda: clock.value))

    def progress(event):
        if event["stage"] == "workspace.read":
            clock.value = 10.0 + elapsed

    actions = [{"action": "workspace.read", "parameters": {"path": "app.py"}}]
    if required:
        actions.append({"action": "security.review", "parameters": {"model": required[0], "paths": ["app.py"]}})
    actions.append({"action": "finish", "parameters": {"summary": "The owned source was read and reviewed."}})
    with endpoint("ollama", replies=[{"summary": "Reviewed", "suspected_findings": []}]) as (local, records), endpoint("openai", replies=actions) as (coding, _):
        result = run_agent("Audit source after a long initial inventory", tmp_path, seed={"app.py": "value = 1"},
                           coordinator=coding, use_mcp=False, required_reviews=required, max_steps=4, on_progress=progress,
                           intelligence_mode=mode, task_deadline=14400 if accepted else None,
                           config=local_inference(local))
    assert result["status"] == ("complete" if accepted else "failed")
    if not accepted:
        assert result["summary"] == "Agent task deadline exceeded"
    assert len([record for record in records if record["path"] == "/api/chat"]) == int(accepted and bool(required))
    assert verify(Path(result["report"]).parent)["status"] == "verified"


@pytest.mark.live
@pytest.mark.parametrize("elapsed,accepted", [(2200, True), (14401, False)])
def test_skipped_local_reviews_keep_four_hour_finding_queue(tmp_path, monkeypatch, elapsed, accepted):
    clock = SimpleNamespace(value=10.0)
    monkeypatch.setattr("argo.agent.time", SimpleNamespace(monotonic=lambda: clock.value))

    def progress(event):
        if event["stage"] == "workspace.read":
            clock.value = 10.0 + elapsed

    actions = [
        {"action": "workspace.read", "parameters": {"path": "app.py"}},
        {"action": "finish", "parameters": {"summary": "The owned source was read without model reviews."}},
    ]
    with endpoint("openai", replies=actions) as (coding, _):
        result = run_agent(
            "Audit source after a long initial inventory", tmp_path, seed={"app.py": "value = 1"},
            coordinator=coding, use_mcp=False, skip_reviews=True, max_steps=4, on_progress=progress,
            intelligence_mode="offline", task_deadline=14400,
        )
    assert result["status"] == ("complete" if accepted else "failed")
    if not accepted:
        assert result["summary"] == "Agent task deadline exceeded"
    assert verify(Path(result["report"]).parent)["status"] == "verified"
