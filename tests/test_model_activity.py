import json
import threading

import pytest
from test_providers import endpoint
from textual.widgets import Static, TabbedContent, TextArea

from argo.agent_models import ReviewError, review, review_team
from argo.context_budget import ModelLimits
from argo.controller import Cancelled
from argo.model_activity import analysis_text
from argo.providers import CodingProfile, save_profile, save_role
from argo.tui import COMMANDS, LOGO, ArgoApp


def profiles(profile):
    return {role: profile.model_copy(update={"model": f"{role}-model"}) for role in ("analyst", "vuln", "deep")}


def test_review_streams_user_facing_fields_and_batches_long_source():
    result = {"summary": "Review complete", "suspected_findings": [{"path": "app.py", "issue": "Unbound SQL value", "remediation": "Bind query parameters"}]}
    with endpoint("ollama", replies=[result] * 10) as (profile, records):
        updates = []
        source = "value = 1\n" * 6000
        output = review(profile, {"app.py": source}, on_text=updates.append)
    records = [record for record in records if record["path"] == "/api/chat"]
    assert output["source_batches"] > 1
    assert len(records) == output["source_batches"]
    reconstructed = "".join(json.loads(record["body"]["messages"][-1]["content"])["app.py"] for record in records)
    assert reconstructed == source
    assert any("Review complete" in text and "Suspected issue: Unbound SQL value" in text for text in updates)
    assert all("Private scratchpad" not in text for text in updates)
    assert all(record["body"]["model"] == profile.model for record in records)


def test_analysis_preview_ignores_thinking_and_renders_partial_json():
    assert analysis_text('{"summary":"Inspecting the query') == "Inspecting the query"
    output = analysis_text(json.dumps({"thinking": "Private scratchpad", "summary": 'A "quoted" statement', "suspected_findings": [{"path": "app.py", "issue": "[link=example]literal[/link]", "remediation": "Bind inputs"}]}))
    assert "Private scratchpad" not in output
    assert 'A "quoted" statement' in output
    assert "Suspected issue: [link=example]literal[/link]" in output


def test_native_reasoning_arrives_before_the_answer():
    received = threading.Event()
    output = {"summary": "Review complete", "suspected_findings": []}
    thoughts, answers = [], []

    def chunks(body):
        yield {"message": {"thinking": "Inspecting ownership checks." + chr(27) + "[31m", "content": ""}, "done": False}
        assert received.wait(3), "Reasoning must be delivered before answer generation completes"
        yield {"message": {"content": json.dumps(output)}, "done": True, "done_reason": "stop"}

    def thinking(text):
        assert not answers
        thoughts.append(text)
        received.set()

    with endpoint("ollama", chunks=chunks) as (profile, _):
        result = review(profile, {"app.py": "value = 1"}, on_text=answers.append, on_reasoning=thinking)
    assert result["summary"] == "Review complete"
    assert thoughts and chr(27) not in thoughts[0]
    assert all("ownership checks" not in text for text in answers)


def test_truncated_review_expands_only_output_budget():
    final = {"summary": "Reviewed", "suspected_findings": []}
    with endpoint("openai", replies=lambda _: final, reasoning_tokens=8192, metadata={"context_length": 131072, "max_output_tokens": 16384}) as (profile, records):
        assert review(profile, {"app.py": "value = 1"})["summary"] == "Reviewed"
    bodies = [record["body"] for record in records if "messages" in record.get("body", {})]
    assert [body["max_tokens"] for body in bodies] == [4096, 16384]
    assert bodies[0]["messages"][1:] == bodies[1]["messages"][1:]


@pytest.mark.parametrize("chunks,category", [
    ([{"message": {"content": ""}, "done": True, "done_reason": "length"}], "length"),
    ([{"message": {"content": "{"}, "done": True}], "format"),
    ([{"error": "Never display this raw server error"}], "review"),
])
def test_review_classifies_failure_without_raw_error_disclosure(chunks, category):
    with endpoint("ollama", chunks=chunks) as (profile, _):
        with pytest.raises(ReviewError) as raised:
            review(profile, {"app.py": "value = 1"})
    assert raised.value.category == category
    assert "Never display" not in str(raised.value)


def test_cancellation_during_native_reasoning():
    cancelled = False

    def thinking(_):
        nonlocal cancelled
        cancelled = True

    def check():
        if cancelled:
            raise Cancelled("Cancelled")

    chunks = [{"message": {"thinking": "Checking access"}}, {"message": {"content": "{}"}, "done": True}]
    with endpoint("ollama", chunks=chunks) as (profile, _):
        with pytest.raises(Cancelled):
            review(profile, {"app.py": "value = 1"}, check, on_reasoning=thinking)


def test_review_team_starts_requests_and_isolates_one_failure():
    barrier = threading.Barrier(3, timeout=3)
    owner = threading.get_ident()
    completed, updates = [], []

    def chunks(body):
        barrier.wait()
        if body["model"] == "vuln-model":
            yield {"error": "Internal details must stay private"}
        else:
            yield {"message": {"thinking": "Reviewing the snapshot"}, "done": False}
            yield {"message": {"content": json.dumps({"summary": body["model"], "suspected_findings": []})}, "done": True}

    def progress(role, **details):
        assert threading.get_ident() == owner
        updates.append((role, details))

    def result(role, value):
        assert threading.get_ident() == owner
        completed.append(value)

    with endpoint("ollama", chunks=chunks) as (profile, records):
        results = review_team(profiles(profile), {"app.py": "value = 1"}, on_progress=progress, on_result=result)
    assert [r["role"] for r in results] == ["analyst", "vuln", "deep"]
    assert len(completed) == 3 and len([r for r in records if r["path"] == "/api/chat"]) == 3
    assert sum(r["status"] == "complete" for r in results) == 2
    assert results[1]["status"] == "failed" and "Internal details" not in str(results)
    assert {role for role, _ in updates} == {"analyst", "vuln", "deep"}


def test_review_team_cancels_silent_workers_and_keeps_completed_results():
    completed, released = threading.Event(), threading.Event()
    results = []

    def chunks(body):
        if body["model"] != "analyst-model":
            assert released.wait(3)
            return
        yield {"message": {"content": json.dumps({"summary": "Completed first", "suspected_findings": []})}, "done": True}

    def check():
        if completed.is_set():
            raise Cancelled("Stop remaining reviews")

    def result(role, value):
        results.append(value)
        completed.set()

    with endpoint("ollama", chunks=chunks) as (profile, _):
        try:
            with pytest.raises(Cancelled, match="remaining reviews"):
                review_team(profiles(profile), {"app.py": "value = 1"}, check, on_result=result)
        finally:
            released.set()
    assert [r["model"] for r in results] == ["analyst-model"]


def test_local_review_cancellation_interrupts_before_next_batch(monkeypatch):
    requests = []

    def respond(*args, **kwargs):
        requests.append(args)
        return {"summary": "Reviewed first batch", "suspected_findings": []}

    def check():
        if requests:
            raise Cancelled("Cancelled")

    monkeypatch.setattr("argo.agent_models.review_batch", respond)
    with endpoint("ollama") as (profile, _):
        with pytest.raises(Cancelled):
            review(profile, {"app.py": "value = 1\n" * 6000}, check)
    assert len(requests) == 1


def configured_settings(tmp_path):
    settings = tmp_path / "models.json"
    save_profile(CodingProfile(name="Main", protocol="openai", base_url="http://127.0.0.1:1/v1", model="meta/muse-spark-1.3-contributor"), settings)
    for role, name, model in [("reviewer", "Reviewer", "review-model"), ("analyst", "Analyst", "analyst-model"), ("vuln", "Vuln", "vuln-model"), ("deep", "Deep", "deep-model")]:
        save_profile(CodingProfile(name=name, protocol="openai", base_url="http://127.0.0.1:1/v1", model=model), settings)
        save_role(role, name, settings)
    save_role("coordinator", "Main", settings)
    return settings


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [(80, 24), (140, 44)])
async def test_welcome_models_live_activity_and_cancellation(tmp_path, monkeypatch, size):
    monkeypatch.setattr("argo.tui.doctor", lambda: {"configuration": {"status": "ready"}, "docker": {"status": "unavailable"}})
    monkeypatch.setattr("argo.tui.model_limits", lambda *_: ModelLimits(context_window=1048576, max_output_tokens=943718, source="Model API"))
    settings = configured_settings(tmp_path)
    app = ArgoApp(tmp_path / "runs", project=None, settings_path=settings)
    async with app.run_test(size=size) as pilot:
        await pilot.pause()
        welcome = app.query_one("#welcome", Static)
        assert LOGO in str(welcome.render())
        assert welcome.region.bottom <= app.query_one("#status").region.y
        roster = str(app.query_one("#model-roster", Static).render())
        assert all(label in roster for label in ["Main", "Reviewer", "Analyst", "Vuln", "Deep"])
        assert "/agent-demo" not in COMMANDS
        await pilot.press("f3")
        assert app.query_one("#views", TabbedContent).active == "models-tab"
        app.begin("Analysing source")
        app.progress({"run_id": "a" * 32, "stage": "security.review", "model": "analyst-model"})
        assert "Loading model" in str(app.model_messages["analyst-model"].render())
        app.progress({"run_id": "a" * 32, "stage": "security.review", "model": "analyst-model", "reasoning": "Following the ownership check [bold]literally[/bold]"})
        assert "reasoning" in str(app.model_messages[("analyst-model", "reasoning")].render())
        app.progress({"run_id": "a" * 32, "stage": "security.review", "model": "analyst-model", "text": "Checking query construction", "provisional": True})
        await pilot.pause()
        assert "Checking query construction" in app.query_one("#analyst-output", TextArea).text
        assert "Following the ownership" in app.query_one("#analyst-output", TextArea).text
        assert "provisional analysis" in str(app.model_messages["analyst-model"].render())
        app.progress({"run_id": "a" * 32, "stage": "security.review", "model": "analyst-model", "text": "Suspected issue: unbound SQL", "provisional": False})
        assert app.transcript[-1][1] == "Suspected issue: unbound SQL"
        assert any("Following the ownership" in text for _, text in app.transcript)
        app.progress({"run_id": "a" * 32, "stage": "security.review", "model": "review-model", "text": "Checking the proposed fix", "provisional": True})
        app.cancel_event.set()
        app.finish()
        assert app.model_activity["review-model"]["state"] == "Stopped"
        assert "1,048,576" in str(app.query_one("#coordinator-activity", Static).render())
        app.progress({"run_id": "a" * 32, "stage": "security.review", "model": "deep-model", "reasoning": "Inspecting object ownership"})
        app.progress({"run_id": "a" * 32, "stage": "security.review", "model": "deep-model", "text": "Suspected object access issue", "provisional": False})
        assert "Inspecting object ownership" in app.query_one("#deep-output", TextArea).text
        assert "Suspected object access issue" in app.query_one("#deep-output", TextArea).text


@pytest.mark.asyncio
@pytest.mark.parametrize("size", [(80, 24), (140, 44)])
async def test_interleaved_reviewers_keep_independent_live_widgets(tmp_path, monkeypatch, size):
    monkeypatch.setattr("argo.tui.doctor", lambda: {"configuration": {"status": "ready"}, "docker": {"status": "unavailable"}})
    monkeypatch.setattr("argo.tui.model_limits", lambda *_: ModelLimits())
    settings = configured_settings(tmp_path)
    app = ArgoApp(tmp_path / "runs", project=None, settings_path=settings)
    models = ["analyst-model", "vuln-model", "deep-model"]
    async with app.run_test(size=size) as pilot:
        await pilot.pause()
        app.begin("Parallel review")
        for model in models:
            app.progress({"run_id": "a" * 32, "stage": "security.review", "model": model})
        for index in range(4):
            for model in models:
                app.progress({"run_id": "a" * 32, "stage": "security.review", "model": model, "text": f"Observation {index}", "provisional": True})
        assert all(app.model_activity[model]["state"] == "Working" for model in models)
        assert len(app.model_messages) == 3
        assert len([entry for entry in app.transcript if "provisional analysis" in entry[0]]) == 3
        app.progress({"run_id": "a" * 32, "stage": "security.review", "model": "analyst-model", "text": "Completed", "provisional": False})
        assert app.model_activity["vuln-model"]["state"] == app.model_activity["deep-model"]["state"] == "Working"
        app.cancel_event.set()
        app.finish()
        assert app.model_activity["analyst-model"]["state"] == "Response complete"
        assert app.model_activity["vuln-model"]["state"] == app.model_activity["deep-model"]["state"] == "Stopped"


@pytest.mark.asyncio
async def test_live_reasoning_follows_tail_but_preserves_manual_scrolling(tmp_path, monkeypatch):
    monkeypatch.setattr("argo.tui.doctor", lambda: {"configuration": {"status": "ready"}, "docker": {"status": "unavailable"}})
    monkeypatch.setattr("argo.tui.model_limits", lambda *_: ModelLimits())
    app = ArgoApp(tmp_path / "runs", project=None, settings_path=configured_settings(tmp_path))
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.pause()
        await pilot.press("f3")
        app.begin("Review")
        output = app.query_one("#deep-output", TextArea)
        event = {"run_id": "a" * 32, "stage": "security.review", "model": "deep-model"}
        app.progress({**event, "reasoning": "\n".join(f"Check {index}" for index in range(40))})
        await pilot.pause()
        assert output.scroll_y > 0 and output.scroll_y == output.max_scroll_y
        output.scroll_home(animate=False)
        await pilot.pause()
        app.progress({**event, "reasoning": "\n".join(f"Check {index}" for index in range(50))})
        await pilot.pause()
        assert output.scroll_y == 0
