import asyncio
import json
import threading
from pathlib import Path

import pytest
from test_providers import endpoint, local_inference
from textual.widgets import DataTable, TextArea

from argo.agent import run_agent
from argo.agent_findings import load_agent_findings, tool_findings
from argo.context_budget import ModelLimits
from argo.evidence import EvidenceStore, read_evidence, read_state, verify
from argo.finding_validation import check_review_backlog
from argo.tui import ArgoApp


def legacy_run(root):
    store = EvidenceStore(root, 'legacy-audit', 'a' * 64, 4)
    identity = store.add('agent_tool', {
        'action': {'tool': 'python.run', 'arguments': {'path': 'verify.py'}},
        'result': {'exit_code': 0, 'stdout': json.dumps({'findings': [
            {'id': 'AS-01', 'titolo': 'Missing ownership check', 'file': 'app.py', 'verdict': 'sfruttabile', 'evidenza': 'A static match only', 'status': 'confirmed', 'evidence_ids': ['f' * 64]},
        ]})},
    })
    report = {'kind': 'isolated_agent', 'project': '/untrusted/report/path', 'summary': 'One static observation', 'findings': [], 'tools': [{'tool': 'python.run', 'evidence_id': identity}]}
    (store.path / 'report.json').write_text(json.dumps(report))
    store.set('finding_count', 0)
    store.manifest()
    store.close()
    return store.path, report, identity


def test_legacy_findings_use_verified_records_not_model_verdicts(tmp_path):
    path, report, identity = legacy_run(tmp_path)
    findings = load_agent_findings(path, report)
    assert len(findings) == 1
    assert findings[0]['status'] == 'suspected'
    assert findings[0]['severity'] == 'info'
    assert findings[0]['evidence_ids'] == [identity]
    assert 'static' in findings[0]['explanation']
    target = path / 'evidence' / (identity + '.json')
    target.write_text('{}')
    with pytest.raises(ValueError, match='integrity'):
        load_agent_findings(path, report)


def test_plain_prose_and_invalid_paths_do_not_become_findings():
    assert tool_findings({'action': {'tool': 'python.run'}, 'result': {'exit_code': 0, 'stdout': 'There is a vulnerability'}}, 'a' * 64) == []
    assert tool_findings({'action': {'tool': 'security.review'}, 'result': {'suspected_findings': [{'path': '../outside', 'issue': 'Unsafe'}]}}, 'a' * 64) == []


@pytest.mark.live
@pytest.mark.parametrize('invalid', [None, 'evidence', 'path'])
def test_record_findings_over_http_persists_reports_and_live_progress(tmp_path, invalid):
    calls = 0
    def respond(body):
        nonlocal calls
        calls += 1
        if calls == 1:
            return {'action': 'workspace.read', 'parameters': {'path': 'app.py'}}
        if calls == 2:
            observed = next(json.loads(message['content'].split('\n', 1)[1]) for message in body['messages'] if message['content'].startswith('Observed tool result'))
            item = {'title': 'Ownership check missing', 'path': 'absent.py' if invalid == 'path' else 'app.py', 'severity': 'high', 'explanation': 'Read route has no ownership guard', 'remediation': 'Check ownership', 'evidence_ids': ['f' * 64 if invalid == 'evidence' else observed['evidence_id']]}
            return {'action': 'findings.record', 'parameters': {'findings': [item]}}
        return {'action': 'finish', 'parameters': {'summary': 'Review finished'}}
    progress = []
    with endpoint('openai', replies=respond) as (profile, _):
        result = run_agent('Review source without edits', tmp_path, seed={'app.py': 'value = 1'}, coordinator=profile, use_mcp=False, max_steps=3, on_progress=progress.append)
    path = Path(result['report']).parent
    report = json.loads((path / 'report.json').read_text())
    expected = 0 if invalid else 1
    assert len(report['findings']) == result['findings'] == read_state(path)['finding_count'] == expected
    assert bool([event for event in progress if event.get('findings')]) == (not invalid)
    if not invalid:
        assert report['findings'][0]['status'] == 'suspected'
        assert 'Ownership check missing' in (path / 'report.md').read_text()
    assert verify(path)['status'] == 'verified'


@pytest.mark.live
@pytest.mark.parametrize('model', ['deep', 'unconfigured'])
def test_third_reviewer_routes_over_http_and_persists_suspected_findings(tmp_path, monkeypatch, model):
    calls = []

    def local_reply(body):
        calls.append(body)
        return {'summary': 'Ownership must be checked', 'suspected_findings': [{'path': 'app.py', 'issue': 'Missing ownership check', 'remediation': 'Verify the owner'}]}

    request = {'action': 'security.review', 'parameters': {'model': model, 'paths': ['app.py']}}

    def coordinate(_body):
        # Ask for the specialist once and finish after it answered. Reading the specialist's own calls
        # keeps the intent even when a coordinator turn is retried or recovered before dispatch.
        return {'action': 'finish', 'parameters': {'summary': 'Review complete'}} if calls else request

    actions = coordinate if model == 'deep' else [request, {'action': 'finish', 'parameters': {'summary': 'Review complete'}}]
    with endpoint('ollama', replies=local_reply) as (local, _), endpoint('openai', replies=actions) as (coding, _):
        result = run_agent('Review using the configured specialist, without edits', tmp_path, seed={'app.py': 'value = 1'}, coordinator=coding, use_mcp=False, max_steps=3 if model == 'deep' else 2, config=local_inference(local))
    path = Path(result['report']).parent
    report = json.loads((path / 'report.json').read_text())
    trace = json.dumps({'status': report['status'], 'summary': report['summary'], 'coverage_gaps': report['coverage_gaps'], 'action_errors': report['action_errors'], 'provider_retries': report['provider_retries'], 'context_compactions': report['context_compactions']})[:1200]
    assert local.model in report['models']['specialists'].values(), trace
    if model == 'deep':
        assert len(calls) == 1 and calls[0]['model'] == local.model, trace
        assert len(report['findings']) == 1, trace
        assert report['findings'][0]['status'] == 'suspected'
        assert report['tools'][0]['model'] == local.model, trace
    else:
        assert calls == [] and report['findings'] == [], trace
    assert verify(path)['status'] == 'verified'


@pytest.mark.live
@pytest.mark.parametrize('failed', [False, True])
def test_parallel_review_saves_independent_evidence_and_coverage_gaps(tmp_path, monkeypatch, failed):
    barrier = threading.Barrier(3, timeout=3)

    def chunks(body):
        barrier.wait()
        if failed and body['model'] == 'vuln-model':
            yield {'error': 'Private internal failure'}
            return
        result = {'summary': 'Review complete', 'suspected_findings': [{'path': 'app.py', 'issue': 'Observation from ' + body['model'], 'remediation': 'Verify ownership'}]}
        yield {'message': {'content': json.dumps(result)}, 'done': True}

    actions = [{'action': 'security.review_all', 'parameters': {'paths': ['app.py']}}, {'action': 'finish', 'parameters': {'summary': 'Compared reviewer responses'}}]
    with endpoint('ollama', chunks=chunks) as (local, _), endpoint('openai', replies=actions) as (coding, _):
        specialists = {role: local.model_copy(update={'model': name}) for role, name in [('analyst', 'analyst-model'), ('vuln', 'vuln-model'), ('deep', 'deep-model')]}
        result = run_agent('Review with all configured models concurrently', tmp_path, seed={'app.py': 'value = 1'}, coordinator=coding, use_mcp=False, max_steps=2, config=local_inference(local, specialists))
    path = Path(result['report']).parent
    report = json.loads((path / 'report.json').read_text())
    individual = [r for r in report['tools'] if r['tool'] == 'security.review']
    assert {r['model'] for r in individual} == {'analyst-model', 'vuln-model', 'deep-model'}
    assert len(report['findings']) == (2 if failed else 3)
    assert len(report['coverage_gaps']) == (2 if failed else 1)
    assert report['status'] == 'incomplete'
    assert report['finding_verification']['counts'] == {'pending': 2 if failed else 3}
    assert all(f['status'] == 'suspected' for f in report['findings'])
    assert {f['evidence_ids'][0] for f in report['findings']} <= {r['evidence_id'] for r in individual}
    assert verify(path)['status'] == 'verified'


@pytest.mark.live
@pytest.mark.asyncio
async def test_failed_single_review_is_recorded_and_restored(tmp_path, monkeypatch):
    calls = []

    def chunks(body):
        calls.append(body)
        yield {'error': 'Private internal failure'}

    actions = [{'action': 'security.review', 'parameters': {'model': 'deep', 'paths': ['app.py']}}, {'action': 'finish', 'parameters': {'summary': 'Specialist unavailable'}}]
    with endpoint('ollama', chunks=chunks) as (local, _), endpoint('openai', replies=actions) as (coding, _):
        result = await asyncio.to_thread(run_agent, 'Review source without edits', tmp_path / 'runs', seed={'app.py': 'value = 1'}, coordinator=coding, use_mcp=False, max_steps=2, config=local_inference(local))
    assert len(calls) == 1 and calls[0]['model'] == local.model
    path = Path(result['report']).parent
    report = json.loads((path / 'report.json').read_text())
    event = report['tools'][0]
    assert event['tool'] == 'security.review' and event['model'] == local.model
    assert event['status'] == 'failed'
    saved = read_evidence(path, event['evidence_id'])['data']['result']
    assert saved['error'] and 'Private internal failure' not in str(saved)
    assert report['findings'] == [] and len(report['coverage_gaps']) == 1
    monkeypatch.setattr('argo.tui.doctor', lambda: {'ollama': {'local_models': []}})
    monkeypatch.setattr('argo.tui.model_limits', lambda *_: ModelLimits())
    app = ArgoApp(tmp_path / 'runs', project=None, settings_path=tmp_path / 'models.json')
    async with app.run_test(size=(80, 24)):
        app.resume(path.name)
        assert app.model_activity[local.model]['state'] == 'Error'
        assert app.model_activity[local.model]['text'] == saved['error']
    assert verify(path)['status'] == 'verified'


@pytest.mark.asyncio
async def test_legacy_specialist_gap_restores_error_without_changing_report(tmp_path, monkeypatch):
    path, report, _ = legacy_run(tmp_path / 'runs')
    report['models'] = {'specialists': {'deep': 'legacy-model'}}
    report['coverage_gaps'] = ['legacy-model: Review exceeded its deadline.']
    original = json.dumps(report)
    (path / 'report.json').write_text(original)
    monkeypatch.setattr('argo.tui.doctor', lambda: {'ollama': {'local_models': []}})
    monkeypatch.setattr('argo.tui.model_limits', lambda *_: ModelLimits())
    app = ArgoApp(tmp_path / 'runs', project=None, settings_path=tmp_path / 'models.json')
    async with app.run_test(size=(80, 24)):
        app.resume(path.name)
        assert app.model_activity['legacy-model']['state'] == 'Error'
        assert 'exceeded its deadline' in app.model_activity['legacy-model']['text']
    assert (path / 'report.json').read_text() == original


@pytest.mark.asyncio
@pytest.mark.parametrize('size', [(80, 24), (140, 44)])
async def test_reopen_legacy_run_populates_findings_and_count(tmp_path, monkeypatch, size):
    monkeypatch.setattr('argo.tui.doctor', lambda: {'ollama': {'status': 'unavailable', 'local_models': []}})
    monkeypatch.setattr('argo.tui.model_limits', lambda *_: ModelLimits())
    path, report, identity = legacy_run(tmp_path / 'runs')
    app = ArgoApp(tmp_path / 'runs', project=None, settings_path=tmp_path / 'models.json')
    async with app.run_test(size=size) as pilot:
        await pilot.pause()
        app.resume(path.name)
        await pilot.pause()
        assert app.project is None
        assert app.query_one('#findings', DataTable).row_count == 1
        assert 'suspected' in str(app.query_one('#findings', DataTable).get_row_at(0))
        assert identity in app.query_one('#finding-detail', TextArea).text
        assert app.query_one('#runs', DataTable).get_row_at(0)[3].plain == '1'
        findings = load_agent_findings(path, report)
        app.progress({'run_id': path.name, 'stage': 'findings', 'findings': findings * 1})
        assert app.query_one('#findings', DataTable).row_count == 1


def test_review_backlog_holds_back_new_files_only():
    cve = {'id': 'a' * 16, 'rule': 'agent.cve', 'asset': 'requirements.txt'}
    found = {'id': 'b' * 16, 'rule': 'agent.security.review', 'asset': 'app.py'}
    check_review_backlog([cve], ['app.py'], set())
    check_review_backlog([cve, found], ['app.py'], {'app.py'})
    with pytest.raises(ValueError, match='routes.py'):
        check_review_backlog([cve, found], ['app.py', 'routes.py'], {'app.py'})
    for resolved in ('reproduced', 'refuted', 'inconclusive', 'fixed'):
        check_review_backlog([cve, {**found, 'verification': {'state': resolved}}], ['routes.py'], set())
    for open_state in ('tested', 'stale'):
        with pytest.raises(ValueError, match=found['id']):
            check_review_backlog([{**found, 'verification': {'state': open_state}}], ['routes.py'], set())


@pytest.mark.live
def test_second_review_is_rejected_until_the_first_batch_is_resolved(tmp_path, monkeypatch):
    def chunks(body):
        result = {'summary': 'Review complete', 'suspected_findings': [{'path': 'app.py', 'issue': 'Missing authorization check', 'remediation': 'Verify ownership'}]}
        yield {'message': {'content': json.dumps(result)}, 'done': True}

    actions = [
        {'action': 'security.review', 'parameters': {'model': 'deep', 'paths': ['app.py']}},
        {'action': 'security.review', 'parameters': {'model': 'analyst', 'paths': ['app.py']}},
        {'action': 'security.review', 'parameters': {'model': 'vuln', 'paths': ['next.py']}},
        {'action': 'finish', 'parameters': {'summary': 'Stopped at the review gate'}},
    ]
    with endpoint('ollama', chunks=chunks) as (local, _), endpoint('openai', replies=actions) as (coding, _):
        result = run_agent('Review app.py', tmp_path, seed={'app.py': 'value = 1', 'next.py': 'value = 2'}, coordinator=coding, use_mcp=False, max_steps=4, config=local_inference(local))
    path = Path(result['report']).parent
    report = json.loads((path / 'report.json').read_text())
    assert [row['model'] for row in report['tools']] == [local.model, local.model]
    errors = [read_evidence(path, identity)['data']['error'] for identity in report['action_errors']]
    assert 'next.py' in errors[0] and 'findings.defer' in errors[0]
    assert 'Verify every finding before finishing' in errors[1]
    assert report['finding_verification']['counts'] == {'pending': 1}
    assert verify(path)['status'] == 'verified'
