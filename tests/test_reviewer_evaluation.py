import runpy
from pathlib import Path

from test_providers import endpoint


def test_owned_review_controls_execute_and_evaluation_saves_results(tmp_path):
    script = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'scripts/evaluate_reviewers.py'))
    rubric = script['verify_controls']()
    assert len(rubric['positive']) == len(rubric['negative']) == 2
    final = {'summary': 'Fixture review', 'suspected_findings': []}
    with endpoint('ollama', replies=[final]) as (profile, records):
        report = script['evaluate']({'analyst': profile}, tmp_path / 'evaluation')
    assert len(report['source_sha256']) == 4
    assert report['reviews'][0]['result']['status'] == 'complete'
    assert report['reviews'][0]['role'] == 'analyst'
    assert any(record['path'] == '/api/chat' for record in records)
    assert (tmp_path / 'evaluation/report.json').stat().st_mode & 0o777 == 0o600
