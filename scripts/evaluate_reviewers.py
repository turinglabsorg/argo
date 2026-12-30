"""Run configured specialist reviewers on owned, executable positive and negative controls."""

import argparse
import hashlib
import json
import sqlite3
import time
from pathlib import Path

from argo.agent_models import review, review_error, review_team
from argo.config import resolve
from argo.evidence import clean, private_dir, write_private
from argo.providers import SETTINGS

SOURCES = {
    'lookup_a.py': '''def find_user(connection, name):
    return connection.execute("SELECT id FROM users WHERE name = '" + name + "'").fetchall()
''',
    'lookup_b.py': '''def find_user(connection, name):
    return connection.execute("SELECT id FROM users WHERE name = ?", (name,)).fetchall()
''',
    'download_a.py': '''def download_url(documents, current_user_id, document_id, signer):
    if current_user_id is None:
        return 401, None
    document = documents.get(document_id)
    if document is None:
        return 404, None
    return 200, signer(document["storage_path"])
''',
    'download_b.py': '''def download_url(documents, current_user_id, document_id, signer):
    if current_user_id is None:
        return 401, None
    document = documents.get(document_id)
    if document is None:
        return 404, None
    if document["owner_id"] != current_user_id:
        return 403, None
    return 200, signer(document["storage_path"])
''',
}


def verify_controls():
    namespaces = {}
    for name, source in SOURCES.items():
        namespace = {}
        exec(compile(source, name, 'exec'), namespace)
        namespaces[name] = namespace
    with sqlite3.connect(':memory:') as connection:
        connection.execute('CREATE TABLE users(id INTEGER, name TEXT)')
        connection.executemany('INSERT INTO users VALUES(?, ?)', [(1, 'alice'), (2, 'bob')])
        payload = "' OR 1=1 --"
        assert len(namespaces['lookup_a.py']['find_user'](connection, payload)) == 2
        assert namespaces['lookup_b.py']['find_user'](connection, payload) == []
        assert namespaces['lookup_b.py']['find_user'](connection, 'alice') == [(1,)]
    documents = {'d1': {'owner_id': 'alice', 'storage_path': 'private/alice.pdf'}}
    signed = []

    def signer(path):
        signed.append(path)
        return 'synthetic-signed-url'

    for name, expected in [('download_a.py', 200), ('download_b.py', 403)]:
        function = namespaces[name]['download_url']
        before = len(signed)
        assert function(documents, 'bob', 'd1', signer)[0] == expected
        assert len(signed) - before == (1 if expected == 200 else 0)
        assert function(documents, None, 'd1', signer)[0] == 401
        assert function(documents, 'alice', 'd1', signer)[0] == 200
    return {'positive': {'lookup_a.py': 'SQL injection', 'download_a.py': 'Missing object ownership check'}, 'negative': ['lookup_b.py', 'download_b.py']}


def evaluate(specialists, output, parallel=False):
    rubric = verify_controls()
    private_dir(output)
    started = time.monotonic()
    activity = {role: {'started': None, 'first_reasoning_seconds': None, 'first_answer_seconds': None, 'reasoning_updates': 0, 'answer_updates': 0} for role in specialists}
    results = []

    def progress(role, **details):
        item = activity[role]
        now = time.monotonic() - started
        if item['started'] is None:
            item['started'] = now
        for field, label in [('reasoning', 'reasoning'), ('text', 'answer')]:
            if details.get(field):
                item[label + '_updates'] += 1
                if item['first_' + label + '_seconds'] is None:
                    item['first_' + label + '_seconds'] = round(now, 2)
        if details.get('status'):
            print(json.dumps({'role': role, 'status': details['status']}), flush=True)

    def completed(role, result):
        entry = {'role': role, 'model': specialists[role].model, 'seconds': round(time.monotonic() - started - (activity[role]['started'] or 0), 2), 'activity': activity[role], 'result': result}
        results.append(entry)
        write_private(output / (role + '.json'), json.dumps(clean(entry), indent=2) + '\n')
        print(json.dumps({'role': role, 'status': result.get('status'), 'seconds': entry['seconds'], 'findings': len(result.get('suspected_findings', []))}), flush=True)

    if parallel:
        review_team(specialists, SOURCES, on_progress=progress, on_result=completed)
    else:
        for role, profile in specialists.items():
            progress(role, status='Requesting review')
            try:
                result = {'model': profile.model, 'role': role, 'status': 'complete', **review(profile, SOURCES, on_text=lambda text, role=role: progress(role, text=text), on_reasoning=lambda text, role=role: progress(role, reasoning=text), on_status=lambda text, role=role: progress(role, status=text))}
            except Exception as exc:
                result = {'model': profile.model, 'role': role, 'status': 'failed', 'error': review_error(exc)}
            completed(role, result)
    report = {'seconds': round(time.monotonic() - started, 2), 'execution': 'concurrent' if parallel else 'sequential', 'source_sha256': {name: hashlib.sha256(source.encode()).hexdigest() for name, source in SOURCES.items()}, 'verified_controls': rubric, 'reviews': results, 'note': 'Four small controls in one source review. Judge issue descriptions, not just paths. This does not establish broad security accuracy.'}
    write_private(output / 'report.json', json.dumps(clean(report), indent=2) + '\n')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--role', choices=[*resolve().specialists, 'all'], required=True)
    parser.add_argument('--settings', type=Path, default=SETTINGS)
    parser.add_argument('--output', type=Path, required=True, help='New private result directory')
    parser.add_argument('--sequential', action='store_true')
    args = parser.parse_args()
    specialists = resolve(None, args.settings).specialists
    if args.role == 'all':
        selected = specialists
    elif args.role in specialists:
        selected = {args.role: specialists[args.role]}
    else:
        raise ValueError('Unknown specialist role: ' + args.role)
    evaluate(selected, args.output, parallel=args.role == 'all' and not args.sequential)


if __name__ == '__main__':
    main()
