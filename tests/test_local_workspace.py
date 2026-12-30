import json
import subprocess
import sys
from pathlib import Path

import pytest

from argo.agent import run_agent
from argo.cli import main
from argo.config import Resolved
from argo.contracts import Actions, Engagement, Scope
from argo.evidence import EvidenceStore
from argo.providers import CodingProfile
from argo.scope import normalize, save
from argo.workspace import local_run_directory

FIXTURE = CodingProfile(name="Fixture", protocol="openai", base_url="http://127.0.0.1:9/v1", model="fixture")
CONFIG = Resolved(coordinator=FIXTURE, coder=FIXTURE)


def test_local_run_directory_lives_under_untracked_argo_tree(tmp_path):
    base = tmp_path / "checkout"
    base.mkdir()
    subprocess.run(["git", "init", "-q", str(base)], check=True)
    state_root, run_id, workspace = local_run_directory(base / ".argo", "ragusapass")
    assert state_root == base / ".argo" / "ragusapass"
    assert workspace == state_root / run_id / "workspace"
    assert workspace.is_dir()
    assert (base / ".argo" / ".gitignore").read_text() == "*\n"
    assert (workspace.stat().st_mode & 0o777) == 0o700
    status = subprocess.run(["git", "-C", str(base), "status", "--porcelain"], capture_output=True, text=True, check=True)
    assert status.stdout == ""


def test_local_run_directory_sanitizes_label_and_rejects_symlink(tmp_path):
    root = tmp_path / ".argo"
    state_root, _, workspace = local_run_directory(root, "../../outside/name")
    assert state_root.parent == root
    assert workspace.is_relative_to(root / "outside-name")
    target = tmp_path / "target"
    target.mkdir()
    link = tmp_path / "linked" / ".argo"
    link.parent.mkdir()
    link.symlink_to(target)
    with pytest.raises(ValueError, match="symlink"):
        local_run_directory(link, "ragusapass")


def test_evidence_store_accepts_explicit_run_id_inside_local_run(tmp_path):
    state_root, run_id, workspace = local_run_directory(tmp_path / ".argo", "ragusapass")
    store = EvidenceStore(state_root, "isolated-agent", "0" * 64, 32, run_id=run_id)
    assert store.path == workspace.parent
    store.close()
    with pytest.raises(ValueError, match="already contains a run"):
        EvidenceStore(state_root, "isolated-agent", "0" * 64, 32, run_id=run_id)


def test_cli_isolated_works_in_local_untracked_directory(tmp_path, monkeypatch):
    checkout = tmp_path / "argo-mini"
    checkout.mkdir()
    captured = {}

    def run(task, root, **options):
        captured.update(options, root=root)
        return {"status": "complete"}

    monkeypatch.setattr("argo.cli.run_agent", run)
    monkeypatch.chdir(checkout)
    monkeypatch.setattr(sys, "argv", ["argo", "agent", "Check fixture", "--isolated", "--no-mcp"])
    assert main() == 0
    run_id = captured["run_id"]
    assert len(run_id) == 32
    assert captured["root"] == checkout / ".argo" / "argo-mini"
    assert captured["project"] == checkout / ".argo" / "argo-mini" / run_id / "workspace"
    assert captured["project"].is_dir()
    assert (checkout / ".argo" / ".gitignore").read_text() == "*\n"


def test_cli_engagement_defaults_to_local_workspace(tmp_path, monkeypatch):
    checkout = tmp_path / "argo-mini"
    checkout.mkdir()
    engagement_file = tmp_path / "engagement.json"
    save(engagement_file, normalize(Engagement(
        id="ragusapass",
        purpose="Authorized web audit",
        scope=Scope(web_origins=["https://app.example.test"]),
        actions=Actions(local_audit=False, web_observe=True),
    )))
    captured = {}

    def run(task, root, **options):
        captured.update(options, root=root)
        return {"status": "complete"}

    monkeypatch.setattr("argo.cli.run_agent", run)
    monkeypatch.chdir(checkout)
    monkeypatch.setattr(sys, "argv", ["argo", "agent", "Check fixture", "--engagement", str(engagement_file), "--no-mcp"])
    assert main() == 0
    run_dir = checkout / ".argo" / "ragusapass" / captured["run_id"]
    assert captured["project"] == run_dir / "workspace"
    assert captured["project"].is_dir()


def test_run_agent_keeps_report_and_project_inside_local_run(tmp_path, monkeypatch):
    state_root, run_id, workspace = local_run_directory(tmp_path / ".argo", "ragusapass")
    result = run_agent(
        "Inspect this fixture", state_root, project=workspace, run_id=run_id,
        use_mcp=False, max_steps=1, skip_reviews=True, config=CONFIG,
    )
    run_dir = state_root / run_id
    assert result["run_id"] == run_id
    assert Path(result["project"]) == workspace
    assert Path(result["report"]) == run_dir / "report.md"
    report = json.loads((run_dir / "report.json").read_text())
    assert report["project"] == str(workspace)
    assert (run_dir / "workspace").is_dir()
