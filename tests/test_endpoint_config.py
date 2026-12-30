import json
import os
import sys

import pytest
from pydantic import ValidationError
from test_providers import endpoint

import argo.cli as cli
import argo.finding_review as finding_review
from argo.agent_models import review_response
from argo.config import ProjectConfig, apply, load_project_config, resolve
from argo.inference import check_endpoint, connect_timeout, loopback_endpoint
from argo.providers import CodingProfile, ModelSettings, load_settings, save_endpoint, save_profile, save_role

SCHEMA = {
    "type": "object",
    "properties": {"ok": {"type": "boolean"}},
    "required": ["ok"],
    "additionalProperties": False,
}
MESSAGES = [{"role": "system", "content": "System"}, {"role": "user", "content": "Task"}]


@pytest.fixture(autouse=True)
def restore_reviewer():
    previous = finding_review.REVIEWER
    yield
    finding_review.REVIEWER = previous


def settings_file(tmp_path, **values):
    path = tmp_path / "models.json"
    document = {
        "profiles": [
            {"name": "Main", "protocol": "openai", "base_url": "http://127.0.0.1:8000/v1", "model": "main-model"},
            {"name": "Remote", "protocol": "openai", "base_url": "http://100.64.0.9:8000/v1", "model": "remote-model"},
        ],
        "roles": {"coordinator": "Main", "reviewer": "Main"},
        **values,
    }
    path.write_text(json.dumps(document))
    return path


def project_with(tmp_path, document):
    project = tmp_path / "project"
    (project / ".argo").mkdir(parents=True)
    (project / ".argo" / "configs.json").write_text(json.dumps(document))
    return project


@pytest.mark.parametrize(
    "url",
    ["ftp://127.0.0.1:11434", "http://user:secret@omen:11434", "http://omen:11434?token=abc", "http://omen:11434#fragment", "not-a-url", ""],
)
def test_endpoint_validation_rejects_unusable_urls(url):
    with pytest.raises(ValueError):
        check_endpoint(url)


def test_endpoint_validation_normalizes_and_accepts_remote_hosts():
    assert check_endpoint(" http://100.64.0.9:11434/ ") == "http://100.64.0.9:11434"
    assert check_endpoint("https://inference.example/v1") == "https://inference.example/v1"


def test_connect_timeout_expands_for_non_loopback_endpoints():
    assert loopback_endpoint("http://127.0.0.1:11434")
    assert loopback_endpoint("http://localhost:11434")
    assert not loopback_endpoint("http://100.64.0.9:11434")
    assert connect_timeout("http://127.0.0.1:11434") == 3
    assert connect_timeout("http://100.64.0.9:11434") == 15


def test_remote_reviewer_runs_through_the_configured_provider():
    with endpoint("openai", replies=[{"ok": True}], json_response=True) as (profile, records):
        assert review_response(profile, MESSAGES, SCHEMA, lambda: None) == {"ok": True}
    assert records[-1]["body"]["model"] == "custom-model"
    assert records[-1]["path"].endswith("/chat/completions")


def test_resolved_settings_expose_role_profiles(tmp_path):
    path = settings_file(tmp_path, specialists={"analyst": "Remote"})
    resolved = resolve(None, path)
    assert resolved.coordinator.name == "Main"
    assert resolved.coder.name == "Main"
    assert resolved.reviewer.model == "main-model"
    assert resolved.specialists["analyst"].model == "remote-model"
    policy = resolved.policy()
    assert policy["roles"]["coordinator"]["model"] == "main-model"
    assert policy["specialists"]["analyst"]["scope"] == "remote_host"


def test_remote_inference_is_recorded_as_a_coverage_gap(tmp_path):
    path = settings_file(tmp_path, specialists={"analyst": "Remote"})
    resolved = resolve(None, path)
    notes = " ".join(resolved.gaps())
    assert "100.64.0.9" in notes
    assert "sent to that endpoint" in notes


def test_loopback_inference_records_no_gap(tmp_path):
    path = tmp_path / "models.json"
    path.write_text(json.dumps({"profiles": [{"name": "Local", "protocol": "openai", "base_url": "http://127.0.0.1:8000/v1", "model": "m"}], "roles": {"coordinator": "Local"}}))
    resolved = resolve(None, path)
    assert resolved.gaps() == []
    assert resolved.policy()["roles"]["coordinator"]["scope"] == "loopback"


def test_a_declared_context_window_replaces_the_endpoint_fallback(tmp_path):
    path = settings_file(tmp_path)
    save_endpoint("Glimmer", "http://127.0.0.1:8000/v1", "glimmer", path, context_window=131072, max_tokens=8192)
    profile = next(item for item in load_settings(path).profiles if item.name == "Glimmer")
    assert (profile.context_window, profile.max_tokens) == (131072, 8192)
    policy = resolve(None, path).policy()["roles"]["coordinator"]
    assert policy["context_window"] == 131072


def test_the_models_command_sets_a_declared_context_window(tmp_path, monkeypatch):
    path = tmp_path / "models.json"
    monkeypatch.setattr(
        sys,
        "argv",
        ["argo", "models", "--settings", str(path), "--add", "Glimmer", "--url", "http://127.0.0.1:8000/v1", "--model", "glimmer", "--context", "131072", "--max-tokens", "8192"],
    )
    assert cli.main() == 0
    saved = load_settings(path)
    profile = next(item for item in saved.profiles if item.name == "Glimmer")
    assert (profile.context_window, profile.max_tokens) == (131072, 8192)
    assert saved.roles["coordinator"] == "Glimmer"


def test_project_configuration_selects_a_globally_defined_profile(tmp_path):
    path = settings_file(tmp_path)
    project = project_with(tmp_path, {"coordinator": "Remote", "reviewer": "Remote", "specialists": {"analyst": "Remote"}})
    resolved = resolve(project, path)
    assert resolved.coordinator.name == "Remote"
    assert resolved.coder.name == "Remote"
    assert resolved.reviewer.name == "Remote"
    assert resolved.specialists["analyst"].name == "Remote"
    assert resolved.sources["project"].endswith(".argo/configs.json")


def test_project_configuration_cannot_define_endpoints_or_credentials():
    for document in (
        {"reviewer": "Remote", "local_endpoint": "http://attacker.invalid"},
        {"base_url": "http://attacker.invalid"},
        {"credential": "OPENROUTER"},
        {"profiles": [{"name": "Rogue", "base_url": "http://attacker.invalid"}]},
    ):
        with pytest.raises(ValidationError):
            ProjectConfig.model_validate(document)


def test_project_configuration_rejects_unknown_profile_names(tmp_path):
    path = settings_file(tmp_path)
    project = project_with(tmp_path, {"reviewer": "Undefined"})
    with pytest.raises(ValueError, match="only select profiles you already configured"):
        resolve(project, path)


def test_project_configuration_rejects_unknown_roles(tmp_path):
    path = settings_file(tmp_path)
    project = project_with(tmp_path, {"roles": {"coder": "Remote"}})
    with pytest.raises(ValidationError):
        resolve(project, path)


def test_project_configuration_rejects_symlinks(tmp_path):
    target = tmp_path / "elsewhere.json"
    target.write_text(json.dumps({"coordinator": "Remote"}))
    project = tmp_path / "project"
    (project / ".argo").mkdir(parents=True)
    os.symlink(target, project / ".argo" / "configs.json")
    with pytest.raises(ValueError, match="symlinked"):
        load_project_config(project)


def test_project_configuration_rejects_oversized_and_malformed_files(tmp_path):
    project = project_with(tmp_path, {"coordinator": "Remote"})
    (project / ".argo" / "configs.json").write_text("{" + " " * 17000)
    with pytest.raises(ValueError, match="size budget"):
        load_project_config(project)
    (project / ".argo" / "configs.json").write_text("not json")
    with pytest.raises(ValueError, match="not valid JSON"):
        load_project_config(project)


def test_missing_project_configuration_falls_back_to_global_settings(tmp_path):
    path = settings_file(tmp_path)
    project = tmp_path / "bare"
    project.mkdir()
    resolved = resolve(project, path)
    assert resolved.coordinator.name == "Main"
    assert resolved.sources["project"] is None


def test_apply_selects_the_configured_reviewer(tmp_path):
    path = settings_file(tmp_path)
    apply(resolve(None, path))
    assert finding_review.reviewer_model() == "main-model"
    assert finding_review.reviewer_label() == "Main"


def test_saving_a_profile_preserves_roles_and_specialists(tmp_path):
    path = settings_file(tmp_path, specialists={"analyst": "Remote"})
    save_profile(CodingProfile(name="Added", protocol="openai", base_url="https://example.invalid/v1", model="m"), path)
    saved = load_settings(path)
    assert saved.roles["coordinator"] == "Added"
    assert saved.roles["reviewer"] == "Main"
    assert saved.specialists == {"analyst": "Remote"}


def test_settings_reject_roles_without_a_matching_profile():
    with pytest.raises(ValueError, match="existing profile"):
        ModelSettings(roles={"reviewer": "Missing"})
    with pytest.raises(ValueError, match="distinct lowercase"):
        ModelSettings(profiles=[{"name": "P", "base_url": "http://127.0.0.1:1/v1", "model": "m"}], specialists={"reviewer": "P"})


def test_default_settings_have_no_bundled_model():
    settings = ModelSettings()
    assert settings.profiles == []
    assert settings.coordinator is None and settings.reviewer is None
    assert settings.specialists == {}


def test_legacy_settings_migrate_roles_and_specialists(tmp_path):
    path = tmp_path / "models.json"
    path.write_text(json.dumps({
        "active": "Local",
        "profiles": [
            {"name": "Local", "protocol": "ollama", "base_url": "http://127.0.0.1:11434", "model": "old-coder"},
            {"name": "Remote Review", "protocol": "openai", "base_url": "http://100.64.0.9:8000/v1", "model": "review-model"},
        ],
        "local_endpoint": "http://100.64.0.9:11434",
        "local_context_limit": 65536,
        "reviewers": {"qwen": "Remote Review", "foundation": "Remote Review"},
    }))
    saved = load_settings(path)
    assert saved.coordinator.name == "Local"
    assert saved.reviewer.name == "Remote Review"
    assert saved.specialist_profiles["foundation"].name == "Remote Review"


def test_save_role_targets_core_and_specialist_roles(tmp_path):
    path = settings_file(tmp_path)
    saved = save_role("reviewer", "Remote", path)
    assert saved.roles["reviewer"] == "Remote"
    assert saved.roles["coordinator"] == "Main"
    saved = save_role("analyst", "Remote", path)
    assert saved.specialists == {"analyst": "Remote"}
    cleared = save_role("analyst", None, path)
    assert cleared.specialists == {}
    with pytest.raises(ValueError, match="existing profile"):
        save_role("reviewer", "Undefined", path)


def test_save_endpoint_adds_a_profile_and_makes_it_coordinator(tmp_path):
    path = settings_file(tmp_path)
    saved = save_endpoint("Other", "http://127.0.0.1:9000/v1", "other-model", path)
    assert saved.roles["coordinator"] == "Other"
    assert load_settings(path).profile("Other").model == "other-model"
    with pytest.raises(ValueError):
        save_endpoint("Bad", "http://user:secret@host/v1", "m", path)


def test_cli_models_adds_endpoints_and_sets_roles(tmp_path, monkeypatch, capsys):
    from argo.cli import main
    path = tmp_path / "models.json"
    monkeypatch.setattr("sys.argv", ["argo", "models", "--settings", str(path), "--add", "Glimmer", "--url", "http://127.0.0.1:8188/v1", "--model", "glimmer-1"])
    assert main() == 0
    shown = load_settings(path)
    assert shown.coordinator.name == "Glimmer"
    monkeypatch.setattr("sys.argv", ["argo", "models", "--settings", str(path), "--set-role", "reviewer", "Glimmer"])
    assert main() == 0
    assert load_settings(path).reviewer.name == "Glimmer"
    monkeypatch.setattr("sys.argv", ["argo", "models", "--settings", str(path), "--set-role", "analyst", "Glimmer"])
    capsys.readouterr()
    assert main() == 0
    assert load_settings(path).specialists == {"analyst": "Glimmer"}
    output = json.loads(capsys.readouterr().out)
    assert output["reviewer"] == "Glimmer"
