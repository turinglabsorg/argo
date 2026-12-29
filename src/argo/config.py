import json
from dataclasses import dataclass, field
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, model_validator

from argo.finding_review import select_reviewer
from argo.inference import loopback_endpoint
from argo.providers import SETTINGS, SPECIALIST_NAME, load_settings
from argo.webretest import select_retester

PROJECT_CONFIG = Path(".argo") / "configs.json"
MAX_CONFIG_BYTES = 16000


class ConfigError(ValueError):
    """Operator-facing configuration failure. Its message names settings, never project source."""


class ProjectConfig(BaseModel):
    """Per-project selection. It may only name profiles already defined by the operator."""

    model_config = ConfigDict(extra="forbid")
    coordinator: str | None = Field(default=None, min_length=1, max_length=80)
    coder: str | None = Field(default=None, min_length=1, max_length=80)
    reviewer: str | None = Field(default=None, min_length=1, max_length=80)
    specialists: dict[str, str] = Field(default_factory=dict)

    @model_validator(mode="after")
    def valid_specialists(self):
        for role, name in self.specialists.items():
            if not SPECIALIST_NAME.match(role) or role in {"coordinator", "coder", "reviewer"}:
                raise ValueError("Specialist roles need a distinct lowercase name: " + role)
            if not isinstance(name, str) or not 1 <= len(name) <= 80:
                raise ValueError("Specialist roles must name a profile")
        return self


def profile_policy(profile):
    if profile is None:
        return None
    return {
        "profile": profile.name,
        "model": profile.model,
        "protocol": profile.protocol,
        "base_url": profile.base_url,
        "scope": "loopback" if loopback_endpoint(profile.base_url) else "remote_host",
        "context_window": profile.context_window,
        "max_tokens": profile.max_tokens,
    }


@dataclass(frozen=True)
class Resolved:
    coordinator: object | None = None
    coder: object | None = None
    reviewer: object | None = None
    specialists: dict = field(default_factory=dict)
    sources: dict = field(default_factory=dict)

    @property
    def coding(self):
        return self.coordinator

    def roles(self):
        return {
            "coordinator": self.coordinator,
            "coder": self.coder,
            "reviewer": self.reviewer,
            **{role: profile for role, profile in self.specialists.items()},
        }

    def policy(self):
        return {
            "roles": {
                "coordinator": profile_policy(self.coordinator),
                "coder": profile_policy(self.coder),
                "reviewer": profile_policy(self.reviewer),
            },
            "specialists": {role: profile_policy(profile) for role, profile in self.specialists.items()},
            "sources": self.sources,
        }

    def gaps(self):
        notes, seen = [], set()
        for label, profile in [("coordinator", self.coordinator), ("coder", self.coder), ("reviewer", self.reviewer),
                               *[(f"specialist {role}", profile) for role, profile in self.specialists.items()]]:
            if profile is None or loopback_endpoint(profile.base_url):
                continue
            key = (profile.base_url, profile.model)
            if key in seen:
                continue
            seen.add(key)
            notes.append(
                f"The {label} role runs on the operator-selected endpoint {profile.base_url}"
                f" using model {profile.model}. Project source, test output and evidence were sent to that endpoint."
            )
        return notes


def project_config_path(project):
    return Path(project) / PROJECT_CONFIG


def load_project_config(project):
    if project is None:
        return None
    path = project_config_path(project)
    if path.is_symlink():
        raise ConfigError("Refusing a symlinked project configuration: " + str(path))
    if not path.is_file():
        return None
    if path.stat().st_size > MAX_CONFIG_BYTES:
        raise ConfigError("Project configuration exceeds its size budget: " + str(path))
    try:
        document = json.loads(path.read_text())
    except ValueError as exc:
        raise ConfigError("Project configuration is not valid JSON: " + str(path)) from exc
    return ProjectConfig.model_validate(document)


def resolve(project=None, path=SETTINGS):
    settings = load_settings(path)
    sources = {"global": str(path), "project": None}
    coordinator, coder, reviewer = settings.coordinator, settings.coder, settings.reviewer
    specialists = settings.specialist_profiles
    override = load_project_config(project)
    if override is not None:
        sources["project"] = str(project_config_path(project))
        names = {profile.name: profile for profile in settings.profiles}
        selected = [override.coordinator, override.coder, override.reviewer, *override.specialists.values()]
        unknown = sorted({name for name in selected if name is not None} - set(names))
        if unknown:
            raise ConfigError(
                "The project configuration names profiles that are not defined in "
                + str(path)
                + ": "
                + ", ".join(unknown)
                + ". A project can only select profiles you already configured."
            )
        if override.coordinator:
            coordinator = names[override.coordinator]
        if override.coder:
            coder = names[override.coder]
        elif override.coordinator:
            coder = coordinator
        if override.reviewer:
            reviewer = names[override.reviewer]
        for role, name in override.specialists.items():
            specialists[role] = names[name]
    return Resolved(
        coordinator=coordinator,
        coder=coder,
        reviewer=reviewer,
        specialists=specialists,
        sources=sources,
    )


def apply(resolved):
    select_reviewer(resolved.reviewer)
    select_retester(resolved.specialists.get("retester"))
    return resolved
