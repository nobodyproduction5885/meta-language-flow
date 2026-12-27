"""Strict schema-1.0 Flow project manifests and project selection.

The original :mod:`flow.project` module remains a compatibility adapter for
pre-schema project configuration.  This module is intentionally separate: it
models only the canonical ``flow.toml`` format, never imports extensions, and
never resolves environment references while a project is being inspected,
locked, bundled, or planned.
"""

from __future__ import annotations

import json
import os
import re
import tomllib
from collections.abc import Iterator, Mapping, MutableMapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Final, cast

from .extensions.lock import ExtensionSource
from .portability import PortabilityError, path_identity, read_flow_source

MANIFEST_FILENAME: Final = "flow.toml"
MANIFEST_SCHEMA_VERSION: Final = "1.0"
DEFAULT_PROJECT_LOCK_FILENAME: Final = "flow.project.lock.json"
DEFAULT_EXTENSION_LOCK_FILENAME: Final = "flow.extensions.lock.json"

_IDENTIFIER_RE: Final = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*$")
_ENV_NAME_RE: Final = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_PROJECT_NAME_RE: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_SEMVER_RE: Final = re.compile(
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)


class ProjectManifestError(ValueError):
    """Raised for strict manifest, profile, and project-selection failures."""


def _mapping(value: object, *, label: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise ProjectManifestError(f"{label} must be a mapping")
    return cast(Mapping[str, object], value)


def _keys(raw: Mapping[str, object], *, allowed: set[str], label: str) -> None:
    unknown = sorted(set(raw) - allowed)
    if unknown:
        raise ProjectManifestError(f"{label} contains unsupported key(s): {', '.join(unknown)}")


def _string(value: object, *, label: str, required: bool = True) -> str | None:
    if value is None and not required:
        return None
    if not isinstance(value, str):
        raise ProjectManifestError(f"{label} must be a string")
    if required and not value.strip():
        raise ProjectManifestError(f"{label} must not be empty")
    return value


def _boolean(value: object, *, label: str, default: bool | None = None) -> bool:
    if value is None and default is not None:
        return default
    if not isinstance(value, bool):
        raise ProjectManifestError(f"{label} must be a boolean")
    return value


def _path_identity(value: str, *, label: str, allow_dot: bool = False) -> str:
    """Normalize a manifest path to a forward-slash, root-relative identity."""

    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise ProjectManifestError(f"{label} must be a non-empty relative path")
    try:
        return path_identity(value, role="working-directory" if allow_dot else "manifest")
    except PortabilityError as exc:
        raise ProjectManifestError(f"{label} is not a portable relative path") from exc


def confined_path(
    root: Path,
    identity: str,
    *,
    label: str,
    require_file: bool = False,
    require_exists: bool = False,
) -> Path:
    """Resolve one validated public identity and reject root/symlink escape."""

    normalized = _path_identity(identity, label=label, allow_dot=not require_file)
    resolved_root = root.resolve()
    candidate = (resolved_root / normalized).resolve()
    try:
        candidate.relative_to(resolved_root)
    except ValueError as exc:
        raise ProjectManifestError(f"{label} escapes the project root") from exc
    if require_file:
        if not candidate.exists():
            raise ProjectManifestError(f"{label} does not exist: {normalized}")
        if not candidate.is_file():
            raise ProjectManifestError(f"{label} must be a regular file: {normalized}")
        try:
            read_flow_source(candidate)
        except PortabilityError as exc:
            raise ProjectManifestError(f"{label} is not valid Flow source: {normalized}") from exc
    elif require_exists and not candidate.exists():
        raise ProjectManifestError(f"{label} does not exist: {normalized}")
    return candidate


def _confined_directory(root: Path, identity: str, *, label: str) -> Path:
    """Resolve one project-relative working directory and require a directory."""

    candidate = confined_path(root, identity, label=label, require_exists=True)
    if not candidate.is_dir():
        raise ProjectManifestError(f"{label} must be a directory: {identity}")
    return candidate


def _json_string(value: str) -> str:
    """A JSON string is also a valid TOML basic string for this narrow writer."""

    return json.dumps(value, ensure_ascii=False, allow_nan=False)


def _toml_bool(value: bool) -> str:
    return "true" if value else "false"


def _toml_array(values: Sequence[str]) -> str:
    return "[" + ", ".join(_json_string(value) for value in values) + "]"


@dataclass(frozen=True)
class EnvironmentDefinition:
    """One public declaration whose effective value is resolved only at execution."""

    name: str
    value: str | None = None
    from_env: str | None = None
    secret: bool = False
    required: bool = False

    @classmethod
    def from_dict(
        cls,
        name: str | Mapping[str, object],
        raw: Mapping[str, object] | None = None,
    ) -> EnvironmentDefinition:
        """Build a definition from manifest form or its public representation."""

        if isinstance(name, Mapping):
            if raw is not None:
                raise ProjectManifestError(
                    "environment public form must not include a separate definition"
                )
            public = _mapping(name, label="environment")
            _keys(
                public,
                allowed={"name", "value", "from_env", "secret", "required"},
                label="environment",
            )
            public_name = _string(public.get("name"), label="environment.name")
            assert public_name is not None
            return cls.from_dict(
                public_name,
                {key: value for key, value in public.items() if key != "name"},
            )
        if raw is None:
            raise ProjectManifestError("environment definition must be a mapping")
        if not isinstance(name, str):
            raise ProjectManifestError("environment name must be a string")
        raw = _mapping(raw, label=f"environment.{name}")
        if _ENV_NAME_RE.fullmatch(name) is None:
            raise ProjectManifestError(f"invalid environment name: {name!r}")
        _keys(raw, allowed={"value", "from_env", "secret", "required"}, label=f"environment.{name}")
        has_value = "value" in raw
        has_reference = "from_env" in raw
        if has_value == has_reference:
            raise ProjectManifestError(
                f"environment.{name} must contain exactly one of value or from_env"
            )
        secret = _boolean(raw.get("secret"), label=f"environment.{name}.secret", default=False)
        required = _boolean(
            raw.get("required"), label=f"environment.{name}.required", default=False
        )
        if has_value:
            value = _string(raw["value"], label=f"environment.{name}.value")
            if secret:
                raise ProjectManifestError(
                    f"environment.{name} must not store a literal secret value"
                )
            return cls(name=name, value=value, secret=False, required=required)
        reference = _string(raw["from_env"], label=f"environment.{name}.from_env")
        assert reference is not None
        if _ENV_NAME_RE.fullmatch(reference) is None:
            raise ProjectManifestError(f"environment.{name}.from_env is not an environment name")
        return cls(name=name, from_env=reference, secret=secret, required=required)

    def to_dict(self) -> dict[str, object]:
        result: dict[str, object] = {
            "name": self.name,
            "required": self.required,
            "secret": self.secret,
        }
        if self.value is not None:
            result["value"] = self.value
        else:
            result["from_env"] = self.from_env
        return result

    def to_json(self) -> str:
        return (
            json.dumps(self.to_dict(), ensure_ascii=False, sort_keys=True, allow_nan=False) + "\n"
        )


@dataclass(frozen=True)
class RuntimeSettings:
    """Public runtime defaults permitted by Project Manifest schema 1.0."""

    working_dir: str = "."
    shell_timeout: int = 10

    @classmethod
    def from_dict(cls, raw: Mapping[str, object], *, label: str = "runtime") -> RuntimeSettings:
        _keys(raw, allowed={"working_dir", "shell_timeout"}, label=label)
        working_dir_raw = raw.get("working_dir", ".")
        working_dir = _string(working_dir_raw, label=f"{label}.working_dir")
        assert working_dir is not None
        _path_identity(working_dir, label=f"{label}.working_dir", allow_dot=True)
        timeout = raw.get("shell_timeout", 10)
        if isinstance(timeout, bool) or not isinstance(timeout, int) or timeout <= 0:
            raise ProjectManifestError(f"{label}.shell_timeout must be a positive integer")
        return cls(working_dir=working_dir, shell_timeout=timeout)

    def to_dict(self) -> dict[str, object]:
        return {"shell_timeout": self.shell_timeout, "working_dir": self.working_dir}

    def to_json(self) -> str:
        return (
            json.dumps(self.to_dict(), ensure_ascii=False, sort_keys=True, allow_nan=False) + "\n"
        )


@dataclass(frozen=True)
class ProjectSettings:
    """Required project identity and default selection settings."""

    name: str
    schema_version: str = MANIFEST_SCHEMA_VERSION
    version: str | None = None
    description: str | None = None
    default_entry: str | None = None
    default_profile: str | None = None

    @classmethod
    def from_dict(cls, raw: Mapping[str, object]) -> ProjectSettings:
        _keys(
            raw,
            allowed={
                "schema_version",
                "name",
                "version",
                "description",
                "default_entry",
                "default_profile",
            },
            label="project",
        )
        schema_version = _string(raw.get("schema_version"), label="project.schema_version")
        if schema_version != MANIFEST_SCHEMA_VERSION:
            raise ProjectManifestError(f"unsupported project schema version: {schema_version!r}")
        name = _string(raw.get("name"), label="project.name")
        assert name is not None
        if _PROJECT_NAME_RE.fullmatch(name) is None:
            raise ProjectManifestError(
                "project.name must use letters, numbers, '.', '_' or '-' without spaces"
            )
        version = _string(raw.get("version"), label="project.version", required=False)
        if version is not None and _SEMVER_RE.fullmatch(version) is None:
            raise ProjectManifestError("project.version must be a semantic version")
        description = _string(raw.get("description"), label="project.description", required=False)
        default_entry = _string(
            raw.get("default_entry"), label="project.default_entry", required=False
        )
        default_profile = _string(
            raw.get("default_profile"), label="project.default_profile", required=False
        )
        if default_entry is not None and _IDENTIFIER_RE.fullmatch(default_entry) is None:
            raise ProjectManifestError("project.default_entry is invalid")
        if default_profile is not None and _IDENTIFIER_RE.fullmatch(default_profile) is None:
            raise ProjectManifestError("project.default_profile is invalid")
        return cls(
            name=name,
            schema_version=schema_version,
            version=version,
            description=description,
            default_entry=default_entry,
            default_profile=default_profile,
        )

    def to_dict(self) -> dict[str, object]:
        result: dict[str, object] = {"name": self.name, "schema_version": self.schema_version}
        if self.version is not None:
            result["version"] = self.version
        if self.description is not None:
            result["description"] = self.description
        if self.default_entry is not None:
            result["default_entry"] = self.default_entry
        if self.default_profile is not None:
            result["default_profile"] = self.default_profile
        return result

    def to_json(self) -> str:
        return (
            json.dumps(self.to_dict(), ensure_ascii=False, sort_keys=True, allow_nan=False) + "\n"
        )


@dataclass(frozen=True)
class LockingSettings:
    required: bool = True
    path: str = DEFAULT_PROJECT_LOCK_FILENAME

    @classmethod
    def from_dict(cls, raw: Mapping[str, object]) -> LockingSettings:
        _keys(raw, allowed={"required", "path"}, label="locking")
        required = _boolean(raw.get("required"), label="locking.required", default=True)
        path = _string(raw.get("path", DEFAULT_PROJECT_LOCK_FILENAME), label="locking.path")
        assert path is not None
        return cls(required=required, path=_path_identity(path, label="locking.path"))

    def to_dict(self) -> dict[str, object]:
        return {"path": self.path, "required": self.required}

    def to_json(self) -> str:
        return (
            json.dumps(self.to_dict(), ensure_ascii=False, sort_keys=True, allow_nan=False) + "\n"
        )


@dataclass(frozen=True)
class ExtensionsSettings:
    lockfile: str = DEFAULT_EXTENSION_LOCK_FILENAME
    sources: tuple[str, ...] = field(default_factory=tuple)

    @classmethod
    def from_dict(
        cls, raw: Mapping[str, object], *, label: str = "extensions"
    ) -> ExtensionsSettings:
        _keys(raw, allowed={"lockfile", "sources"}, label=label)
        lockfile = _string(
            raw.get("lockfile", DEFAULT_EXTENSION_LOCK_FILENAME), label=f"{label}.lockfile"
        )
        assert lockfile is not None
        source_values = raw.get("sources", ())
        if isinstance(source_values, (str, bytes)) or not isinstance(source_values, Sequence):
            raise ProjectManifestError(f"{label}.sources must be a list")
        selectors: list[str] = []
        for value in source_values:
            selector = _string(value, label=f"{label}.sources item")
            assert selector is not None
            try:
                selectors.append(ExtensionSource.parse(selector).selector)
            except Exception as exc:
                raise ProjectManifestError(f"{label}.sources contains an invalid selector") from exc
        return cls(
            lockfile=_path_identity(lockfile, label=f"{label}.lockfile"),
            sources=tuple(sorted(set(selectors))),
        )

    def to_dict(self) -> dict[str, object]:
        return {"lockfile": self.lockfile, "sources": list(self.sources)}

    def to_json(self) -> str:
        return (
            json.dumps(self.to_dict(), ensure_ascii=False, sort_keys=True, allow_nan=False) + "\n"
        )


@dataclass(frozen=True)
class RuntimeOverride:
    """Only fields explicitly present in a profile's runtime overlay."""

    working_dir: str | None = None
    shell_timeout: int | None = None

    @classmethod
    def from_dict(
        cls, raw: Mapping[str, object], *, label: str = "runtime"
    ) -> RuntimeOverride:
        _keys(raw, allowed={"working_dir", "shell_timeout"}, label=label)
        if not raw:
            raise ProjectManifestError(f"{label} must override at least one field")
        working_dir: str | None = None
        if "working_dir" in raw:
            working_dir = _string(raw["working_dir"], label=f"{label}.working_dir")
            assert working_dir is not None
            _path_identity(working_dir, label=f"{label}.working_dir", allow_dot=True)
        shell_timeout: int | None = None
        if "shell_timeout" in raw:
            timeout = raw["shell_timeout"]
            if isinstance(timeout, bool) or not isinstance(timeout, int) or timeout <= 0:
                raise ProjectManifestError(f"{label}.shell_timeout must be a positive integer")
            shell_timeout = timeout
        return cls(working_dir=working_dir, shell_timeout=shell_timeout)

    def apply(self, base: RuntimeSettings) -> RuntimeSettings:
        return RuntimeSettings(
            working_dir=base.working_dir if self.working_dir is None else self.working_dir,
            shell_timeout=base.shell_timeout if self.shell_timeout is None else self.shell_timeout,
        )

    def to_dict(self) -> dict[str, object]:
        result: dict[str, object] = {}
        if self.working_dir is not None:
            result["working_dir"] = self.working_dir
        if self.shell_timeout is not None:
            result["shell_timeout"] = self.shell_timeout
        return result

    def to_json(self) -> str:
        return (
            json.dumps(self.to_dict(), ensure_ascii=False, sort_keys=True, allow_nan=False) + "\n"
        )


@dataclass(frozen=True)
class ExtensionsOverride:
    """A profile replacement of only the extension fields it declares."""

    lockfile: str | None = None
    sources: tuple[str, ...] | None = None

    @classmethod
    def from_dict(
        cls, raw: Mapping[str, object], *, label: str = "extensions"
    ) -> ExtensionsOverride:
        _keys(raw, allowed={"lockfile", "sources"}, label=label)
        if not raw:
            raise ProjectManifestError(f"{label} must override at least one field")
        lockfile: str | None = None
        if "lockfile" in raw:
            raw_lockfile = _string(raw["lockfile"], label=f"{label}.lockfile")
            assert raw_lockfile is not None
            lockfile = _path_identity(raw_lockfile, label=f"{label}.lockfile")
        sources: tuple[str, ...] | None = None
        if "sources" in raw:
            raw_sources = raw["sources"]
            if isinstance(raw_sources, (str, bytes)) or not isinstance(raw_sources, Sequence):
                raise ProjectManifestError(f"{label}.sources must be a list")
            selectors: list[str] = []
            for value in raw_sources:
                selector = _string(value, label=f"{label}.sources item")
                assert selector is not None
                try:
                    selectors.append(ExtensionSource.parse(selector).selector)
                except Exception as exc:
                    raise ProjectManifestError(
                        f"{label}.sources contains an invalid selector"
                    ) from exc
            sources = tuple(sorted(set(selectors)))
        return cls(lockfile=lockfile, sources=sources)

    def apply(self, base: ExtensionsSettings) -> ExtensionsSettings:
        return ExtensionsSettings(
            lockfile=base.lockfile if self.lockfile is None else self.lockfile,
            sources=base.sources if self.sources is None else self.sources,
        )

    def to_dict(self) -> dict[str, object]:
        result: dict[str, object] = {}
        if self.lockfile is not None:
            result["lockfile"] = self.lockfile
        if self.sources is not None:
            result["sources"] = list(self.sources)
        return result

    def to_json(self) -> str:
        return (
            json.dumps(self.to_dict(), ensure_ascii=False, sort_keys=True, allow_nan=False) + "\n"
        )


@dataclass(frozen=True)
class ProfileOverride:
    """A deliberately narrow, non-recursive profile overlay."""

    name: str
    extends: str | None = None
    default_entry: str | None = None
    environment: tuple[EnvironmentDefinition, ...] | None = None
    extensions: ExtensionsOverride | None = None
    runtime: RuntimeOverride | None = None
    policy_path: str | None = None

    @classmethod
    def from_dict(  # noqa: PLR0912
        cls,
        name: str | Mapping[str, object],
        raw: Mapping[str, object] | None = None,
    ) -> ProfileOverride:
        """Build an override from manifest form or its public representation."""

        if isinstance(name, Mapping):
            if raw is not None:
                raise ProjectManifestError(
                    "profile public form must not include a separate definition"
                )
            public = _mapping(name, label="profile")
            _keys(
                public,
                allowed={
                    "name",
                    "extends",
                    "default_entry",
                    "environment",
                    "extensions",
                    "runtime",
                    "policy",
                },
                label="profile",
            )
            public_name = _string(public.get("name"), label="profile.name")
            assert public_name is not None
            manifest_form = {key: value for key, value in public.items() if key != "name"}
            if "environment" in manifest_form:
                public_environment = _environment_definitions(
                    cast(Mapping[str, object] | Sequence[object], manifest_form["environment"]),
                    label="profile.environment",
                )
                manifest_form["environment"] = {
                    definition.name: _environment_toml_mapping(definition)
                    for definition in public_environment
                }
            return cls.from_dict(
                public_name,
                manifest_form,
            )
        if raw is None:
            raise ProjectManifestError("profile definition must be a mapping")
        if not isinstance(name, str):
            raise ProjectManifestError("profile name must be a string")
        raw = _mapping(raw, label=f"profiles.{name}")
        if _IDENTIFIER_RE.fullmatch(name) is None:
            raise ProjectManifestError(f"invalid profile identifier: {name!r}")
        _keys(
            raw,
            allowed={"extends", "default_entry", "environment", "extensions", "runtime", "policy"},
            label=f"profiles.{name}",
        )
        extends = _string(raw.get("extends"), label=f"profiles.{name}.extends", required=False)
        if extends == "":
            extends = None
        if extends is not None and _IDENTIFIER_RE.fullmatch(extends) is None:
            raise ProjectManifestError(f"profiles.{name}.extends is invalid")
        default_entry = _string(
            raw.get("default_entry"), label=f"profiles.{name}.default_entry", required=False
        )
        if default_entry is not None and _IDENTIFIER_RE.fullmatch(default_entry) is None:
            raise ProjectManifestError(f"profiles.{name}.default_entry is invalid")
        environment: tuple[EnvironmentDefinition, ...] | None = None
        if "environment" in raw:
            environment = _environment_definitions(
                _mapping(raw["environment"], label=f"profiles.{name}.environment"),
                label=f"profiles.{name}.environment",
            )
        extensions: ExtensionsOverride | None = None
        if "extensions" in raw:
            extensions = ExtensionsOverride.from_dict(
                _mapping(raw["extensions"], label=f"profiles.{name}.extensions"),
                label=f"profiles.{name}.extensions",
            )
        runtime: RuntimeOverride | None = None
        if "runtime" in raw:
            runtime = RuntimeOverride.from_dict(
                _mapping(raw["runtime"], label=f"profiles.{name}.runtime"),
                label=f"profiles.{name}.runtime",
            )
        policy_path: str | None = None
        if "policy" in raw:
            policy = _mapping(raw["policy"], label=f"profiles.{name}.policy")
            _keys(policy, allowed={"path"}, label=f"profiles.{name}.policy")
            policy_value = _string(policy.get("path"), label=f"profiles.{name}.policy.path")
            assert policy_value is not None
            policy_path = _path_identity(policy_value, label=f"profiles.{name}.policy.path")
        return cls(
            name=name,
            extends=extends,
            default_entry=default_entry,
            environment=environment,
            extensions=extensions,
            runtime=runtime,
            policy_path=policy_path,
        )

    def to_dict(self) -> dict[str, object]:
        result: dict[str, object] = {"name": self.name}
        if self.extends is not None:
            result["extends"] = self.extends
        if self.default_entry is not None:
            result["default_entry"] = self.default_entry
        if self.environment is not None:
            result["environment"] = [item.to_dict() for item in self.environment]
        if self.extensions is not None:
            result["extensions"] = self.extensions.to_dict()
        if self.runtime is not None:
            result["runtime"] = self.runtime.to_dict()
        if self.policy_path is not None:
            result["policy"] = {"path": self.policy_path}
        return result

    def to_json(self) -> str:
        return (
            json.dumps(self.to_dict(), ensure_ascii=False, sort_keys=True, allow_nan=False) + "\n"
        )


def _environment_definitions(
    raw: Mapping[str, object] | Sequence[object], *, label: str = "environment"
) -> tuple[EnvironmentDefinition, ...]:
    """Parse canonical mapping or public list form into a sorted definition tuple."""

    if isinstance(raw, Mapping):
        return tuple(
            EnvironmentDefinition.from_dict(
                name,
                _mapping(raw[name], label=f"{label}.{name}"),
            )
            for name in sorted(raw)
        )
    if isinstance(raw, (str, bytes)) or not isinstance(raw, Sequence):
        raise ProjectManifestError(f"{label} must be a mapping or list")
    definitions = tuple(
        EnvironmentDefinition.from_dict(_mapping(value, label=f"{label} item"))
        for value in raw
    )
    names = [definition.name for definition in definitions]
    if len(set(names)) != len(names):
        raise ProjectManifestError(f"{label} contains duplicate environment names")
    return tuple(sorted(definitions, key=lambda definition: definition.name))


@dataclass(frozen=True)
class ResolvedProjectConfig:
    """The deterministic result of applying one profile inheritance chain."""

    profile: str | None
    default_entry: str
    environment: tuple[EnvironmentDefinition, ...]
    extensions: ExtensionsSettings
    runtime: RuntimeSettings
    policy_path: str | None

    @classmethod
    def from_dict(cls, raw: Mapping[str, object]) -> ResolvedProjectConfig:
        """Restore the deterministic public representation of a resolved profile."""

        raw = _mapping(raw, label="resolved project config")
        allowed = {
            "default_entry",
            "environment",
            "extensions",
            "policy_path",
            "profile",
            "runtime",
        }
        _keys(raw, allowed=allowed, label="resolved project config")
        missing = sorted(allowed - set(raw))
        if missing:
            raise ProjectManifestError(
                "resolved project config requires key(s): " + ", ".join(missing)
            )
        profile = _string(raw["profile"], label="resolved project config.profile", required=False)
        if profile is not None and _IDENTIFIER_RE.fullmatch(profile) is None:
            raise ProjectManifestError("resolved project config.profile is invalid")
        default_entry = _string(
            raw["default_entry"], label="resolved project config.default_entry"
        )
        assert default_entry is not None
        if _IDENTIFIER_RE.fullmatch(default_entry) is None:
            raise ProjectManifestError("resolved project config.default_entry is invalid")
        policy_path = _string(
            raw["policy_path"],
            label="resolved project config.policy_path",
            required=False,
        )
        if policy_path is not None:
            policy_path = _path_identity(
                policy_path,
                label="resolved project config.policy_path",
            )
        return cls(
            profile=profile,
            default_entry=default_entry,
            environment=_environment_definitions(
                cast(Mapping[str, object] | Sequence[object], raw["environment"]),
                label="resolved project config.environment",
            ),
            extensions=ExtensionsSettings.from_dict(
                _mapping(raw["extensions"], label="resolved project config.extensions"),
                label="resolved project config.extensions",
            ),
            runtime=RuntimeSettings.from_dict(
                _mapping(raw["runtime"], label="resolved project config.runtime"),
                label="resolved project config.runtime",
            ),
            policy_path=policy_path,
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "default_entry": self.default_entry,
            "environment": [item.to_dict() for item in self.environment],
            "extensions": self.extensions.to_dict(),
            "policy_path": self.policy_path,
            "profile": self.profile,
            "runtime": self.runtime.to_dict(),
        }

    def to_json(self) -> str:
        return (
            json.dumps(self.to_dict(), ensure_ascii=False, sort_keys=True, allow_nan=False) + "\n"
        )


@dataclass(frozen=True)
class ProjectManifest:
    """Immutable, strict data model for the canonical Flow project manifest."""

    project: ProjectSettings
    entries: tuple[tuple[str, str], ...]
    locking: LockingSettings = field(default_factory=LockingSettings)
    extensions: ExtensionsSettings = field(default_factory=ExtensionsSettings)
    runtime: RuntimeSettings = field(default_factory=RuntimeSettings)
    environment: tuple[EnvironmentDefinition, ...] = field(default_factory=tuple)
    policy_path: str | None = None
    profiles: tuple[ProfileOverride, ...] = field(default_factory=tuple)

    @property
    def entry_map(self) -> dict[str, str]:
        return dict(self.entries)

    @property
    def profile_map(self) -> dict[str, ProfileOverride]:
        return {profile.name: profile for profile in self.profiles}

    @classmethod
    def from_dict(cls, raw: Mapping[str, object]) -> ProjectManifest:  # noqa: PLR0912
        _keys(
            raw,
            allowed={
                "project",
                "entries",
                "locking",
                "extensions",
                "runtime",
                "environment",
                "policy",
                "profiles",
            },
            label="manifest",
        )
        if "project" not in raw or "entries" not in raw:
            raise ProjectManifestError("manifest requires [project] and [entries] sections")
        project = ProjectSettings.from_dict(_mapping(raw["project"], label="project"))
        raw_entries = _mapping(raw["entries"], label="entries")
        if not raw_entries:
            raise ProjectManifestError("entries must not be empty")
        entries: list[tuple[str, str]] = []
        normalized_paths: set[str] = set()
        casefolded_paths: set[str] = set()
        for name in sorted(raw_entries):
            if _IDENTIFIER_RE.fullmatch(name) is None:
                raise ProjectManifestError(f"invalid entry identifier: {name!r}")
            value = _string(raw_entries[name], label=f"entries.{name}")
            assert value is not None
            identity = _path_identity(value, label=f"entries.{name}")
            if identity in normalized_paths or identity.casefold() in casefolded_paths:
                raise ProjectManifestError(
                    "entries contain duplicate normalized or casefolded paths"
                )
            normalized_paths.add(identity)
            casefolded_paths.add(identity.casefold())
            entries.append((name, identity))
        if project.default_entry is None:
            if len(entries) != 1:
                raise ProjectManifestError(
                    "project.default_entry is required when multiple entries exist"
                )
            project = replace(project, default_entry=entries[0][0])
        elif project.default_entry not in dict(entries):
            raise ProjectManifestError("project.default_entry does not name a declared entry")
        locking = (
            LockingSettings.from_dict(_mapping(raw["locking"], label="locking"))
            if "locking" in raw
            else LockingSettings()
        )
        extensions = (
            ExtensionsSettings.from_dict(_mapping(raw["extensions"], label="extensions"))
            if "extensions" in raw
            else ExtensionsSettings()
        )
        runtime = (
            RuntimeSettings.from_dict(_mapping(raw["runtime"], label="runtime"))
            if "runtime" in raw
            else RuntimeSettings()
        )
        environment = (
            _environment_definitions(_mapping(raw["environment"], label="environment"))
            if "environment" in raw
            else ()
        )
        policy_path: str | None = None
        if "policy" in raw:
            policy = _mapping(raw["policy"], label="policy")
            _keys(policy, allowed={"path"}, label="policy")
            policy_value = _string(policy.get("path"), label="policy.path")
            assert policy_value is not None
            policy_path = _path_identity(policy_value, label="policy.path")
        profiles: list[ProfileOverride] = []
        if "profiles" in raw:
            profiles_raw = _mapping(raw["profiles"], label="profiles")
            for name in sorted(profiles_raw):
                profiles.append(
                    ProfileOverride.from_dict(
                        name, _mapping(profiles_raw[name], label=f"profiles.{name}")
                    )
                )
        profile_names = {profile.name for profile in profiles}
        if project.default_profile is not None and project.default_profile not in profile_names:
            raise ProjectManifestError("project.default_profile does not name a declared profile")
        manifest = cls(
            project=project,
            entries=tuple(entries),
            locking=locking,
            extensions=extensions,
            runtime=runtime,
            environment=environment,
            policy_path=policy_path,
            profiles=tuple(profiles),
        )
        # Validate the entire profile graph at load time, not merely the
        # selected/default profile.  A dormant bad profile is still part of the
        # canonical configuration and must not make a project ambiguously valid.
        for profile in manifest.profiles:
            manifest.resolve_profile(profile.name)
        manifest.validate_artifact_paths()
        return manifest

    def to_dict(self) -> dict[str, object]:
        payload: dict[str, object] = {
            "entries": {name: path for name, path in self.entries},
            "environment": {
                item.name: _environment_toml_mapping(item) for item in self.environment
            },
            "extensions": self.extensions.to_dict(),
            "locking": self.locking.to_dict(),
            "profiles": {
                profile.name: _profile_manifest_mapping(profile)
                for profile in self.profiles
            },
            "project": self.project.to_dict(),
            "runtime": self.runtime.to_dict(),
        }
        if self.policy_path is not None:
            payload["policy"] = {"path": self.policy_path}
        return payload

    def to_json(self) -> str:
        return (
            json.dumps(self.to_dict(), ensure_ascii=False, sort_keys=True, allow_nan=False) + "\n"
        )

    def to_toml(self) -> str:  # noqa: PLR0912, PLR0915 - schema ordering is explicit
        """Serialize only this schema in deterministic, narrow TOML form."""

        project = self.project
        lines = [
            "[project]",
            f"schema_version = {_json_string(project.schema_version)}",
            f"name = {_json_string(project.name)}",
        ]
        if project.version is not None:
            lines.append(f"version = {_json_string(project.version)}")
        if project.description is not None:
            lines.append(f"description = {_json_string(project.description)}")
        lines.append(f"default_entry = {_json_string(project.default_entry or '')}")
        if project.default_profile is not None:
            lines.append(f"default_profile = {_json_string(project.default_profile)}")
        lines.extend(["", "[entries]"])
        lines.extend(f"{name} = {_json_string(path)}" for name, path in self.entries)
        lines.extend(
            [
                "",
                "[locking]",
                f"required = {_toml_bool(self.locking.required)}",
                f"path = {_json_string(self.locking.path)}",
            ]
        )
        lines.extend(
            [
                "",
                "[extensions]",
                f"lockfile = {_json_string(self.extensions.lockfile)}",
                f"sources = {_toml_array(self.extensions.sources)}",
            ]
        )
        if self.policy_path is not None:
            lines.extend(["", "[policy]", f"path = {_json_string(self.policy_path)}"])
        lines.extend(
            [
                "",
                "[runtime]",
                f"working_dir = {_json_string(self.runtime.working_dir)}",
                f"shell_timeout = {self.runtime.shell_timeout}",
            ]
        )
        for environment in self.environment:
            lines.extend(["", f"[environment.{environment.name}]"])
            mapping = _environment_toml_mapping(environment)
            for key in ("value", "from_env", "secret", "required"):
                if key not in mapping:
                    continue
                value = mapping[key]
                rendered = (
                    _toml_bool(value) if isinstance(value, bool) else _json_string(cast(str, value))
                )
                lines.append(f"{key} = {rendered}")
        for profile in self.profiles:
            lines.extend(["", f"[profiles.{profile.name}]"])
            if profile.extends is not None:
                lines.append(f"extends = {_json_string(profile.extends)}")
            if profile.default_entry is not None:
                lines.append(f"default_entry = {_json_string(profile.default_entry)}")
            if profile.extensions is not None:
                lines.extend(["", f"[profiles.{profile.name}.extensions]"])
                if profile.extensions.lockfile is not None:
                    lines.append(f"lockfile = {_json_string(profile.extensions.lockfile)}")
                if profile.extensions.sources is not None:
                    lines.append(f"sources = {_toml_array(profile.extensions.sources)}")
            if profile.runtime is not None:
                lines.extend(["", f"[profiles.{profile.name}.runtime]"])
                if profile.runtime.working_dir is not None:
                    lines.append(f"working_dir = {_json_string(profile.runtime.working_dir)}")
                if profile.runtime.shell_timeout is not None:
                    lines.append(f"shell_timeout = {profile.runtime.shell_timeout}")
            if profile.policy_path is not None:
                lines.extend(
                    [
                        "",
                        f"[profiles.{profile.name}.policy]",
                        f"path = {_json_string(profile.policy_path)}",
                    ]
                )
            if profile.environment is not None:
                for environment in profile.environment:
                    lines.extend(["", f"[profiles.{profile.name}.environment.{environment.name}]"])
                    mapping = _environment_toml_mapping(environment)
                    for key in ("value", "from_env", "secret", "required"):
                        if key not in mapping:
                            continue
                        value = mapping[key]
                        rendered = (
                            _toml_bool(value)
                            if isinstance(value, bool)
                            else _json_string(cast(str, value))
                        )
                        lines.append(f"{key} = {rendered}")
        return "\n".join(lines) + "\n"

    def validate_paths(self, root: Path) -> None:
        """Validate materialized entry and configured public file paths under *root*."""

        for name, identity in self.entries:
            confined_path(root, identity, label=f"entries.{name}", require_file=True)
        confined_path(root, self.locking.path, label="locking.path")
        confined_path(root, self.extensions.lockfile, label="extensions.lockfile")
        if self.policy_path is not None:
            confined_path(root, self.policy_path, label="policy.path")
        _confined_directory(root, self.runtime.working_dir, label="runtime.working_dir")
        for profile in self.profiles:
            resolved = self.resolve_profile(profile.name)
            _confined_directory(
                root,
                resolved.runtime.working_dir,
                label=f"profiles.{profile.name}.runtime.working_dir",
            )
            if profile.extensions is not None:
                if profile.extensions.lockfile is not None:
                    confined_path(
                        root,
                        profile.extensions.lockfile,
                        label=f"profiles.{profile.name}.extensions.lockfile",
                    )
            if profile.policy_path is not None:
                confined_path(
                    root, profile.policy_path, label=f"profiles.{profile.name}.policy.path"
                )

    def validate_artifact_paths(self) -> None:
        """Reject writer/reader path collisions before lifecycle writes can occur.

        Profiles may share one policy or extension lock intentionally, but no
        artifact class may share an identity with the manifest, an entry, or a
        different artifact class.  Casefolded comparison protects projects on
        case-insensitive filesystems as well.
        """

        kinds_by_path: dict[str, set[str]] = {}

        def register(identity: str, kind: str) -> None:
            existing = kinds_by_path.setdefault(identity.casefold(), set())
            if existing and kind not in existing:
                raise ProjectManifestError(
                    "manifest entries and lifecycle artifacts must use distinct paths"
                )
            existing.add(kind)

        register(MANIFEST_FILENAME, "manifest")
        for _name, entry_path in self.entries:
            register(entry_path, "entry")
        register(self.locking.path, "project-lock")
        register(self.extensions.lockfile, "extension-lock")
        if self.policy_path is not None:
            register(self.policy_path, "policy")
        for profile in self.profiles:
            resolved = self.resolve_profile(profile.name)
            register(resolved.extensions.lockfile, "extension-lock")
            if resolved.policy_path is not None:
                register(resolved.policy_path, "policy")

    def resolve_profile(self, profile: str | None = None) -> ResolvedProjectConfig:
        selected = profile if profile is not None else self.project.default_profile
        default_entry = self.project.default_entry
        assert default_entry is not None
        if selected is None:
            return ResolvedProjectConfig(
                profile=None,
                default_entry=default_entry,
                environment=self.environment,
                extensions=self.extensions,
                runtime=self.runtime,
                policy_path=self.policy_path,
            )
        profiles = self.profile_map
        if selected not in profiles:
            raise ProjectManifestError(f"unknown profile: {selected}")
        ordered: list[ProfileOverride] = []
        visiting: set[str] = set()
        visited: set[str] = set()

        def visit(name: str) -> None:
            if name in visiting:
                raise ProjectManifestError(f"profile inheritance cycle detected at {name}")
            if name in visited:
                return
            profile_definition = profiles.get(name)
            if profile_definition is None:
                raise ProjectManifestError(f"profile {name} extends a missing parent")
            visiting.add(name)
            if profile_definition.extends is not None:
                visit(profile_definition.extends)
            visiting.remove(name)
            visited.add(name)
            ordered.append(profile_definition)

        visit(selected)
        environment = {item.name: item for item in self.environment}
        extensions = self.extensions
        runtime = self.runtime
        policy_path = self.policy_path
        for item in ordered:
            if item.default_entry is not None:
                default_entry = item.default_entry
            if item.default_entry is not None and item.default_entry not in self.entry_map:
                raise ProjectManifestError(
                    f"profiles.{item.name}.default_entry does not name a declared entry"
                )
            if item.environment is not None:
                environment.update({definition.name: definition for definition in item.environment})
            if item.extensions is not None:
                extensions = item.extensions.apply(extensions)
            if item.runtime is not None:
                runtime = item.runtime.apply(runtime)
            if item.policy_path is not None:
                policy_path = item.policy_path
        return ResolvedProjectConfig(
            profile=selected,
            default_entry=default_entry,
            environment=tuple(environment[name] for name in sorted(environment)),
            extensions=extensions,
            runtime=runtime,
            policy_path=policy_path,
        )


def _environment_toml_mapping(definition: EnvironmentDefinition) -> dict[str, object]:
    result: dict[str, object] = {"secret": definition.secret, "required": definition.required}
    if definition.value is not None:
        result["value"] = definition.value
    else:
        result["from_env"] = definition.from_env
    return result


def _profile_manifest_mapping(profile: ProfileOverride) -> dict[str, object]:
    """Render a profile as the canonical nested manifest mapping shape."""

    result: dict[str, object] = {}
    if profile.extends is not None:
        result["extends"] = profile.extends
    if profile.default_entry is not None:
        result["default_entry"] = profile.default_entry
    if profile.environment is not None:
        result["environment"] = {
            definition.name: _environment_toml_mapping(definition)
            for definition in profile.environment
        }
    if profile.extensions is not None:
        result["extensions"] = profile.extensions.to_dict()
    if profile.runtime is not None:
        result["runtime"] = profile.runtime.to_dict()
    if profile.policy_path is not None:
        result["policy"] = {"path": profile.policy_path}
    return result


def load_manifest(path: str | os.PathLike[str]) -> ProjectManifest:
    """Load, strictly validate, and materialize a canonical schema-1.0 manifest."""

    manifest_path = Path(path)
    try:
        manifest_bytes = manifest_path.read_bytes()
        if manifest_bytes.startswith(b"\xef\xbb\xbf"):
            raise ProjectManifestError("canonical flow.toml must not contain a UTF-8 BOM")
        raw = tomllib.loads(manifest_bytes.decode("utf-8"))
    except FileNotFoundError as exc:
        raise ProjectManifestError(f"manifest not found: {manifest_path}") from exc
    except UnicodeDecodeError as exc:
        raise ProjectManifestError("manifest is not valid UTF-8") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ProjectManifestError("manifest is not valid TOML") from exc
    except OSError as exc:
        raise ProjectManifestError(f"cannot read manifest: {type(exc).__name__}") from exc
    manifest = ProjectManifest.from_dict(_mapping(raw, label="manifest"))
    manifest.validate_paths(manifest_path.parent)
    return manifest


def _looks_canonical_manifest(path: Path) -> bool:
    """Return whether an existing ``flow.toml`` declares a schema-1.0 project."""

    try:
        manifest_bytes = path.read_bytes()
        if manifest_bytes.startswith(b"\xef\xbb\xbf"):
            return True
        raw = tomllib.loads(manifest_bytes.decode("utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        return True
    project = raw.get("project") if isinstance(raw, Mapping) else None
    return isinstance(project, Mapping)


def discover_manifest(start: str | os.PathLike[str] | None = None) -> Path | None:
    """Find the nearest canonical candidate while leaving legacy config alone."""

    initial = Path.cwd() if start is None else Path(start)
    try:
        initial = initial.resolve()
    except OSError as exc:
        raise ProjectManifestError(
            f"cannot resolve project start path: {type(exc).__name__}"
        ) from exc
    search_root = initial if initial.is_dir() else initial.parent
    for directory in (search_root, *search_root.parents):
        candidate = directory / MANIFEST_FILENAME
        if candidate.is_file() and _looks_canonical_manifest(candidate):
            return candidate
    return None


@dataclass(frozen=True)
class ProjectSelection:
    """One resolved source selection shared by project-aware command surfaces."""

    project_root: Path | None
    manifest_path: Path | None
    project_name: str | None
    profile: str | None
    entry_name: str | None
    source_path: Path
    lock_path: Path | None
    extension_lock_path: Path | None
    policy_path: Path | None
    environment: tuple[EnvironmentDefinition, ...] = field(default_factory=tuple)
    runtime: RuntimeSettings | None = None
    extension_sources: tuple[str, ...] = field(default_factory=tuple)
    lock_required: bool = False
    declared_entry: bool = False

    @property
    def is_project(self) -> bool:
        return self.project_root is not None and self.manifest_path is not None

    @classmethod
    def from_dict(cls, raw: Mapping[str, object]) -> ProjectSelection:
        """Restore a portable public selection report.

        Project roots are deliberately serialized as ``"."`` rather than an
        absolute workstation path.  A restored project selection is therefore
        rooted at the caller's current directory and is intended for stable
        reporting or explicit rehydration, not as an authority to execute in
        the original checkout. Operational environment, runtime, and extension
        source details are deliberately omitted from this public report.
        """

        raw = _mapping(raw, label="project selection")
        allowed = {
            "declared_entry",
            "entry",
            "extension_lock_path",
            "lock_path",
            "lock_required",
            "manifest_path",
            "policy_path",
            "profile",
            "project",
            "project_root",
            "source_path",
        }
        _keys(raw, allowed=allowed, label="project selection")
        missing = sorted(allowed - set(raw))
        if missing:
            raise ProjectManifestError("project selection requires key(s): " + ", ".join(missing))

        root_value = raw["project_root"]
        if root_value is None:
            project_root: Path | None = None
        elif root_value == ".":
            project_root = Path(".")
        else:
            raise ProjectManifestError("project selection.project_root must be '.' or null")

        project_name = _string(raw["project"], label="project selection.project", required=False)
        if project_name is not None and _PROJECT_NAME_RE.fullmatch(project_name) is None:
            raise ProjectManifestError("project selection.project is invalid")
        profile = _string(raw["profile"], label="project selection.profile", required=False)
        if profile is not None and _IDENTIFIER_RE.fullmatch(profile) is None:
            raise ProjectManifestError("project selection.profile is invalid")
        entry_name = _string(raw["entry"], label="project selection.entry", required=False)
        if entry_name is not None and _IDENTIFIER_RE.fullmatch(entry_name) is None:
            raise ProjectManifestError("project selection.entry is invalid")
        declared_entry = _boolean(
            raw["declared_entry"], label="project selection.declared_entry"
        )
        lock_required = _boolean(raw["lock_required"], label="project selection.lock_required")

        source_path = _selection_path(
            raw["source_path"],
            root=project_root,
            label="project selection.source_path",
            required=True,
        )
        assert source_path is not None
        manifest_path = _selection_path(
            raw["manifest_path"],
            root=project_root,
            label="project selection.manifest_path",
        )
        lock_path = _selection_path(
            raw["lock_path"],
            root=project_root,
            label="project selection.lock_path",
        )
        extension_lock_path = _selection_path(
            raw["extension_lock_path"],
            root=project_root,
            label="project selection.extension_lock_path",
        )
        policy_path = _selection_path(
            raw["policy_path"],
            root=project_root,
            label="project selection.policy_path",
        )

        if project_root is None:
            if any(
                value is not None
                for value in (
                    manifest_path,
                    project_name,
                    profile,
                    entry_name,
                    lock_path,
                    extension_lock_path,
                    policy_path,
                )
            ) or declared_entry or lock_required:
                raise ProjectManifestError(
                    "a direct-file selection must not contain project-specific fields"
                )
        elif (
            manifest_path is None
            or project_name is None
            or entry_name is None
            or lock_path is None
            or extension_lock_path is None
            or not declared_entry
        ):
            raise ProjectManifestError(
                "a project selection requires manifest, project, entry, and lock paths"
            )

        return cls(
            project_root=project_root,
            manifest_path=manifest_path,
            project_name=project_name,
            profile=profile,
            entry_name=entry_name,
            source_path=source_path,
            lock_path=lock_path,
            extension_lock_path=extension_lock_path,
            policy_path=policy_path,
            environment=(),
            runtime=None,
            extension_sources=(),
            lock_required=lock_required,
            declared_entry=declared_entry,
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "declared_entry": self.declared_entry,
            "entry": self.entry_name,
            "extension_lock_path": _public_path(self.project_root, self.extension_lock_path),
            "lock_path": _public_path(self.project_root, self.lock_path),
            "lock_required": self.lock_required,
            "manifest_path": _public_path(self.project_root, self.manifest_path),
            "policy_path": _public_path(self.project_root, self.policy_path),
            "profile": self.profile,
            "project": self.project_name,
            # Project-aware public reports use root-relative identities.  The
            # absolute checkout path is not useful provenance and may disclose
            # workstation or account details.
            "project_root": "." if self.project_root is not None else None,
            "source_path": _public_path(self.project_root, self.source_path),
        }

    def to_json(self) -> str:
        return (
            json.dumps(self.to_dict(), ensure_ascii=False, sort_keys=True, allow_nan=False) + "\n"
        )

    def resolve_environment(self, environ: Mapping[str, str] | None = None) -> dict[str, str]:
        """Resolve references only at the execution boundary; never report values."""

        source = os.environ if environ is None else environ
        values: dict[str, str] = {}
        for definition in self.environment:
            if definition.value is not None:
                values[definition.name] = definition.value
                continue
            assert definition.from_env is not None
            referenced = source.get(definition.from_env)
            if referenced is None:
                if definition.required:
                    raise ProjectManifestError(
                        f"required environment reference is unavailable: {definition.from_env}"
                    )
                continue
            values[definition.name] = referenced
        return values

    @contextmanager
    def activation(
        self, environ: MutableMapping[str, str] | None = None
    ) -> Iterator[dict[str, str]]:
        """Temporarily activate resolved values immediately around workflow execution."""

        target = os.environ if environ is None else environ
        prior_cwd = Path.cwd()
        target_cwd: Path | None = None
        if self.project_root is not None and self.runtime is not None:
            target_cwd = _confined_directory(
                self.project_root,
                self.runtime.working_dir,
                label="runtime.working_dir",
            )
        values = self.resolve_environment(target)
        old_values = {key: target.get(key) for key in values}
        try:
            target.update(values)
            if target_cwd is not None:
                os.chdir(target_cwd)
            yield values
        finally:
            for key, previous in old_values.items():
                if previous is None:
                    target.pop(key, None)
                else:
                    target[key] = previous
            if target_cwd is not None:
                os.chdir(prior_cwd)


def _public_path(root: Path | None, path: Path | None) -> str | None:
    if path is None:
        return None
    if root is not None:
        try:
            return path.relative_to(root).as_posix()
        except ValueError:
            pass
    return path.as_posix()


def _selection_path(
    value: object,
    *,
    root: Path | None,
    label: str,
    required: bool = False,
) -> Path | None:
    """Deserialize one public selection path without touching the filesystem."""

    if value is None:
        if required:
            raise ProjectManifestError(f"{label} must be a string")
        return None
    raw_path = _string(value, label=label)
    assert raw_path is not None
    if root is not None:
        return Path(_path_identity(raw_path, label=label))
    return Path(raw_path)


def resolve_project_selection(
    *,
    file: str | os.PathLike[str] | None = None,
    entry: str | None = None,
    profile: str | None = None,
    start: str | os.PathLike[str] | None = None,
    require_project: bool = False,
) -> ProjectSelection:
    """Resolve a direct file or named project entry with unambiguous precedence."""

    if file is not None and entry is not None:
        raise ProjectManifestError("supply either a file or --entry, not both")
    discovery_start: str | os.PathLike[str] | None = start if start is not None else file
    manifest_path = discover_manifest(discovery_start)
    if manifest_path is None:
        if entry is not None or require_project or file is None:
            raise ProjectManifestError("no canonical flow.toml project was found")
        direct_source_path = Path(file).resolve()
        return ProjectSelection(
            project_root=None,
            manifest_path=None,
            project_name=None,
            profile=None,
            entry_name=None,
            source_path=direct_source_path,
            lock_path=None,
            extension_lock_path=None,
            policy_path=None,
        )
    manifest = load_manifest(manifest_path)
    root = manifest_path.parent.resolve()
    resolved = manifest.resolve_profile(profile)
    entries = manifest.entry_map
    entry_name: str | None
    source_path: Path
    declared_entry = False
    if entry is not None:
        if entry not in entries:
            raise ProjectManifestError(f"unknown project entry: {entry}")
        entry_name = entry
        source_path = confined_path(
            root, entries[entry], label=f"entries.{entry}", require_file=True
        )
        declared_entry = True
    elif file is None:
        entry_name = resolved.default_entry
        source_path = confined_path(
            root, entries[entry_name], label=f"entries.{entry_name}", require_file=True
        )
        declared_entry = True
    else:
        source_path = Path(file).resolve()
        if not source_path.is_file():
            raise ProjectManifestError(f"source file does not exist: {file}")
        entry_name = next(
            (
                name
                for name, identity in entries.items()
                if source_path
                == confined_path(root, identity, label=f"entries.{name}", require_file=True)
            ),
            None,
        )
        declared_entry = entry_name is not None
    if not declared_entry:
        # A direct file merely located below a project remains a direct-file
        # workflow. It does not inherit locking/policy/secret activation.
        return ProjectSelection(
            project_root=None,
            manifest_path=None,
            project_name=None,
            profile=None,
            entry_name=None,
            source_path=source_path,
            lock_path=None,
            extension_lock_path=None,
            policy_path=None,
        )
    return ProjectSelection(
        project_root=root,
        manifest_path=manifest_path.resolve(),
        project_name=manifest.project.name,
        profile=resolved.profile,
        entry_name=entry_name,
        source_path=source_path,
        lock_path=confined_path(root, manifest.locking.path, label="locking.path"),
        extension_lock_path=confined_path(
            root, resolved.extensions.lockfile, label="extensions.lockfile"
        ),
        policy_path=(
            confined_path(root, resolved.policy_path, label="policy.path")
            if resolved.policy_path is not None
            else None
        ),
        environment=resolved.environment,
        runtime=resolved.runtime,
        extension_sources=resolved.extensions.sources,
        lock_required=manifest.locking.required,
        declared_entry=True,
    )


def scaffold_manifest(name: str, *, version: str = "0.1.0") -> ProjectManifest:
    """Return the standard schema-1.0 initial manifest; callers choose where to write it."""

    project = ProjectSettings.from_dict(
        {
            "name": name,
            "schema_version": MANIFEST_SCHEMA_VERSION,
            "version": version,
            "default_entry": "main",
        }
    )
    return ProjectManifest(
        project=project,
        entries=(("main", "flows/main.flow"),),
        locking=LockingSettings(required=True),
        extensions=ExtensionsSettings(),
        runtime=RuntimeSettings(),
    )


__all__ = [
    "DEFAULT_EXTENSION_LOCK_FILENAME",
    "DEFAULT_PROJECT_LOCK_FILENAME",
    "MANIFEST_FILENAME",
    "MANIFEST_SCHEMA_VERSION",
    "EnvironmentDefinition",
    "ExtensionsOverride",
    "ExtensionsSettings",
    "LockingSettings",
    "ProfileOverride",
    "ProjectManifest",
    "ProjectManifestError",
    "ProjectSelection",
    "ProjectSettings",
    "ResolvedProjectConfig",
    "RuntimeOverride",
    "RuntimeSettings",
    "confined_path",
    "discover_manifest",
    "load_manifest",
    "resolve_project_selection",
    "scaffold_manifest",
]
