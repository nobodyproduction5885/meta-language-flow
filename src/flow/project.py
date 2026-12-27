"""Project configuration discovery and activation utilities for Flow.

This module provides a minimal-yet-extensible configuration system so Flow
projects can declare runtime defaults (environment variables, extension search
paths, working directory preferences, etc.).  The configuration is intentionally
format-agnostic: TOML is encouraged, but JSON and YAML are also supported when
the relevant parser is available.  All helpers are pure Python and avoid hard
runtime dependencies which keeps the package lightweight while still offering a
production-ready experience.
"""

from __future__ import annotations

import importlib
import json
import logging
import os
from collections.abc import Iterable, Iterator, Mapping, MutableMapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final, cast

from .telemetry import get_global_telemetry, instrument_operation

logger = logging.getLogger(__name__)


class FlowConfigError(RuntimeError):
    """Raised when configuration discovery or parsing fails."""


CONFIG_FILENAMES: tuple[str, ...] = (
    "flow.toml",
    "flow.yaml",
    "flow.yml",
    "flow.json",
)


def _optional_yaml_load(text: str) -> Mapping[str, Any]:
    """Best-effort YAML loader with an inline fallback.

    The runtime module offers a similar helper, but duplicating the logic here
    keeps this module self-contained and side-effect free.  When PyYAML is not
    installed we degrade gracefully to a tiny parser that understands
    ``key: value`` pairs and a single level of nesting via indentation.
    """

    try:
        yaml_module = importlib.import_module("yaml")
    except ModuleNotFoundError:
        result: dict[str, Any] = {}
        stack: list[tuple[int, dict[str, Any]]] = [(0, result)]
        for raw_line in text.splitlines():
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            indent = len(raw_line) - len(raw_line.lstrip(" "))
            key, _, value = raw_line.partition(":")
            key = key.strip()
            value = value.strip()
            while stack and indent < stack[-1][0]:
                stack.pop()
            current_map = stack[-1][1] if stack else result
            if value:
                current_map[key] = value.strip('"')
            else:
                nested: dict[str, Any] = {}
                current_map[key] = nested
                stack.append((indent + 2, nested))
        return result

    data = cast(Any, yaml_module).safe_load(text) or {}
    if not isinstance(data, Mapping):
        raise FlowConfigError("YAML configuration must be a mapping at the root")
    return cast(Mapping[str, Any], data)


def _load_data_from_file(path: Path) -> Mapping[str, Any]:
    """Load structured data from *path* based on the file suffix."""

    text = path.read_text(encoding="utf-8")
    suffix = path.suffix.lower()
    if suffix == ".toml":
        try:
            tomllib_module = importlib.import_module("tomllib")
        except ModuleNotFoundError as exc:  # pragma: no cover - Python <3.11 guard
            raise FlowConfigError("TOML configuration requires Python 3.11+") from exc
        data = cast(Any, tomllib_module).loads(text)
    elif suffix in {".yaml", ".yml"}:
        data = _optional_yaml_load(text)
    elif suffix == ".json":
        data = json.loads(text or "{}")
    else:  # pragma: no cover - only triggered by unsupported suffixes
        raise FlowConfigError(f"Unsupported configuration format: {suffix}")

    if not isinstance(data, Mapping):
        raise FlowConfigError("Configuration root must be a mapping")
    return data


def _normalize_extensions(value: Any) -> list[str]:
    """Normalize extension configuration into a list of module paths."""

    if value is None:
        return []
    if isinstance(value, Mapping):
        modules = value.get("modules", [])
    else:
        modules = value
    if isinstance(modules, str):
        return [modules]
    if isinstance(modules, Iterable):
        return [str(item) for item in modules]
    raise FlowConfigError("extensions must be a string, list or mapping")


@dataclass(frozen=True)
class FlowRuntimeOptions:
    """Runtime-specific defaults declared by the project."""

    working_dir: str | None = None
    shell_timeout: int | None = None
    observability_host: str | None = None
    observability_port: int | None = None

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any] | None) -> FlowRuntimeOptions:
        if not data:
            return cls()
        kwargs: dict[str, Any] = {}
        for field_name in (
            "working_dir",
            "shell_timeout",
            "observability_host",
            "observability_port",
        ):
            if field_name in data:
                kwargs[field_name] = data[field_name]
        if "shell_timeout" in kwargs:
            try:
                kwargs["shell_timeout"] = int(kwargs["shell_timeout"])
            except (TypeError, ValueError) as exc:
                raise FlowConfigError("shell_timeout must be an integer") from exc
        if "observability_port" in kwargs:
            try:
                kwargs["observability_port"] = int(kwargs["observability_port"])
            except (TypeError, ValueError) as exc:
                raise FlowConfigError("observability_port must be an integer") from exc
        return cls(**kwargs)

    def copy(self) -> FlowRuntimeOptions:
        """Return a mutable copy of this configuration."""

        return FlowRuntimeOptions(
            working_dir=self.working_dir,
            shell_timeout=self.shell_timeout,
            observability_host=self.observability_host,
            observability_port=self.observability_port,
        )

    def merged(self, overrides: Mapping[str, Any]) -> FlowRuntimeOptions:
        """Return a copy merged with partial overrides."""

        result = self.copy()
        for field_name in (
            "working_dir",
            "observability_host",
        ):
            if field_name in overrides:
                normalized = _normalize_optional_str(overrides[field_name])
                object.__setattr__(result, field_name, normalized)
        for field_name in ("shell_timeout", "observability_port"):
            if field_name not in overrides:
                continue
            value = overrides[field_name]
            if value is None:
                object.__setattr__(result, field_name, None)
                continue
            try:
                coerced = int(value)
            except (TypeError, ValueError) as exc:
                raise FlowConfigError(f"{field_name} must be an integer") from exc
            object.__setattr__(result, field_name, coerced)
        return result


def _normalize_optional_str(value: Any) -> str | None:
    if value is None:
        return None
    return str(value)


_UNSET: Final = object()


@dataclass(frozen=True)
class FlowProfileConfig:
    """Profile-specific overrides layered on top of the base configuration."""

    name: str
    extends: str | None = None
    name_override: str | object = _UNSET
    description_override: str | object = _UNSET
    env: dict[str, str | None] = field(default_factory=dict)
    extension_modules: list[str] | None = None
    runtime_overrides: Mapping[str, Any] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_mapping(
        cls, name: str, data: Mapping[str, Any]
    ) -> FlowProfileConfig:
        extends_value = data.get("extends")
        extends = str(extends_value) if extends_value not in (None, "") else None

        env_overrides: dict[str, str | None] = {}
        if "env" in data:
            env_data = data["env"]
            if not isinstance(env_data, Mapping):
                raise FlowConfigError("profiles.env must be a mapping of overrides")
            env_overrides = {
                str(key): (str(value) if value is not None else None)
                for key, value in env_data.items()
            }

        extensions_override: list[str] | None = None
        if "extensions" in data:
            extensions_override = _normalize_extensions(data["extensions"])

        runtime_overrides: Mapping[str, Any] = {}
        if "runtime" in data:
            runtime_data = data["runtime"]
            if not isinstance(runtime_data, Mapping):
                raise FlowConfigError("profiles.runtime must be a mapping")
            runtime_overrides = dict(runtime_data)

        metadata_overrides: dict[str, Any] = {}
        if "metadata" in data:
            metadata_data = data["metadata"]
            if not isinstance(metadata_data, Mapping):
                raise FlowConfigError("profiles.metadata must be a mapping")
            metadata_overrides = dict(metadata_data)

        name_override = data.get("name", _UNSET)
        if name_override is not _UNSET and name_override is not None:
            name_override = str(name_override)

        description_override = data.get("description", _UNSET)
        if description_override is not _UNSET and description_override is not None:
            description_override = str(description_override)

        return cls(
            name=name,
            extends=extends,
            name_override=name_override,
            description_override=description_override,
            env=env_overrides,
            extension_modules=extensions_override,
            runtime_overrides=runtime_overrides,
            metadata=metadata_overrides,
        )

    def apply(self, base: FlowProjectConfig) -> FlowProjectConfig:
        """Return a new configuration with the overrides applied."""

        env = dict(base.env)
        unset_env = set(base.unset_env)
        for key, value in self.env.items():
            if value is None:
                env.pop(key, None)
                unset_env.add(key)
            else:
                env[key] = value
                unset_env.discard(key)

        metadata = dict(base.metadata)
        metadata.update(self.metadata)

        runtime = base.runtime
        if self.runtime_overrides:
            runtime = base.runtime.merged(self.runtime_overrides)

        name = base.name
        if self.name_override is not _UNSET:
            if self.name_override is None:
                name = base.name
            else:
                name = str(self.name_override)

        description = base.description
        if self.description_override is not _UNSET:
            description = (
                None if self.description_override is None else str(self.description_override)
            )

        extension_modules = (
            list(self.extension_modules)
            if self.extension_modules is not None
            else list(base.extension_modules)
        )

        return FlowProjectConfig(
            source=base.source,
            name=name,
            description=description,
            env=env,
            extension_modules=extension_modules,
            runtime=runtime,
            metadata=metadata,
            profiles=base.profiles,
            active_profile=self.name,
            unset_env=unset_env,
        )


@dataclass
class FlowProjectConfig:
    """Concrete configuration for a Flow project."""

    source: Path | None
    name: str = "Flow Project"
    description: str | None = None
    env: dict[str, str] = field(default_factory=dict)
    extension_modules: list[str] = field(default_factory=list)
    runtime: FlowRuntimeOptions = field(default_factory=FlowRuntimeOptions)
    metadata: dict[str, Any] = field(default_factory=dict)
    profiles: dict[str, FlowProfileConfig] = field(default_factory=dict)
    active_profile: str | None = None
    unset_env: set[str] = field(default_factory=set)

    # ------------------------------------------------------------------
    # Loading helpers
    # ------------------------------------------------------------------
    @classmethod
    def load(
        cls,
        path: str | os.PathLike[str] | None = None,
        *,
        strict: bool = False,
        profile: str | None = None,
    ) -> FlowProjectConfig:
        """Load configuration by walking up from *path*.

        When ``path`` is ``None`` we begin discovery from ``Path.cwd()``.  If no
        configuration file is discovered we return the default configuration
        unless ``strict`` is ``True``.
        """

        start_path = Path(path or Path.cwd()).expanduser().resolve()
        search_root = start_path if start_path.is_dir() else start_path.parent
        config_path: Path | None = None
        for parent in [search_root, *search_root.parents]:
            for filename in CONFIG_FILENAMES:
                candidate = parent / filename
                if candidate.exists():
                    config_path = candidate
                    break
            if config_path is not None:
                break

        telemetry = get_global_telemetry()
        profile_label = profile or "<default>"
        attributes = {"profile": profile_label, "strict": strict}
        with instrument_operation("project.config.load", **attributes):
            if config_path is not None:
                logger.debug("Loading Flow configuration from %s", config_path)
                data = _load_data_from_file(config_path)
                config = cls.from_mapping(data, config_path)
                result = config._maybe_with_profile(profile)
                outcome = "file"
            else:
                if strict:
                    telemetry.increment(
                        "project_config_load_total", outcome="error", profile=profile_label
                    )
                    raise FlowConfigError("No Flow configuration file found")
                logger.debug("No configuration file found under %s; using defaults", search_root)
                default = cls(source=None)
                result = default._maybe_with_profile(profile)
                outcome = "default"

            telemetry.increment(
                "project_config_load_total", outcome=outcome, profile=profile_label
            )
            telemetry.gauge(
                "project_config_environment_keys",
                float(len(result.env)),
                profile=profile_label,
            )
            telemetry.record_event(
                "project_config_loaded",
                {
                    "source": str(result.source) if result.source else "<defaults>",
                    "profile": profile_label,
                    "active_profile": result.active_profile or "<none>",
                    "env_keys": len(result.env),
                },
            )
            return result

    @classmethod
    def from_mapping(
        cls, data: Mapping[str, Any], source: Path | None = None
    ) -> FlowProjectConfig:
        name = str(data.get("name", "Flow Project"))
        description = data.get("description")
        env_data = data.get("env")
        env: dict[str, str] = {}
        if isinstance(env_data, Mapping):
            env = {str(key): str(value) for key, value in env_data.items()}
        elif env_data is not None:
            raise FlowConfigError("env must be a mapping of environment variables")

        extensions = _normalize_extensions(data.get("extensions"))
        runtime = FlowRuntimeOptions.from_mapping(
            data.get("runtime") if isinstance(data.get("runtime"), Mapping) else None
        )
        metadata: dict[str, Any] = {}
        if isinstance(data.get("metadata"), Mapping):
            metadata = dict(data["metadata"])

        profiles: dict[str, FlowProfileConfig] = {}
        profiles_data = data.get("profiles")
        if profiles_data is not None:
            if not isinstance(profiles_data, Mapping):
                raise FlowConfigError("profiles must be a mapping of profile definitions")
            invalid: list[str] = []
            for name, mapping in profiles_data.items():
                if not isinstance(mapping, Mapping):
                    invalid.append(str(name))
                    continue
                profile_name = str(name)
                profiles[profile_name] = FlowProfileConfig.from_mapping(profile_name, mapping)
            if invalid:
                raise FlowConfigError(
                    "profiles entries must be mappings; invalid entries: " + ", ".join(invalid)
                )

        return cls(
            source=source,
            name=name,
            description=str(description) if description is not None else None,
            env=env,
            extension_modules=extensions,
            runtime=runtime,
            metadata=metadata,
            profiles=profiles,
            unset_env=set(),
        )

    # ------------------------------------------------------------------
    # Activation helpers
    # ------------------------------------------------------------------
    def apply(
        self, environ: MutableMapping[str, str] | None = None
    ) -> dict[str, str | None]:
        """Apply the configuration to the provided environment mapping.

        Returns a dictionary describing the values that were written so callers
        can log or test the changes. Removals are reported with ``None`` values.
        The environment is updated in-place.
        """

        target_env = environ if environ is not None else os.environ
        applied: dict[str, str | None] = {}
        telemetry = get_global_telemetry()
        profile_label = self.active_profile or "<none>"
        set_count = 0
        cleared_count = 0

        def _set(key: str, value: str) -> None:
            nonlocal set_count
            target_env[key] = value
            applied[key] = value
            set_count += 1
            logger.debug("Set environment key %s", key)

        def _clear(key: str) -> None:
            nonlocal cleared_count
            if key in target_env:
                target_env.pop(key, None)
                applied[key] = None
                cleared_count += 1
                logger.debug("Cleared environment %s", key)

        with instrument_operation("project.config.apply", profile=profile_label):
            for key in sorted(self.unset_env):
                _clear(key)

            for key, value in self.env.items():
                expanded = os.path.expanduser(os.path.expandvars(value))
                _set(key, expanded)

            if self.extension_modules:
                _set("FLOW_EXTENSION_PATH", os.pathsep.join(self.extension_modules))
            else:
                _clear("FLOW_EXTENSION_PATH")

            if self.runtime.shell_timeout is not None:
                _set("FLOW_SHELL_TIMEOUT", str(self.runtime.shell_timeout))
            else:
                _clear("FLOW_SHELL_TIMEOUT")

            if self.runtime.observability_host is not None:
                _set("FLOW_OBSERVABILITY_HOST", str(self.runtime.observability_host))
            else:
                _clear("FLOW_OBSERVABILITY_HOST")

            if self.runtime.observability_port is not None:
                _set("FLOW_OBSERVABILITY_PORT", str(self.runtime.observability_port))
            else:
                _clear("FLOW_OBSERVABILITY_PORT")

            if self.active_profile:
                _set("FLOW_ACTIVE_PROFILE", self.active_profile)
            else:
                _clear("FLOW_ACTIVE_PROFILE")

        telemetry.increment("project_config_apply_total", profile=profile_label)
        telemetry.observe(
            "project_config_env_sets", float(set_count), profile=profile_label
        )
        telemetry.observe(
            "project_config_env_clears", float(cleared_count), profile=profile_label
        )
        telemetry.record_event(
            "project_config_applied",
            {
                "profile": profile_label,
                "set": set_count,
                "cleared": cleared_count,
            },
        )

        return applied

    @contextmanager
    def activation(
        self, environ: MutableMapping[str, str] | None = None
    ) -> Iterator[dict[str, str | None]]:
        """Context manager that temporarily applies the configuration."""

        target_env = environ if environ is not None else os.environ
        keys_to_restore = set(self.env.keys()) | set(self.unset_env)
        keys_to_restore.update(
            {
                "FLOW_EXTENSION_PATH",
                "FLOW_SHELL_TIMEOUT",
                "FLOW_OBSERVABILITY_HOST",
                "FLOW_OBSERVABILITY_PORT",
                "FLOW_ACTIVE_PROFILE",
            }
        )

        previous_values = {key: target_env.get(key) for key in keys_to_restore}

        telemetry = get_global_telemetry()
        profile_label = self.active_profile or "<none>"
        with instrument_operation("project.config.activation", profile=profile_label):
            telemetry.increment(
                "project_config_activation_total", profile=profile_label
            )
            telemetry.observe(
                "project_config_activation_scope",
                float(len(keys_to_restore)),
                profile=profile_label,
            )

            applied = self.apply(target_env)

            original_cwd = Path.cwd()
            new_cwd: Path | None = None
            if self.runtime.working_dir:
                new_cwd = self.resolve_path(self.runtime.working_dir)
                new_cwd.mkdir(parents=True, exist_ok=True)
                os.chdir(new_cwd)
                logger.debug("Changed working directory to %s", new_cwd)

            try:
                yield applied
            finally:
                for key, value in previous_values.items():
                    if value is None:
                        target_env.pop(key, None)
                    else:
                        target_env[key] = value
                if new_cwd is not None:
                    os.chdir(original_cwd)
                telemetry.record_event(
                    "project_config_activation_complete",
                    {
                        "profile": profile_label,
                        "restored": len(previous_values),
                        "working_dir": str(new_cwd) if new_cwd else None,
                    },
                )

    # ------------------------------------------------------------------
    # Reporting helpers
    # ------------------------------------------------------------------
    def summary(self) -> str:
        """Return a human-readable configuration summary."""

        lines = [f"Project: {self.name}"]
        if self.description:
            lines.append(self.description)
        if self.source:
            lines.append(f"Source: {self.source}")
        def extend_section(title: str, values: Iterable[str]) -> None:
            items = list(values)
            if items:
                lines.append(title)
                lines.extend(f"  - {item}" for item in items)

        if self.active_profile:
            lines.append(f"Active profile: {self.active_profile}")

        extend_section(
            "Environment variables:",
            (f"{key}=<set>" for key in sorted(self.env)),
        )
        extend_section("Extension modules:", self.extension_modules)
        runtime_details = []
        if self.runtime.working_dir:
            runtime_details.append(f"working_dir={self.runtime.working_dir}")
        if self.runtime.shell_timeout is not None:
            runtime_details.append(f"shell_timeout={self.runtime.shell_timeout}")
        if self.runtime.observability_host:
            runtime_details.append(f"observability_host={self.runtime.observability_host}")
        if self.runtime.observability_port is not None:
            runtime_details.append(f"observability_port={self.runtime.observability_port}")
        extend_section("Runtime defaults:", runtime_details)
        extend_section(
            "Metadata:",
            (f"{key}: {value}" for key, value in sorted(self.metadata.items())),
        )

        if self.profiles:
            extend_section("Available profiles:", sorted(self.profiles))

        return "\n".join(lines)

    def resolve_path(self, value: str) -> Path:
        """Resolve *value* relative to the configuration source (if any)."""

        base = self.source.parent if self.source else Path.cwd()
        return (base / Path(value).expanduser()).resolve()

    # ------------------------------------------------------------------
    # Scaffolding
    # ------------------------------------------------------------------
    @staticmethod
    def scaffold(path: Path, *, name: str, force: bool = False) -> Path:
        """Create a default TOML configuration at ``path``."""

        if path.exists() and not force:
            raise FlowConfigError(f"Configuration file {path} already exists")

        template = f"""# Flow project configuration
name = "{name}"
description = "Automation project powered by Flow"

[env]
# EXAMPLE_VARIABLE = "value"

[extensions]
# Extensions are explicit. Module selectors are imported only for execution or
# extension-management commands; inspect, plan, and dry-run use the data-only lock.
modules = ["flow.extensions.sqlite"]

[runtime]
shell_timeout = 300
# working_dir = "./automation"
# observability_port = 9464

[profiles.default]
# extends = "base"
# name = "Default overrides"
# description = "Profile specific description"
# [profiles.default.env]
# FLOW_ENV = "development"
"""

        path.write_text(template, encoding="utf-8")
        logger.info("Created Flow configuration at %s", path)
        return path

    def available_profiles(self) -> list[str]:
        """Return the list of declared profile names."""

        return sorted(self.profiles)

    def with_profile(self, profile: str) -> FlowProjectConfig:
        """Return a new configuration layered with *profile* overrides."""

        if profile not in self.profiles:
            raise FlowConfigError(f"Unknown Flow profile: {profile}")

        visited: set[str] = set()
        base = self._shallow_copy()
        resolved = self._resolve_profile(profile, base, visited)
        resolved.active_profile = profile
        return resolved

    def _resolve_profile(
        self, profile: str, base: FlowProjectConfig, visited: set[str]
    ) -> FlowProjectConfig:
        if profile in visited:
            raise FlowConfigError(f"Cyclic profile dependency detected for '{profile}'")
        visited.add(profile)
        override = self.profiles[profile]
        if override.extends:
            if override.extends not in self.profiles:
                raise FlowConfigError(
                    f"Profile '{profile}' extends unknown profile '{override.extends}'"
                )
            base = self._resolve_profile(override.extends, base, visited)
        return override.apply(base)

    def _shallow_copy(self) -> FlowProjectConfig:
        return FlowProjectConfig(
            source=self.source,
            name=self.name,
            description=self.description,
            env=dict(self.env),
            extension_modules=list(self.extension_modules),
            runtime=self.runtime.copy(),
            metadata=dict(self.metadata),
            profiles=self.profiles,
            active_profile=self.active_profile,
            unset_env=set(self.unset_env),
        )

    def _maybe_with_profile(self, explicit: str | None) -> FlowProjectConfig:
        profile_name = explicit or os.environ.get("FLOW_PROFILE")
        if profile_name:
            return self.with_profile(profile_name)
        return self


__all__ = [
    "CONFIG_FILENAMES",
    "FlowConfigError",
    "FlowProfileConfig",
    "FlowProjectConfig",
    "FlowRuntimeOptions",
]
