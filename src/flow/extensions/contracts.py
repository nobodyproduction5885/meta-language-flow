"""Strict, data-only contracts for the Flow Extension SDK v1.

This module intentionally has no extension discovery or runtime imports.  It is
safe to use from static tooling and is the single source of truth for the
public manifest shape shared by extension loading, locks, inspection, and
planning.
"""

# The manifest validator is intentionally exhaustive so every rejected public
# field is classified before extension code can register hooks.
# ruff: noqa: PLR0911, PLR0912, PLR0913, PLR0915

from __future__ import annotations

import json
import keyword
import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Final, Literal, cast

LEGACY_MANIFEST_SCHEMA_VERSION: Final = "1.0"
MANIFEST_SCHEMA_VERSION: Final = "2.0"
SUPPORTED_MANIFEST_SCHEMA_VERSIONS: Final[frozenset[str]] = frozenset(
    {LEGACY_MANIFEST_SCHEMA_VERSION, MANIFEST_SCHEMA_VERSION}
)

ARGUMENT_ROLE_VOCABULARY: Final[frozenset[str]] = frozenset(
    {
        "opaque",
        "filesystem-read-path",
        "filesystem-write-path",
        "filesystem-delete-path",
        "network-host",
        "shell-executable",
    }
)
ArgumentRole = Literal[
    "opaque",
    "filesystem-read-path",
    "filesystem-write-path",
    "filesystem-delete-path",
    "network-host",
    "shell-executable",
]
MAX_ARGUMENT_DESCRIPTION_LENGTH: Final = 240

_ARGUMENT_ROLE_SIDE_EFFECT_REQUIREMENTS: Final[
    dict[ArgumentRole, frozenset[str]]
] = {
    "opaque": frozenset(),
    "filesystem-read-path": frozenset({"filesystem-read", "archive-read"}),
    "filesystem-write-path": frozenset({"filesystem-write"}),
    "filesystem-delete-path": frozenset({"filesystem-delete"}),
    "network-host": frozenset({"network"}),
    "shell-executable": frozenset({"process"}),
}

# Keep this vocabulary synchronized with ``flow.capabilities.SideEffect``.  It
# is repeated here deliberately: static extension metadata must remain usable
# without importing the runtime or capability registry.
SIDE_EFFECT_VOCABULARY: Final[frozenset[str]] = frozenset(
    {
        "none",
        "filesystem-read",
        "filesystem-write",
        "filesystem-delete",
        "process",
        "network",
        "environment-read",
        "environment-write",
        "archive-read",
        "archive-write",
        "extension-load",
    }
)

EXTENSION_STAGES: Final[frozenset[str]] = frozenset(
    {
        "discovery",
        "import",
        "manifest",
        "compatibility",
        "configuration",
        "collision",
        "registration",
        "invocation",
        "lock",
    }
)
ExtensionStage = Literal[
    "discovery",
    "import",
    "manifest",
    "compatibility",
    "configuration",
    "collision",
    "registration",
    "invocation",
    "lock",
]

Maturity = Literal["stable", "preview", "simulated"]
_MATURITY_VALUES: Final[frozenset[str]] = frozenset({"stable", "preview", "simulated"})
NAMESPACE_RESERVED_HOOK_NAMES: Final[frozenset[str]] = frozenset({"hook_names", "name"})
_IDENTIFIER_RE: Final = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_QUALIFIED_IDENTIFIER_RE: Final = re.compile(
    r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$"
)
_VERSION_RE: Final = re.compile(
    r"^(?P<major>0|[1-9][0-9]*)(?:\.(?P<minor>0|[1-9][0-9]*))?"
    r"(?:\.(?P<patch>0|[1-9][0-9]*))?(?:(?P<pre>a|b|rc)(?P<serial>[0-9]+))?$"
)
_COMPATIBILITY_RE: Final = re.compile(r"^(>=|<=|==|>|<)\s*([^\s,]+)$")
_MISSING: Final = object()


class ExtensionError(RuntimeError):
    """A structured extension error whose text never includes raw failures.

    Extension code and configuration may contain secrets.  Callers must retain
    an original exception only for local control flow, never interpolate its
    message into this error, logs, telemetry, or CLI output.
    """

    def __init__(
        self,
        stage: ExtensionStage,
        category: str,
        *,
        extension: str | None = None,
        namespace: str | None = None,
        hook: str | None = None,
        exception_type: str | None = None,
    ) -> None:
        if stage not in EXTENSION_STAGES:
            raise ValueError("Extension errors must use a supported lifecycle stage")
        self.stage = stage
        self.category = category
        self.extension = extension
        self.namespace = namespace
        self.hook = hook
        self.exception_type = exception_type
        labels = [f"stage={stage}", f"category={category}"]
        if extension:
            labels.append(f"extension={extension}")
        if namespace:
            labels.append(f"namespace={namespace}")
        if hook:
            labels.append(f"hook={hook}")
        if exception_type:
            labels.append(f"exception_type={exception_type}")
        super().__init__("Extension error (" + ", ".join(labels) + ")")

    def to_dict(self) -> dict[str, str | None]:
        """Return safe, deterministic diagnostics suitable for JSON output."""

        return {
            "category": self.category,
            "exception_type": self.exception_type,
            "extension": self.extension,
            "hook": self.hook,
            "namespace": self.namespace,
            "stage": self.stage,
        }


def _manifest_error(
    category: str,
    manifest: ExtensionManifest | None = None,
    *,
    hook: str | None = None,
) -> ExtensionError:
    safe_extension = (
        manifest.name
        if manifest is not None and _validate_identifier(manifest.name, qualified=True)
        else None
    )
    safe_namespace = (
        manifest.namespace
        if manifest is not None and _validate_identifier(manifest.namespace)
        else None
    )
    safe_hook = hook if _validate_identifier(hook) else None
    return ExtensionError(
        "manifest",
        category,
        extension=safe_extension,
        namespace=safe_namespace,
        hook=safe_hook,
    )


def _validate_identifier(
    value: object,
    *,
    qualified: bool = False,
    public: bool = True,
) -> bool:
    """Return whether *value* is a safe public Flow identifier."""

    if not isinstance(value, str) or not value:
        return False
    pattern = _QUALIFIED_IDENTIFIER_RE if qualified else _IDENTIFIER_RE
    if pattern.fullmatch(value) is None:
        return False
    parts = value.split(".")
    if any(keyword.iskeyword(part) for part in parts):
        return False
    return not public or not any(part.startswith("_") for part in parts)


def _parse_version(raw: object) -> tuple[int, int, int, int, int] | None:
    """Parse the deliberately small Flow version grammar without dependencies."""

    if not isinstance(raw, str):
        return None
    match = _VERSION_RE.fullmatch(raw)
    if match is None:
        return None
    stage_names = {"a": -3, "b": -2, "rc": -1, None: 0}
    return (
        int(match.group("major")),
        int(match.group("minor") or 0),
        int(match.group("patch") or 0),
        stage_names[match.group("pre")],
        int(match.group("serial") or 0),
    )


def _compatibility_specs(
    value: object,
) -> tuple[tuple[str, tuple[int, int, int, int, int]], ...] | None:
    """Parse a comma-separated, comparison-only Flow compatibility range."""

    if not isinstance(value, str) or not value.strip():
        return None
    specs: list[tuple[str, tuple[int, int, int, int, int]]] = []
    for part in value.split(","):
        match = _COMPATIBILITY_RE.fullmatch(part.strip())
        if match is None:
            return None
        parsed = _parse_version(match.group(2))
        if parsed is None:
            return None
        specs.append((match.group(1), parsed))
    return tuple(specs) if specs else None


def is_flow_compatible(flow_version: str, compatibility: str) -> bool:
    """Return whether a Flow version satisfies a validated compatibility range."""

    version = _parse_version(flow_version)
    specs = _compatibility_specs(compatibility)
    if version is None or specs is None:
        return False
    for operator, required in specs:
        if operator == ">=" and not version >= required:
            return False
        if operator == ">" and not version > required:
            return False
        if operator == "<=" and not version <= required:
            return False
        if operator == "<" and not version < required:
            return False
        if operator == "==" and not version == required:
            return False
    return True


def _json_value(value: object) -> bool:
    """Reject configuration defaults that cannot safely enter deterministic JSON."""

    if value is None or isinstance(value, (bool, int, str)):
        return True
    if isinstance(value, float):
        return math.isfinite(value)
    if isinstance(value, (list, tuple)):
        return all(_json_value(item) for item in value)
    if isinstance(value, Mapping):
        return all(isinstance(key, str) and _json_value(item) for key, item in value.items())
    return False


@dataclass(frozen=True)
class ExtensionConfigKey:
    """One public configuration key accepted by an extension."""

    name: str
    description: str
    secret: bool = False
    required: bool = False
    default: object = field(default=_MISSING, repr=False, compare=False)

    def to_dict(self) -> dict[str, object]:
        result: dict[str, object] = {
            "description": self.description,
            "name": self.name,
            "required": self.required,
            "secret": self.secret,
        }
        if self.default is not _MISSING:
            result["default"] = self.default
        return result

    @classmethod
    def from_dict(cls, raw: Mapping[str, object]) -> ExtensionConfigKey:
        allowed = {"name", "description", "secret", "required", "default"}
        if set(raw) - allowed or not {"name", "description"} <= set(raw):
            raise _manifest_error("invalid-configuration-key")
        return cls(
            name=cast(str, raw["name"]),
            description=cast(str, raw["description"]),
            secret=cast(bool, raw.get("secret", False)),
            required=cast(bool, raw.get("required", False)),
            default=raw.get("default", _MISSING),
        )


@dataclass(frozen=True, order=True)
class ExtensionArgument:
    """One ordered, public, data-only extension-hook argument contract."""

    name: str
    position: int
    description: str
    required: bool
    sensitive: bool
    roles: tuple[ArgumentRole, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "description": self.description,
            "name": self.name,
            "position": self.position,
            "required": self.required,
            "roles": list(self.roles),
            "sensitive": self.sensitive,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, object]) -> ExtensionArgument:
        required = {"name", "position", "description", "required", "sensitive", "roles"}
        if "required" in raw and "optional" in raw:
            raise _manifest_error("contradictory-argument-required-status")
        if set(raw) != required:
            raise _manifest_error("invalid-argument-metadata")
        roles = raw["roles"]
        if not isinstance(roles, Sequence) or isinstance(roles, (bytes, str)):
            raise _manifest_error("invalid-argument-roles")
        return cls(
            name=cast(str, raw["name"]),
            position=cast(int, raw["position"]),
            description=cast(str, raw["description"]),
            required=cast(bool, raw["required"]),
            sensitive=cast(bool, raw["sensitive"]),
            roles=tuple(cast(Sequence[ArgumentRole], roles)),
        )


@dataclass(frozen=True)
class ExtensionHook:
    """Complete static operation metadata for a namespaced extension hook."""

    name: str
    description: str
    capability: str
    maturity: Maturity
    side_effects: tuple[str, ...]
    destructive: bool
    executes_callable: bool
    optional_dependency: str | None = None
    arguments: tuple[ExtensionArgument, ...] = field(default_factory=tuple)

    def to_dict(self, *, include_arguments: bool = True) -> dict[str, object]:
        result: dict[str, object] = {
            "capability": self.capability,
            "description": self.description,
            "destructive": self.destructive,
            "executes_callable": self.executes_callable,
            "maturity": self.maturity,
            "name": self.name,
            "optional_dependency": self.optional_dependency,
            "side_effects": sorted(self.side_effects),
        }
        if include_arguments:
            result["arguments"] = [argument.to_dict() for argument in self.arguments]
        return result

    @classmethod
    def from_dict(
        cls,
        raw: Mapping[str, object],
        *,
        schema_version: str = MANIFEST_SCHEMA_VERSION,
    ) -> ExtensionHook:
        required = {
            "name",
            "description",
            "capability",
            "maturity",
            "side_effects",
            "destructive",
            "executes_callable",
            "optional_dependency",
        }
        if schema_version == MANIFEST_SCHEMA_VERSION:
            required.add("arguments")
        if set(raw) != required:
            raise _manifest_error("invalid-hook-metadata")
        effects = raw["side_effects"]
        if not isinstance(effects, Sequence) or isinstance(effects, (bytes, str)):
            raise _manifest_error("invalid-hook-side-effects")
        raw_arguments = raw.get("arguments", ())
        if not isinstance(raw_arguments, Sequence) or isinstance(raw_arguments, (bytes, str)):
            raise _manifest_error("invalid-hook-arguments")
        arguments = tuple(
            ExtensionArgument.from_dict(cast(Mapping[str, object], item))
            for item in raw_arguments
            if isinstance(item, Mapping)
        )
        if len(arguments) != len(raw_arguments):
            raise _manifest_error("invalid-hook-arguments")
        return cls(
            name=cast(str, raw["name"]),
            description=cast(str, raw["description"]),
            capability=cast(str, raw["capability"]),
            maturity=cast(Maturity, raw["maturity"]),
            side_effects=tuple(cast(Sequence[str], effects)),
            destructive=cast(bool, raw["destructive"]),
            executes_callable=cast(bool, raw["executes_callable"]),
            optional_dependency=cast(str | None, raw["optional_dependency"]),
            arguments=arguments,
        )


@dataclass(frozen=True)
class ExtensionManifest:
    """Versioned public metadata for one Flow extension namespace."""

    name: str
    namespace: str
    version: str
    description: str
    flow_compatibility: str
    hooks: tuple[ExtensionHook, ...]
    configuration_keys: tuple[ExtensionConfigKey, ...] = field(default_factory=tuple)
    schema_version: str = MANIFEST_SCHEMA_VERSION

    def to_dict(self) -> dict[str, object]:
        """Return deterministic, public-only manifest data."""

        return {
            "configuration_keys": [
                key.to_dict() for key in sorted(self.configuration_keys, key=lambda item: item.name)
            ],
            "description": self.description,
            "flow_compatibility": self.flow_compatibility,
            "hooks": [
                hook.to_dict(include_arguments=self.schema_version == MANIFEST_SCHEMA_VERSION)
                for hook in sorted(self.hooks, key=lambda item: item.name)
            ],
            "name": self.name,
            "namespace": self.namespace,
            "schema_version": self.schema_version,
            "version": self.version,
        }

    def as_dict(self) -> dict[str, object]:
        """Compatibility alias for callers migrating to ``to_dict``."""

        return self.to_dict()

    def to_json(self) -> str:
        """Return sorted JSON with exactly one trailing newline."""

        return json.dumps(self.to_dict(), indent=2, sort_keys=True) + "\n"

    @classmethod
    def from_dict(cls, raw: Mapping[str, object]) -> ExtensionManifest:
        required = {
            "schema_version",
            "name",
            "namespace",
            "version",
            "description",
            "flow_compatibility",
            "hooks",
            "configuration_keys",
        }
        if set(raw) != required:
            raise _manifest_error("invalid-manifest-schema")
        schema_version = raw["schema_version"]
        if schema_version not in SUPPORTED_MANIFEST_SCHEMA_VERSIONS:
            raise _manifest_error("unsupported-schema")
        raw_hooks = raw["hooks"]
        raw_keys = raw["configuration_keys"]
        if not isinstance(raw_hooks, Sequence) or isinstance(raw_hooks, (bytes, str)):
            raise _manifest_error("invalid-hooks")
        if not isinstance(raw_keys, Sequence) or isinstance(raw_keys, (bytes, str)):
            raise _manifest_error("invalid-configuration-keys")
        try:
            hooks = tuple(
                ExtensionHook.from_dict(
                    cast(Mapping[str, object], item),
                    schema_version=schema_version,
                )
                for item in raw_hooks
                if isinstance(item, Mapping)
            )
            keys = tuple(
                ExtensionConfigKey.from_dict(cast(Mapping[str, object], item))
                for item in raw_keys
                if isinstance(item, Mapping)
            )
        except ExtensionError:
            raise
        if len(hooks) != len(raw_hooks) or len(keys) != len(raw_keys):
            raise _manifest_error("invalid-manifest-entry")
        manifest = cls(
            schema_version=cast(str, raw["schema_version"]),
            name=cast(str, raw["name"]),
            namespace=cast(str, raw["namespace"]),
            version=cast(str, raw["version"]),
            description=cast(str, raw["description"]),
            flow_compatibility=cast(str, raw["flow_compatibility"]),
            hooks=hooks,
            configuration_keys=keys,
        )
        return validate_manifest(manifest)


def validate_manifest(
    manifest: ExtensionManifest,
    *,
    flow_version: str | None = None,
) -> ExtensionManifest:
    """Validate an extension manifest without importing extension code.

    The returned manifest is the original immutable object.  Errors deliberately
    carry a stable category instead of arbitrary manifest/configuration text.
    """

    if not isinstance(manifest, ExtensionManifest):
        raise _manifest_error("manifest-object-required")
    if manifest.schema_version not in SUPPORTED_MANIFEST_SCHEMA_VERSIONS:
        raise _manifest_error("unsupported-schema", manifest)
    if not _validate_identifier(manifest.name, qualified=True):
        raise _manifest_error("invalid-extension-name", manifest)
    if not _validate_identifier(manifest.namespace):
        raise _manifest_error("invalid-namespace", manifest)
    if not isinstance(manifest.description, str) or not manifest.description.strip():
        raise _manifest_error("missing-description", manifest)
    if _parse_version(manifest.version) is None:
        raise _manifest_error("invalid-version", manifest)
    specs = _compatibility_specs(manifest.flow_compatibility)
    if specs is None:
        raise _manifest_error("invalid-flow-compatibility", manifest)
    if flow_version is not None and not is_flow_compatible(
        flow_version, manifest.flow_compatibility
    ):
        raise ExtensionError(
            "compatibility",
            "incompatible-flow-version",
            extension=manifest.name,
            namespace=manifest.namespace,
        )
    if not manifest.hooks:
        raise _manifest_error("missing-hooks", manifest)

    hook_names: set[str] = set()
    for hook in manifest.hooks:
        if not isinstance(hook, ExtensionHook):
            raise _manifest_error("invalid-hook-entry", manifest)
        if not _validate_identifier(hook.name):
            raise _manifest_error("invalid-hook-name", manifest, hook=hook.name)
        if hook.name in NAMESPACE_RESERVED_HOOK_NAMES:
            raise _manifest_error("reserved-hook-name", manifest, hook=hook.name)
        if hook.name in hook_names:
            raise _manifest_error("duplicate-hook", manifest, hook=hook.name)
        hook_names.add(hook.name)
        if not isinstance(hook.description, str) or not hook.description.strip():
            raise _manifest_error("missing-hook-description", manifest, hook=hook.name)
        if not _validate_identifier(hook.capability, qualified=True):
            raise _manifest_error("invalid-hook-capability", manifest, hook=hook.name)
        if hook.maturity not in _MATURITY_VALUES:
            raise _manifest_error("invalid-hook-maturity", manifest, hook=hook.name)
        if not isinstance(hook.side_effects, tuple) or not hook.side_effects:
            raise _manifest_error("missing-hook-side-effects", manifest, hook=hook.name)
        effects = set(hook.side_effects)
        if any(not isinstance(effect, str) for effect in hook.side_effects):
            raise _manifest_error("invalid-hook-side-effects", manifest, hook=hook.name)
        if not effects <= SIDE_EFFECT_VOCABULARY or ("none" in effects and len(effects) > 1):
            raise _manifest_error("invalid-hook-side-effects", manifest, hook=hook.name)
        if not isinstance(hook.destructive, bool) or not isinstance(hook.executes_callable, bool):
            raise _manifest_error("incomplete-hook-metadata", manifest, hook=hook.name)
        if hook.optional_dependency is not None and (
            not isinstance(hook.optional_dependency, str) or not hook.optional_dependency.strip()
        ):
            raise _manifest_error("invalid-optional-dependency", manifest, hook=hook.name)
        if not isinstance(hook.arguments, tuple):
            raise _manifest_error("invalid-hook-arguments", manifest, hook=hook.name)
        if manifest.schema_version == LEGACY_MANIFEST_SCHEMA_VERSION:
            if hook.arguments:
                raise _manifest_error(
                    "schema-incompatible-argument-metadata", manifest, hook=hook.name
                )
            continue
        argument_names: set[str] = set()
        argument_positions: set[int] = set()
        optional_seen = False
        for index, argument in enumerate(hook.arguments):
            if not isinstance(argument, ExtensionArgument):
                raise _manifest_error("invalid-argument-entry", manifest, hook=hook.name)
            if not _validate_identifier(argument.name):
                raise _manifest_error("invalid-argument-name", manifest, hook=hook.name)
            if argument.name in argument_names:
                raise _manifest_error("duplicate-argument-name", manifest, hook=hook.name)
            argument_names.add(argument.name)
            if (
                not isinstance(argument.position, int)
                or isinstance(argument.position, bool)
                or argument.position < 0
            ):
                raise _manifest_error("invalid-argument-position", manifest, hook=hook.name)
            if argument.position in argument_positions:
                raise _manifest_error("duplicate-argument-position", manifest, hook=hook.name)
            argument_positions.add(argument.position)
            if argument.position != index:
                raise _manifest_error("nondeterministic-argument-order", manifest, hook=hook.name)
            if (
                not isinstance(argument.description, str)
                or not argument.description.strip()
                or argument.description != argument.description.strip()
                or len(argument.description) > MAX_ARGUMENT_DESCRIPTION_LENGTH
                or any(ord(character) < 32 for character in argument.description)
            ):
                raise _manifest_error("invalid-argument-description", manifest, hook=hook.name)
            if not isinstance(argument.required, bool) or not isinstance(argument.sensitive, bool):
                raise _manifest_error("invalid-argument-flags", manifest, hook=hook.name)
            if optional_seen and argument.required:
                raise _manifest_error(
                    "contradictory-argument-required-status", manifest, hook=hook.name
                )
            optional_seen = optional_seen or not argument.required
            if (
                not isinstance(argument.roles, tuple)
                or not argument.roles
                or any(not isinstance(role, str) for role in argument.roles)
                or not set(argument.roles) <= ARGUMENT_ROLE_VOCABULARY
                or tuple(sorted(set(argument.roles))) != argument.roles
                or ("opaque" in argument.roles and len(argument.roles) != 1)
            ):
                raise _manifest_error("invalid-argument-roles", manifest, hook=hook.name)
            for role in argument.roles:
                required_effects = _ARGUMENT_ROLE_SIDE_EFFECT_REQUIREMENTS[role]
                if required_effects and required_effects.isdisjoint(effects):
                    raise _manifest_error(
                        "argument-role-side-effect-mismatch", manifest, hook=hook.name
                    )
                if role == "filesystem-delete-path" and not hook.destructive:
                    raise _manifest_error(
                        "argument-role-side-effect-mismatch", manifest, hook=hook.name
                    )

    configuration_names: set[str] = set()
    for key in manifest.configuration_keys:
        if not isinstance(key, ExtensionConfigKey):
            raise _manifest_error("invalid-configuration-entry", manifest)
        if not _validate_identifier(key.name):
            raise _manifest_error("invalid-configuration-key", manifest)
        if key.name in configuration_names:
            raise _manifest_error("duplicate-configuration-key", manifest)
        configuration_names.add(key.name)
        if not isinstance(key.description, str) or not key.description.strip():
            raise _manifest_error("missing-configuration-description", manifest)
        if not isinstance(key.secret, bool) or not isinstance(key.required, bool):
            raise _manifest_error("invalid-configuration-key", manifest)
        if key.secret and key.default is not _MISSING:
            raise _manifest_error("secret-default", manifest)
        if key.required and key.default is not _MISSING:
            raise _manifest_error("conflicting-configuration-key", manifest)
        if key.default is not _MISSING and not _json_value(key.default):
            raise _manifest_error("invalid-configuration-default", manifest)
    return manifest


def extension_operation_metadata(
    manifest: ExtensionManifest,
    hook: ExtensionHook,
) -> dict[str, object]:
    """Project one validated hook into immutable static-analysis metadata."""

    validate_manifest(manifest)
    if hook not in manifest.hooks:
        raise _manifest_error("hook-not-in-manifest", manifest, hook=hook.name)
    argument_names = [
        argument.name + ("" if argument.required else "?") for argument in hook.arguments
    ]
    signature_arguments = (
        ", ".join(argument_names) if manifest.schema_version == MANIFEST_SCHEMA_VERSION else "..."
    )
    return {
        "argument_schema_version": manifest.schema_version,
        "arguments": hook.arguments,
        "capability": hook.capability,
        "description": hook.description,
        "destructive": hook.destructive,
        "executes_callable": hook.executes_callable,
        "maturity": hook.maturity,
        "optional_dependency": hook.optional_dependency,
        "side_effects": hook.side_effects,
        "signature": f"{manifest.namespace}.{hook.name}({signature_arguments})",
    }


__all__ = [
    "ARGUMENT_ROLE_VOCABULARY",
    "EXTENSION_STAGES",
    "LEGACY_MANIFEST_SCHEMA_VERSION",
    "MANIFEST_SCHEMA_VERSION",
    "MAX_ARGUMENT_DESCRIPTION_LENGTH",
    "NAMESPACE_RESERVED_HOOK_NAMES",
    "SIDE_EFFECT_VOCABULARY",
    "SUPPORTED_MANIFEST_SCHEMA_VERSIONS",
    "ArgumentRole",
    "ExtensionArgument",
    "ExtensionConfigKey",
    "ExtensionError",
    "ExtensionHook",
    "ExtensionManifest",
    "ExtensionStage",
    "Maturity",
    "extension_operation_metadata",
    "is_flow_compatible",
    "validate_manifest",
]
