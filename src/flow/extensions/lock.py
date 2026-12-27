"""Data-only extension selection and lockfile support for Extension SDK v1."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final, Literal, cast

from ..atomic import AtomicWriteError, atomic_write_bytes
from .contracts import (
    LEGACY_MANIFEST_SCHEMA_VERSION,
    MANIFEST_SCHEMA_VERSION,
    ExtensionError,
    ExtensionManifest,
    is_flow_compatible,
    validate_manifest,
)

LEGACY_LOCK_SCHEMA_VERSION: Final = "1.0"
LOCK_SCHEMA_VERSION: Final = "2.0"
SUPPORTED_LOCK_SCHEMA_VERSIONS: Final[frozenset[str]] = frozenset(
    {LEGACY_LOCK_SCHEMA_VERSION, LOCK_SCHEMA_VERSION}
)
DEFAULT_LOCK_FILENAME: Final = "flow.extensions.lock.json"
ENTRY_POINT_PREFIX: Final = "entrypoint="
_MODULE_RE: Final = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$")
_ENTRY_POINT_RE: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
SourceKind = Literal["module", "entry_point"]


@dataclass(frozen=True, order=True)
class ExtensionSource:
    """A public identity for one explicitly selected extension source."""

    kind: SourceKind
    value: str

    @classmethod
    def parse(cls, selector: str, *, allow_entry_point: bool = True) -> ExtensionSource:
        """Parse a public selector without importing extension code."""

        if not isinstance(selector, str) or not selector.strip():
            raise ExtensionError("discovery", "invalid-selector")
        normalized = selector.strip()
        if normalized.startswith(ENTRY_POINT_PREFIX):
            value = normalized.removeprefix(ENTRY_POINT_PREFIX)
            if not allow_entry_point or _ENTRY_POINT_RE.fullmatch(value) is None:
                raise ExtensionError("discovery", "invalid-selector")
            return cls("entry_point", value)
        if "=" in normalized or _MODULE_RE.fullmatch(normalized) is None:
            raise ExtensionError("discovery", "invalid-selector")
        return cls("module", normalized)

    @classmethod
    def from_dict(cls, raw: Mapping[str, object]) -> ExtensionSource:
        if set(raw) != {"kind", "value"}:
            raise ExtensionError("lock", "malformed-source")
        kind = raw["kind"]
        value = raw["value"]
        if kind == "module" and isinstance(value, str):
            return cls.parse(value)
        if kind == "entry_point" and isinstance(value, str):
            return cls.parse(ENTRY_POINT_PREFIX + value)
        raise ExtensionError("lock", "malformed-source")

    def to_dict(self) -> dict[str, str]:
        return {"kind": self.kind, "value": self.value}

    @property
    def selector(self) -> str:
        """Return the canonical selector form used by CLI/configuration code."""

        return self.value if self.kind == "module" else ENTRY_POINT_PREFIX + self.value


@dataclass(frozen=True)
class ExtensionSelection:
    """A deterministic collection of explicit extension sources."""

    sources: tuple[ExtensionSource, ...] = field(default_factory=tuple)

    @classmethod
    def parse(
        cls,
        selectors: Iterable[str] = (),
        *,
        include_environment: bool = False,
        environ: Mapping[str, str] | None = None,
    ) -> ExtensionSelection:
        """Build an explicit selection, optionally adding developer env paths."""

        sources = [ExtensionSource.parse(selector) for selector in selectors]
        if include_environment:
            environment = os.environ if environ is None else environ
            raw_paths = environment.get("FLOW_EXTENSION_PATH", "")
            for module_name in raw_paths.split(os.pathsep):
                if module_name:
                    sources.append(ExtensionSource.parse(module_name, allow_entry_point=False))
        return cls(tuple(sorted(set(sources))))

    @classmethod
    def from_sources(cls, sources: Iterable[ExtensionSource]) -> ExtensionSelection:
        return cls(tuple(sorted(set(sources))))

    def to_dict(self) -> dict[str, object]:
        return {"sources": [source.to_dict() for source in self.sources]}

    def selectors(self) -> tuple[str, ...]:
        return tuple(source.selector for source in self.sources)


@dataclass(frozen=True)
class LockedExtension:
    """One validated manifest paired with its public source identity."""

    source: ExtensionSource
    manifest: ExtensionManifest

    def to_dict(self) -> dict[str, object]:
        return {"manifest": self.manifest.to_dict(), "source": self.source.to_dict()}

    @classmethod
    def from_dict(cls, raw: Mapping[str, object]) -> LockedExtension:
        if set(raw) != {"source", "manifest"}:
            raise ExtensionError("lock", "malformed-entry")
        raw_source = raw["source"]
        raw_manifest = raw["manifest"]
        if not isinstance(raw_source, Mapping) or not isinstance(raw_manifest, Mapping):
            raise ExtensionError("lock", "malformed-entry")
        return cls(
            source=ExtensionSource.from_dict(cast(Mapping[str, object], raw_source)),
            manifest=ExtensionManifest.from_dict(cast(Mapping[str, object], raw_manifest)),
        )


@dataclass(frozen=True)
class ExtensionLock:
    """Deterministic public metadata used by non-importing static tooling."""

    flow_version: str
    extensions: tuple[LockedExtension, ...]
    schema_version: str = LOCK_SCHEMA_VERSION

    def to_dict(self) -> dict[str, object]:
        return {
            "extensions": [
                entry.to_dict()
                for entry in sorted(
                    self.extensions,
                    key=lambda item: (
                        item.manifest.name,
                        item.manifest.namespace,
                        item.source.kind,
                        item.source.value,
                    ),
                )
            ],
            "flow_version": self.flow_version,
            "schema_version": self.schema_version,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True) + "\n"

    @classmethod
    def from_dict(cls, raw: Mapping[str, object]) -> ExtensionLock:
        if set(raw) != {"schema_version", "flow_version", "extensions"}:
            raise ExtensionError("lock", "malformed-lock")
        raw_entries = raw["extensions"]
        if not isinstance(raw_entries, Sequence) or isinstance(raw_entries, (bytes, str)):
            raise ExtensionError("lock", "malformed-lock")
        try:
            entries = tuple(
                LockedExtension.from_dict(cast(Mapping[str, object], item))
                for item in raw_entries
                if isinstance(item, Mapping)
            )
        except ExtensionError:
            raise
        if len(entries) != len(raw_entries):
            raise ExtensionError("lock", "malformed-lock")
        lock = cls(
            schema_version=cast(str, raw["schema_version"]),
            flow_version=cast(str, raw["flow_version"]),
            extensions=entries,
        )
        return validate_lock(lock)


def _validate_flow_version(version: str) -> bool:
    return is_flow_compatible(version, f"=={version}")


def _validate_source(source: object) -> ExtensionSource:
    """Return a canonical source or reject a bypassed dataclass constructor."""

    if not isinstance(source, ExtensionSource):
        raise ExtensionError("lock", "malformed-source")
    try:
        canonical = ExtensionSource.parse(source.selector)
    except (ExtensionError, TypeError, ValueError):
        raise ExtensionError("lock", "malformed-source") from None
    if canonical != source:
        raise ExtensionError("lock", "malformed-source")
    return source


def validate_lock(
    lock: ExtensionLock,
    *,
    flow_version: str | None = None,
    selection: ExtensionSelection | None = None,
) -> ExtensionLock:
    """Validate lock structure, compatibility, and optional selected identities."""

    if not isinstance(lock, ExtensionLock):
        raise ExtensionError("lock", "lock-object-required")
    if lock.schema_version not in SUPPORTED_LOCK_SCHEMA_VERSIONS:
        raise ExtensionError("lock", "unsupported-lock-schema")
    if not _validate_flow_version(lock.flow_version):
        raise ExtensionError("lock", "invalid-lock-flow-version")
    if flow_version is not None and lock.flow_version != flow_version:
        raise ExtensionError("lock", "stale-lock-flow-version")

    sources: set[ExtensionSource] = set()
    names: set[str] = set()
    namespaces: set[str] = set()
    for entry in lock.extensions:
        if not isinstance(entry, LockedExtension):
            raise ExtensionError("lock", "malformed-entry")
        source = _validate_source(entry.source)
        if source in sources:
            raise ExtensionError("lock", "duplicate-source")
        sources.add(source)
        validate_manifest(entry.manifest, flow_version=lock.flow_version)
        expected_manifest_schema = (
            LEGACY_MANIFEST_SCHEMA_VERSION
            if lock.schema_version == LEGACY_LOCK_SCHEMA_VERSION
            else MANIFEST_SCHEMA_VERSION
        )
        if entry.manifest.schema_version != expected_manifest_schema:
            raise ExtensionError(
                "lock",
                "schema-incompatible-manifest",
                extension=entry.manifest.name,
                namespace=entry.manifest.namespace,
            )
        # SDK v1 publishes only namespaces as top-level Flow bindings. Local
        # hook names are deliberately scoped to their manifest namespace, so
        # ``alpha.query`` and ``beta.query`` may coexist freely.
        if entry.manifest.name in names or entry.manifest.namespace in namespaces:
            raise ExtensionError(
                "lock",
                "conflicting-manifest",
                extension=entry.manifest.name,
                namespace=entry.manifest.namespace,
            )
        names.add(entry.manifest.name)
        namespaces.add(entry.manifest.namespace)

    if selection is not None and set(selection.sources) != sources:
        raise ExtensionError("lock", "stale-lock")
    return lock


def create_extension_lock(
    entries: Iterable[tuple[ExtensionSource, ExtensionManifest]],
    *,
    flow_version: str,
) -> ExtensionLock:
    """Create a validated, data-only lock from imported manifest evidence."""

    lock = ExtensionLock(
        flow_version=flow_version,
        extensions=tuple(
            LockedExtension(source=source, manifest=manifest) for source, manifest in entries
        ),
    )
    return validate_lock(lock, flow_version=flow_version)


def load_extension_lock(
    path: str | os.PathLike[str] = DEFAULT_LOCK_FILENAME,
    *,
    flow_version: str | None = None,
    selection: ExtensionSelection | None = None,
) -> ExtensionLock:
    """Load and validate a data-only lock without importing extension modules."""

    lock_path = Path(path)
    try:
        payload = json.loads(lock_path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ExtensionError("lock", "missing-lock", exception_type=type(exc).__name__) from None
    except (OSError, TypeError, ValueError) as exc:
        raise ExtensionError("lock", "malformed-lock", exception_type=type(exc).__name__) from None
    if not isinstance(payload, Mapping):
        raise ExtensionError("lock", "malformed-lock")
    try:
        lock = ExtensionLock.from_dict(cast(Mapping[str, object], payload))
        return validate_lock(lock, flow_version=flow_version, selection=selection)
    except ExtensionError:
        raise
    except (TypeError, ValueError) as exc:
        raise ExtensionError("lock", "malformed-lock", exception_type=type(exc).__name__) from None


def write_extension_lock(
    lock: ExtensionLock,
    path: str | os.PathLike[str] = DEFAULT_LOCK_FILENAME,
    *,
    flow_version: str | None = None,
) -> Path:
    """Write validated public metadata as sorted JSON with one trailing newline."""

    validate_lock(lock, flow_version=flow_version)
    lock_path = Path(path)
    try:
        atomic_write_bytes(lock_path, lock.to_json().encode("utf-8"), mode=0o600)
    except (AtomicWriteError, OSError) as exc:
        raise ExtensionError(
            "lock",
            "lock-write-failed",
            exception_type=type(exc).__name__,
        ) from None
    return lock_path


def selection_from_environment(
    environ: Mapping[str, str] | None = None,
) -> ExtensionSelection:
    """Explicitly parse development module paths using the platform separator."""

    return ExtensionSelection.parse(include_environment=True, environ=environ)


__all__ = [
    "DEFAULT_LOCK_FILENAME",
    "ENTRY_POINT_PREFIX",
    "LEGACY_LOCK_SCHEMA_VERSION",
    "LOCK_SCHEMA_VERSION",
    "SUPPORTED_LOCK_SCHEMA_VERSIONS",
    "ExtensionLock",
    "ExtensionSelection",
    "ExtensionSource",
    "LockedExtension",
    "SourceKind",
    "create_extension_lock",
    "load_extension_lock",
    "selection_from_environment",
    "validate_lock",
    "write_extension_lock",
]
