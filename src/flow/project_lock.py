"""Deterministic, data-only Project Lock schema 1.0 support.

This module intentionally knows nothing about ``ProjectManifest``.  A caller
supplies already-validated public paths and exact file bytes, which keeps lock
creation safe for static commands: no extension import, secret resolution, or
workflow execution is needed to create or check a lock.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal, cast

from .atomic import AtomicWriteError, atomic_write_bytes, canonical_json_bytes
from .portability import PortabilityError, path_identity

PROJECT_LOCK_SCHEMA_VERSION: Final = "1.0"
DEFAULT_PROJECT_LOCK_FILENAME: Final = "flow.project.lock.json"
_SHA256_RE: Final = re.compile(r"^[0-9a-f]{64}$")
_FLOW_VERSION_RE: Final = re.compile(
    r"^(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){0,2}(?:(?:a|b|rc)[0-9]+)?$"
)
_PROJECT_VERSION_RE: Final = re.compile(
    r"^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
    r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)
_PROJECT_NAME_RE: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_ENTRY_NAME_RE: Final = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*$")
_DIGEST_CHUNK_SIZE: Final = 1024 * 1024

LockStatus = Literal["fresh", "stale", "missing", "malformed"]


class ProjectLockError(RuntimeError):
    """A bounded, public error from Project Lock parsing or persistence."""

    def __init__(self, category: str, *, exception_type: str | None = None) -> None:
        self.category = category
        self.exception_type = exception_type
        details = [f"category={category}"]
        if exception_type is not None:
            details.append(f"exception_type={exception_type}")
        super().__init__("Project lock error (" + ", ".join(details) + ")")

    def to_dict(self) -> dict[str, str | None]:
        """Return public diagnostics without filesystem paths or raw failures."""

        return {"category": self.category, "exception_type": self.exception_type}


class _CanonicalModel:
    """Shared ``to_json`` implementation for immutable public records."""

    def to_dict(self) -> dict[str, object]:
        raise NotImplementedError

    def to_json_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    def to_json(self) -> str:
        return self.to_json_bytes().decode("utf-8")


def _require_public_path(value: object, *, category: str) -> str:
    """Validate the canonical forward-slash path identity stored in a lock."""

    if not isinstance(value, str) or not value or value != value.strip():
        raise ProjectLockError(category)
    try:
        return path_identity(value, role="artifact")
    except PortabilityError:
        raise ProjectLockError(category) from None


def _require_digest(value: object, *, category: str) -> str:
    if not isinstance(value, str) or _SHA256_RE.fullmatch(value) is None:
        raise ProjectLockError(category)
    return value


def _require_size(value: object, *, category: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ProjectLockError(category)
    return value


def _require_flow_version(value: object, *, category: str) -> str:
    if not isinstance(value, str) or _FLOW_VERSION_RE.fullmatch(value) is None:
        raise ProjectLockError(category)
    return value


def _require_project_version(value: object, *, category: str) -> str:
    if not isinstance(value, str) or _PROJECT_VERSION_RE.fullmatch(value) is None:
        raise ProjectLockError(category)
    return value


def _require_project_name(value: object) -> str:
    if not isinstance(value, str) or _PROJECT_NAME_RE.fullmatch(value) is None:
        raise ProjectLockError("invalid-project-name")
    return value


def _require_entry_name(value: object) -> str:
    if not isinstance(value, str) or _ENTRY_NAME_RE.fullmatch(value) is None:
        raise ProjectLockError("invalid-entry-name")
    return value


@dataclass(frozen=True)
class ProjectIdentity(_CanonicalModel):
    """The public identity of the canonical project described by a lock."""

    name: str
    version: str | None = None

    def to_dict(self) -> dict[str, object]:
        result: dict[str, object] = {"name": self.name}
        if self.version is not None:
            result["version"] = self.version
        return result

    @classmethod
    def from_dict(cls, raw: Mapping[str, object]) -> ProjectIdentity:
        if set(raw) - {"name", "version"} or "name" not in raw:
            raise ProjectLockError("malformed-project")
        name = raw["name"]
        version = raw.get("version")
        if not isinstance(name, str) or (version is not None and not isinstance(version, str)):
            raise ProjectLockError("malformed-project")
        identity = cls(name=name, version=version)
        _validate_project_identity(identity)
        return identity


@dataclass(frozen=True)
class FileDigest(_CanonicalModel):
    """A normalized public file identity with its exact-byte SHA-256 evidence."""

    path: str
    sha256: str
    size: int

    def to_dict(self) -> dict[str, object]:
        return {"path": self.path, "sha256": self.sha256, "size": self.size}

    @classmethod
    def from_dict(cls, raw: Mapping[str, object]) -> FileDigest:
        if set(raw) != {"path", "sha256", "size"}:
            raise ProjectLockError("malformed-file-digest")
        path = raw["path"]
        digest = raw["sha256"]
        size = _require_size(raw["size"], category="invalid-file-size")
        if not isinstance(path, str) or not isinstance(digest, str):
            raise ProjectLockError("malformed-file-digest")
        result = cls(path=path, sha256=digest, size=size)
        _validate_file_digest(result)
        return result

    @classmethod
    def from_bytes(cls, path: str, data: bytes) -> FileDigest:
        return digest_bytes(path, data)

    @classmethod
    def from_file(
        cls,
        source_path: str | os.PathLike[str],
        *,
        identity_path: str,
    ) -> FileDigest:
        return digest_file(source_path, identity_path=identity_path)


@dataclass(frozen=True)
class EntryDigest(_CanonicalModel):
    """One named project entry and the digest of its exact source bytes."""

    name: str
    path: str
    sha256: str
    size: int

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "path": self.path,
            "sha256": self.sha256,
            "size": self.size,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, object]) -> EntryDigest:
        if set(raw) != {"name", "path", "sha256", "size"}:
            raise ProjectLockError("malformed-entry")
        name = raw["name"]
        path = raw["path"]
        digest = raw["sha256"]
        size = _require_size(raw["size"], category="invalid-entry-size")
        if not isinstance(name, str) or not isinstance(path, str) or not isinstance(digest, str):
            raise ProjectLockError("malformed-entry")
        result = cls(name=name, path=path, sha256=digest, size=size)
        _validate_entry_digest(result)
        return result


@dataclass(frozen=True)
class ExtensionLockDigest(_CanonicalModel):
    """Public evidence for an optional extension metadata lock."""

    lock_path: str
    sha256: str
    sources: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {
            "lock_path": self.lock_path,
            "sha256": self.sha256,
            "sources": sorted(set(self.sources)),
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, object]) -> ExtensionLockDigest:
        if set(raw) != {"lock_path", "sha256", "sources"}:
            raise ProjectLockError("malformed-extensions")
        lock_path = raw["lock_path"]
        digest = raw["sha256"]
        sources = raw["sources"]
        if (
            not isinstance(lock_path, str)
            or not isinstance(digest, str)
            or not isinstance(sources, Sequence)
            or isinstance(sources, (bytes, str))
            or any(not isinstance(source, str) for source in sources)
        ):
            raise ProjectLockError("malformed-extensions")
        result = cls(lock_path=lock_path, sha256=digest, sources=tuple(sources))
        _validate_extension_lock_digest(result)
        return result


@dataclass(frozen=True)
class PolicyDigest(_CanonicalModel):
    """Public evidence for an optional execution-policy document."""

    path: str
    sha256: str

    def to_dict(self) -> dict[str, object]:
        return {"path": self.path, "sha256": self.sha256}

    @classmethod
    def from_dict(cls, raw: Mapping[str, object]) -> PolicyDigest:
        if set(raw) != {"path", "sha256"}:
            raise ProjectLockError("malformed-policy")
        path = raw["path"]
        digest = raw["sha256"]
        if not isinstance(path, str) or not isinstance(digest, str):
            raise ProjectLockError("malformed-policy")
        result = cls(path=path, sha256=digest)
        _validate_policy_digest(result)
        return result


@dataclass(frozen=True)
class ProfileArtifactDigest(_CanonicalModel):
    """Public lock evidence for one declared named profile.

    Project locks cover every declared profile, rather than being rewritten for
    whichever profile happened to be selected by ``flow project lock``.  This
    keeps a single lock fresh for the base configuration and all deterministic
    profile overlays.
    """

    name: str
    extensions: ExtensionLockDigest | None = None
    policy: PolicyDigest | None = None

    def to_dict(self) -> dict[str, object]:
        result: dict[str, object] = {"name": self.name}
        if self.extensions is not None:
            result["extensions"] = self.extensions.to_dict()
        if self.policy is not None:
            result["policy"] = self.policy.to_dict()
        return result

    @classmethod
    def from_dict(cls, raw: Mapping[str, object]) -> ProfileArtifactDigest:
        if set(raw) - {"name", "extensions", "policy"} or "name" not in raw:
            raise ProjectLockError("malformed-profile-artifacts")
        name = raw["name"]
        if not isinstance(name, str):
            raise ProjectLockError("malformed-profile-artifacts")

        extensions: ExtensionLockDigest | None = None
        if "extensions" in raw:
            raw_extensions = raw["extensions"]
            if not isinstance(raw_extensions, Mapping):
                raise ProjectLockError("malformed-profile-artifacts")
            extensions = ExtensionLockDigest.from_dict(raw_extensions)

        policy: PolicyDigest | None = None
        if "policy" in raw:
            raw_policy = raw["policy"]
            if not isinstance(raw_policy, Mapping):
                raise ProjectLockError("malformed-profile-artifacts")
            policy = PolicyDigest.from_dict(raw_policy)

        result = cls(name=name, extensions=extensions, policy=policy)
        _validate_profile_artifact_digest(result)
        return result


@dataclass(frozen=True)
class ProjectLock(_CanonicalModel):
    """Schema-1.0 reproducibility evidence for one canonical Flow project."""

    flow_version: str
    project: ProjectIdentity
    manifest: FileDigest
    entries: tuple[EntryDigest, ...]
    extensions: ExtensionLockDigest | None = None
    policy: PolicyDigest | None = None
    profiles: tuple[ProfileArtifactDigest, ...] = ()
    schema_version: str = PROJECT_LOCK_SCHEMA_VERSION

    def to_dict(self) -> dict[str, object]:
        result: dict[str, object] = {
            "entries": [
                entry.to_dict() for entry in sorted(self.entries, key=lambda item: item.name)
            ],
            "flow_version": self.flow_version,
            "manifest": self.manifest.to_dict(),
            "project": self.project.to_dict(),
            "schema_version": self.schema_version,
        }
        if self.extensions is not None:
            result["extensions"] = self.extensions.to_dict()
        if self.policy is not None:
            result["policy"] = self.policy.to_dict()
        if self.profiles:
            result["profiles"] = [
                profile.to_dict() for profile in sorted(self.profiles, key=lambda item: item.name)
            ]
        return result

    @classmethod
    def from_dict(cls, raw: Mapping[str, object]) -> ProjectLock:
        required = {"schema_version", "flow_version", "project", "manifest", "entries"}
        allowed = required | {"extensions", "policy", "profiles"}
        if set(raw) - allowed or not required <= set(raw):
            raise ProjectLockError("malformed-lock")

        schema_version = raw["schema_version"]
        flow_version = raw["flow_version"]
        raw_project = raw["project"]
        raw_manifest = raw["manifest"]
        raw_entries = raw["entries"]
        if (
            not isinstance(schema_version, str)
            or not isinstance(flow_version, str)
            or not isinstance(raw_project, Mapping)
            or not isinstance(raw_manifest, Mapping)
            or not isinstance(raw_entries, Sequence)
            or isinstance(raw_entries, (bytes, str))
        ):
            raise ProjectLockError("malformed-lock")

        try:
            entries = tuple(
                EntryDigest.from_dict(item) for item in raw_entries if isinstance(item, Mapping)
            )
            project = ProjectIdentity.from_dict(raw_project)
            manifest = FileDigest.from_dict(raw_manifest)
        except ProjectLockError:
            raise
        if len(entries) != len(raw_entries):
            raise ProjectLockError("malformed-entry")

        extensions: ExtensionLockDigest | None = None
        if "extensions" in raw:
            raw_extensions = raw["extensions"]
            if not isinstance(raw_extensions, Mapping):
                raise ProjectLockError("malformed-extensions")
            extensions = ExtensionLockDigest.from_dict(raw_extensions)

        policy: PolicyDigest | None = None
        if "policy" in raw:
            raw_policy = raw["policy"]
            if not isinstance(raw_policy, Mapping):
                raise ProjectLockError("malformed-policy")
            policy = PolicyDigest.from_dict(raw_policy)

        profiles: tuple[ProfileArtifactDigest, ...] = ()
        if "profiles" in raw:
            raw_profiles = raw["profiles"]
            if isinstance(raw_profiles, (bytes, str)) or not isinstance(raw_profiles, Sequence):
                raise ProjectLockError("malformed-profile-artifacts")
            profiles = tuple(
                ProfileArtifactDigest.from_dict(item)
                for item in raw_profiles
                if isinstance(item, Mapping)
            )
            if len(profiles) != len(raw_profiles):
                raise ProjectLockError("malformed-profile-artifacts")

        lock = cls(
            schema_version=schema_version,
            flow_version=flow_version,
            project=project,
            manifest=manifest,
            entries=entries,
            extensions=extensions,
            policy=policy,
            profiles=profiles,
        )
        return validate_project_lock(lock)


@dataclass(frozen=True)
class ProjectLockCheck(_CanonicalModel):
    """A deterministic non-executing lock freshness result."""

    status: LockStatus
    reasons: tuple[str, ...] = ()

    @property
    def is_fresh(self) -> bool:
        """Whether the checked lock exists, is valid, and matches expected evidence."""

        return self.status == "fresh"

    def to_dict(self) -> dict[str, object]:
        return {"reasons": sorted(set(self.reasons)), "status": self.status}

    @classmethod
    def from_dict(cls, raw: Mapping[str, object]) -> ProjectLockCheck:
        if set(raw) != {"status", "reasons"}:
            raise ProjectLockError("malformed-lock-check")
        status = raw["status"]
        reasons = raw["reasons"]
        if (
            not isinstance(status, str)
            or status not in {"fresh", "stale", "missing", "malformed"}
            or not isinstance(reasons, Sequence)
            or isinstance(reasons, (bytes, str))
            or any(not isinstance(reason, str) for reason in reasons)
        ):
            raise ProjectLockError("malformed-lock-check")
        result = cls(status=cast(LockStatus, status), reasons=tuple(reasons))
        _validate_lock_check(result)
        return result


def _validate_project_identity(identity: object) -> ProjectIdentity:
    if not isinstance(identity, ProjectIdentity):
        raise ProjectLockError("malformed-project")
    _require_project_name(identity.name)
    if identity.version is not None:
        _require_project_version(identity.version, category="invalid-project-version")
    return identity


def _validate_file_digest(value: object) -> FileDigest:
    if not isinstance(value, FileDigest):
        raise ProjectLockError("malformed-file-digest")
    _require_public_path(value.path, category="invalid-file-path")
    _require_digest(value.sha256, category="invalid-file-digest")
    _require_size(value.size, category="invalid-file-size")
    return value


def _validate_entry_digest(value: object) -> EntryDigest:
    if not isinstance(value, EntryDigest):
        raise ProjectLockError("malformed-entry")
    _require_entry_name(value.name)
    _require_public_path(value.path, category="invalid-entry-path")
    _require_digest(value.sha256, category="invalid-entry-digest")
    _require_size(value.size, category="invalid-entry-size")
    return value


def _validate_extension_lock_digest(value: object) -> ExtensionLockDigest:
    if not isinstance(value, ExtensionLockDigest):
        raise ProjectLockError("malformed-extensions")
    _require_public_path(value.lock_path, category="invalid-extension-lock-path")
    _require_digest(value.sha256, category="invalid-extension-lock-digest")
    if not isinstance(value.sources, tuple) or any(
        not isinstance(source, str) or not source.strip() for source in value.sources
    ):
        raise ProjectLockError("invalid-extension-sources")
    if len(set(value.sources)) != len(value.sources):
        raise ProjectLockError("duplicate-extension-source")
    return value


def _validate_policy_digest(value: object) -> PolicyDigest:
    if not isinstance(value, PolicyDigest):
        raise ProjectLockError("malformed-policy")
    _require_public_path(value.path, category="invalid-policy-path")
    _require_digest(value.sha256, category="invalid-policy-digest")
    return value


def _validate_profile_artifact_digest(value: object) -> ProfileArtifactDigest:
    if not isinstance(value, ProfileArtifactDigest):
        raise ProjectLockError("malformed-profile-artifacts")
    _require_entry_name(value.name)
    if value.extensions is not None:
        _validate_extension_lock_digest(value.extensions)
    if value.policy is not None:
        _validate_policy_digest(value.policy)
    return value


def _validate_lock_check(value: object) -> ProjectLockCheck:
    if not isinstance(value, ProjectLockCheck):
        raise ProjectLockError("malformed-lock-check")
    if value.status not in {"fresh", "stale", "missing", "malformed"}:
        raise ProjectLockError("malformed-lock-check")
    if not isinstance(value.reasons, tuple) or any(
        not isinstance(reason, str) or not reason for reason in value.reasons
    ):
        raise ProjectLockError("malformed-lock-check")
    if value.status == "fresh" and value.reasons:
        raise ProjectLockError("malformed-lock-check")
    return value


def validate_project_lock(  # noqa: PLR0912
    lock: ProjectLock,
    *,
    flow_version: str | None = None,
) -> ProjectLock:
    """Validate schema-1.0 lock data without touching project files or code."""

    if not isinstance(lock, ProjectLock):
        raise ProjectLockError("lock-object-required")
    if lock.schema_version != PROJECT_LOCK_SCHEMA_VERSION:
        raise ProjectLockError("unsupported-lock-schema")
    _require_flow_version(lock.flow_version, category="invalid-lock-flow-version")
    if flow_version is not None:
        _require_flow_version(flow_version, category="invalid-expected-flow-version")
        if lock.flow_version != flow_version:
            raise ProjectLockError("stale-lock-flow-version")
    _validate_project_identity(lock.project)
    _validate_file_digest(lock.manifest)
    if lock.manifest.path != "flow.toml":
        raise ProjectLockError("invalid-manifest-path")
    if not isinstance(lock.entries, tuple) or not lock.entries:
        raise ProjectLockError("missing-entries")

    names: set[str] = set()
    paths: set[str] = set()
    for entry in lock.entries:
        _validate_entry_digest(entry)
        if entry.name in names:
            raise ProjectLockError("duplicate-entry-name")
        normalized_path = entry.path.casefold()
        if normalized_path in paths:
            raise ProjectLockError("duplicate-entry-path")
        names.add(entry.name)
        paths.add(normalized_path)

    if lock.extensions is not None:
        _validate_extension_lock_digest(lock.extensions)
    if lock.policy is not None:
        _validate_policy_digest(lock.policy)
    if not isinstance(lock.profiles, tuple):
        raise ProjectLockError("malformed-profile-artifacts")
    profile_names: set[str] = set()
    for profile in lock.profiles:
        _validate_profile_artifact_digest(profile)
        if profile.name in profile_names:
            raise ProjectLockError("duplicate-profile-artifacts")
        profile_names.add(profile.name)
    return lock


def sha256_bytes(data: bytes) -> str:
    """Return the SHA-256 digest for exact byte content."""

    if not isinstance(data, bytes):
        raise ProjectLockError("invalid-digest-input")
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | os.PathLike[str]) -> str:
    """Hash a file's exact bytes without decoding or normalizing its content."""

    hasher = hashlib.sha256()
    try:
        with Path(path).open("rb") as source:
            while chunk := source.read(_DIGEST_CHUNK_SIZE):
                hasher.update(chunk)
    except (OSError, TypeError, ValueError) as exc:
        raise ProjectLockError("file-digest-failed", exception_type=type(exc).__name__) from None
    return hasher.hexdigest()


def digest_bytes(path: str, data: bytes) -> FileDigest:
    """Create validated public file evidence from a canonical path and bytes."""

    _require_public_path(path, category="invalid-file-path")
    if not isinstance(data, bytes):
        raise ProjectLockError("invalid-digest-input")
    return FileDigest(path=path, sha256=sha256_bytes(data), size=len(data))


def digest_file(
    source_path: str | os.PathLike[str],
    *,
    identity_path: str,
) -> FileDigest:
    """Read exact file bytes once and return normalized public digest evidence."""

    _require_public_path(identity_path, category="invalid-file-path")
    hasher = hashlib.sha256()
    size = 0
    try:
        with Path(source_path).open("rb") as source:
            while chunk := source.read(_DIGEST_CHUNK_SIZE):
                hasher.update(chunk)
                size += len(chunk)
    except (OSError, TypeError, ValueError) as exc:
        raise ProjectLockError("file-digest-failed", exception_type=type(exc).__name__) from None
    return FileDigest(path=identity_path, sha256=hasher.hexdigest(), size=size)


def _entry_records(
    entries: Mapping[str, Sequence[object]] | Iterable[tuple[str, str, bytes]],
) -> tuple[EntryDigest, ...]:
    records: list[EntryDigest] = []
    if isinstance(entries, Mapping):
        for name, evidence in entries.items():
            if (
                not isinstance(evidence, Sequence)
                or isinstance(evidence, (bytes, str))
                or len(evidence) != 2
            ):
                raise ProjectLockError("invalid-entry-input")
            path, data = evidence
            if (
                not isinstance(name, str)
                or not isinstance(path, str)
                or not isinstance(data, bytes)
            ):
                raise ProjectLockError("invalid-entry-input")
            records.append(
                EntryDigest(name=name, path=path, sha256=sha256_bytes(data), size=len(data))
            )
    else:
        for evidence in entries:
            if not isinstance(evidence, tuple) or len(evidence) != 3:
                raise ProjectLockError("invalid-entry-input")
            name, path, data = evidence
            if (
                not isinstance(name, str)
                or not isinstance(path, str)
                or not isinstance(data, bytes)
            ):
                raise ProjectLockError("invalid-entry-input")
            records.append(
                EntryDigest(name=name, path=path, sha256=sha256_bytes(data), size=len(data))
            )
    return tuple(sorted(records, key=lambda item: item.name))


def create_project_lock(  # noqa: PLR0913
    *,
    flow_version: str,
    project_name: str,
    manifest_path: str,
    manifest_bytes: bytes,
    entries: Mapping[str, Sequence[object]] | Iterable[tuple[str, str, bytes]],
    project_version: str | None = None,
    extension_lock_path: str | None = None,
    extension_lock_bytes: bytes | None = None,
    extension_sources: Iterable[str] = (),
    policy_path: str | None = None,
    policy_bytes: bytes | None = None,
    profile_artifacts: Iterable[ProfileArtifactDigest] = (),
) -> ProjectLock:
    """Build schema-1.0 evidence from public paths and exact input bytes.

    ``entries`` accepts either ``{"name": ("path", b"bytes")}`` or an
    iterable of ``("name", "path", b"bytes")`` triples.  Optional extension
    and policy evidence must provide both path and bytes, never one alone.
    ``profile_artifacts`` is immutable public evidence for every declared
    profile and is sorted by profile name in the canonical result.
    """

    if not isinstance(manifest_path, str) or not isinstance(manifest_bytes, bytes):
        raise ProjectLockError("invalid-manifest-input")
    if isinstance(extension_sources, (bytes, str)):
        raise ProjectLockError("invalid-extension-sources")

    extension_source_values = tuple(extension_sources)
    if any(not isinstance(source, str) or not source.strip() for source in extension_source_values):
        raise ProjectLockError("invalid-extension-sources")
    if len(set(extension_source_values)) != len(extension_source_values):
        raise ProjectLockError("duplicate-extension-source")

    extensions: ExtensionLockDigest | None = None
    if (extension_lock_path is None) != (extension_lock_bytes is None):
        raise ProjectLockError("incomplete-extension-lock-input")
    if extension_lock_path is not None and extension_lock_bytes is not None:
        extensions = ExtensionLockDigest(
            lock_path=extension_lock_path,
            sha256=sha256_bytes(extension_lock_bytes),
            sources=tuple(sorted(extension_source_values)),
        )
    elif extension_source_values:
        raise ProjectLockError("extension-sources-without-lock")

    policy: PolicyDigest | None = None
    if (policy_path is None) != (policy_bytes is None):
        raise ProjectLockError("incomplete-policy-input")
    if policy_path is not None and policy_bytes is not None:
        policy = PolicyDigest(path=policy_path, sha256=sha256_bytes(policy_bytes))

    artifacts = tuple(profile_artifacts)
    if any(not isinstance(profile, ProfileArtifactDigest) for profile in artifacts):
        raise ProjectLockError("malformed-profile-artifacts")

    lock = ProjectLock(
        flow_version=flow_version,
        project=ProjectIdentity(name=project_name, version=project_version),
        manifest=digest_bytes(manifest_path, manifest_bytes),
        entries=_entry_records(entries),
        extensions=extensions,
        policy=policy,
        profiles=tuple(sorted(artifacts, key=lambda item: item.name)),
    )
    return validate_project_lock(lock)


def project_lock_digest(lock: ProjectLock) -> str:
    """Return the SHA-256 identity of validated canonical Project Lock JSON."""

    validate_project_lock(lock)
    return sha256_bytes(lock.to_json_bytes())


def _reject_json_constant(_: str) -> object:
    raise ValueError("non-finite JSON constant")


def load_project_lock(
    path: str | os.PathLike[str] = DEFAULT_PROJECT_LOCK_FILENAME,
    *,
    flow_version: str | None = None,
) -> ProjectLock:
    """Load strict canonical Project Lock JSON without executing project code."""

    try:
        lock_path = Path(path)
    except (TypeError, ValueError) as exc:
        raise ProjectLockError("lock-read-failed", exception_type=type(exc).__name__) from None
    try:
        raw_bytes = lock_path.read_bytes()
    except FileNotFoundError as exc:
        raise ProjectLockError("missing-lock", exception_type=type(exc).__name__) from None
    except (OSError, TypeError, ValueError) as exc:
        raise ProjectLockError("lock-read-failed", exception_type=type(exc).__name__) from None
    try:
        payload = json.loads(raw_bytes.decode("utf-8"), parse_constant=_reject_json_constant)
    except (UnicodeDecodeError, TypeError, ValueError) as exc:
        raise ProjectLockError("malformed-lock", exception_type=type(exc).__name__) from None
    if not isinstance(payload, Mapping):
        raise ProjectLockError("malformed-lock")
    try:
        lock = ProjectLock.from_dict(payload)
        validate_project_lock(lock, flow_version=flow_version)
    except ProjectLockError:
        raise
    if raw_bytes != lock.to_json_bytes():
        raise ProjectLockError("noncanonical-lock")
    return lock


def write_project_lock(
    lock: ProjectLock,
    path: str | os.PathLike[str] = DEFAULT_PROJECT_LOCK_FILENAME,
    *,
    flow_version: str | None = None,
    mode: int = 0o600,
) -> Path:
    """Atomically write validated canonical Project Lock JSON."""

    validate_project_lock(lock, flow_version=flow_version)
    try:
        return atomic_write_bytes(path, lock.to_json_bytes(), mode=mode)
    except AtomicWriteError as exc:
        raise ProjectLockError(
            "lock-write-failed",
            exception_type=type(exc).__name__,
        ) from None


def check_project_lock_fresh(
    expected: ProjectLock,
    actual: ProjectLock,
) -> ProjectLockCheck:
    """Compare expected current evidence with an already-loaded project lock."""

    validate_project_lock(expected)
    validate_project_lock(actual)
    reasons: list[str] = []
    if expected.flow_version != actual.flow_version:
        reasons.append("flow_version")
    if expected.project.to_dict() != actual.project.to_dict():
        reasons.append("project")
    if expected.manifest.to_dict() != actual.manifest.to_dict():
        reasons.append("manifest")
    if [entry.to_dict() for entry in sorted(expected.entries, key=lambda item: item.name)] != [
        entry.to_dict() for entry in sorted(actual.entries, key=lambda item: item.name)
    ]:
        reasons.append("entries")
    if (
        None if expected.extensions is None else expected.extensions.to_dict()
    ) != (None if actual.extensions is None else actual.extensions.to_dict()):
        reasons.append("extensions")
    if (None if expected.policy is None else expected.policy.to_dict()) != (
        None if actual.policy is None else actual.policy.to_dict()
    ):
        reasons.append("policy")
    if [profile.to_dict() for profile in sorted(expected.profiles, key=lambda item: item.name)] != [
        profile.to_dict() for profile in sorted(actual.profiles, key=lambda item: item.name)
    ]:
        reasons.append("profiles")
    if not reasons:
        return ProjectLockCheck(status="fresh")
    return ProjectLockCheck(status="stale", reasons=tuple(reasons))


def check_project_lock(
    path: str | os.PathLike[str],
    expected: ProjectLock,
) -> ProjectLockCheck:
    """Read a lock and classify it as fresh, stale, missing, or malformed."""

    validate_project_lock(expected)
    try:
        actual = load_project_lock(path)
    except ProjectLockError as exc:
        if exc.category == "missing-lock":
            return ProjectLockCheck(status="missing", reasons=("missing-lock",))
        return ProjectLockCheck(status="malformed", reasons=(exc.category,))
    return check_project_lock_fresh(expected, actual)


__all__ = [
    "DEFAULT_PROJECT_LOCK_FILENAME",
    "PROJECT_LOCK_SCHEMA_VERSION",
    "EntryDigest",
    "ExtensionLockDigest",
    "FileDigest",
    "LockStatus",
    "PolicyDigest",
    "ProfileArtifactDigest",
    "ProjectIdentity",
    "ProjectLock",
    "ProjectLockCheck",
    "ProjectLockError",
    "check_project_lock",
    "check_project_lock_fresh",
    "create_project_lock",
    "digest_bytes",
    "digest_file",
    "load_project_lock",
    "project_lock_digest",
    "sha256_bytes",
    "sha256_file",
    "validate_project_lock",
    "write_project_lock",
]
