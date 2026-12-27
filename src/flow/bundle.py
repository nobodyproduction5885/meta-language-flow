"""Deterministic, non-executing Flow project bundles.

The bundle format is deliberately a small, data-only ZIP contract.  It never
imports an extension, resolves an environment reference, or extracts archive
members.  Creation consumes already-approved project inputs; verification
checks the archive through :class:`zipfile.ZipInfo` objects before reading any
member payload.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import stat
import tempfile
import tomllib
import unicodedata
import zipfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final, cast

from .atomic import AtomicWriteError, atomic_write_bytes, canonical_json_bytes
from .extensions.lock import ExtensionError, ExtensionLock, ExtensionSelection, validate_lock
from .policy import ExecutionPolicy, PolicyError
from .portability import PortabilityError, decode_utf8_source, path_identity
from .project_lifecycle import ProjectLifecycleError, check_selected_project_lock
from .project_lock import ExtensionLockDigest, PolicyDigest, ProjectLock, ProjectLockError
from .project_manifest import ProjectManifest, ProjectManifestError, resolve_project_selection

BUNDLE_SCHEMA_VERSION: Final = "1.0"
FILE_INDEX_SCHEMA_VERSION: Final = "1.0"
BUNDLE_MANIFEST_MEMBER: Final = "bundle.manifest.json"
BUNDLE_FILES_MEMBER: Final = "bundle.files.json"
MANIFEST_MEMBER: Final = "flow.toml"
ENTRY_MEMBER_PREFIX: Final = "entries/"
FIXED_ZIP_DATE_TIME: Final = (1980, 1, 1, 0, 0, 0)
REGULAR_FILE_MODE: Final = stat.S_IFREG | 0o644

# These deliberately conservative bounds apply before a member is opened.  A
# bundle has only public metadata and named Flow sources, so large archives are
# neither useful nor safe for this contract.
MAX_MEMBER_COUNT: Final = 256
MAX_MEMBER_SIZE: Final = 16 * 1024 * 1024
MAX_TOTAL_UNCOMPRESSED_SIZE: Final = 64 * 1024 * 1024
MAX_COMPRESSION_RATIO: Final = 100

_DIGEST_RE: Final = re.compile(r"^[0-9a-f]{64}$")
_ENTRY_NAME_RE: Final = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*$")

PathInput = str | os.PathLike[str]
EntryPaths = Mapping[str, PathInput] | Sequence[tuple[str, PathInput]]


class BundleError(ValueError):
    """Base class for bounded, public bundle failures."""


class BundleCreationError(BundleError):
    """Raised when approved project inputs cannot become a bundle."""


class BundleVerificationError(BundleError):
    """Raised when an archive violates the bundle contract."""


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _json_text(value: object) -> str:
    return canonical_json_bytes(value).decode("utf-8")


def _mapping(value: object, *, label: str, error_type: type[BundleError]) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise error_type(f"{label} must be an object")
    return cast(Mapping[str, object], value)


def _keys(
    value: Mapping[str, object], *, allowed: set[str], label: str, error_type: type[BundleError]
) -> None:
    unknown = sorted(set(value) - allowed)
    if unknown:
        raise error_type(f"{label} contains unsupported key(s): {', '.join(unknown)}")


def _required_string(value: object, *, label: str, error_type: type[BundleError]) -> str:
    if not isinstance(value, str) or not value:
        raise error_type(f"{label} must be a non-empty string")
    return value


def _optional_string(value: object, *, label: str, error_type: type[BundleError]) -> str | None:
    if value is None:
        return None
    return _required_string(value, label=label, error_type=error_type)


def _size(value: object, *, label: str, error_type: type[BundleError]) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise error_type(f"{label} must be a non-negative integer")
    if value > MAX_MEMBER_SIZE:
        raise error_type(f"{label} exceeds the bundle member limit")
    return value


def _digest(value: object, *, label: str, error_type: type[BundleError]) -> str:
    digest = _required_string(value, label=label, error_type=error_type)
    if _DIGEST_RE.fullmatch(digest) is None:
        raise error_type(f"{label} must be a lowercase SHA-256 digest")
    return digest


def _member_path(value: object, *, label: str, error_type: type[BundleError]) -> str:
    """Validate one canonical archive-member identity without resolving it."""

    path = _required_string(value, label=label, error_type=error_type)
    try:
        return path_identity(path, role="artifact")
    except PortabilityError as exc:
        raise error_type(f"{label} is not a canonical portable member path") from exc


def _project_path(value: object, *, label: str, error_type: type[BundleError]) -> str:
    """Validate a public root-relative project identity."""

    return _member_path(value, label=label, error_type=error_type)


@dataclass(frozen=True)
class FileIndexEntry:
    """One payload member's public content identity."""

    path: str
    sha256: str
    size: int

    def __post_init__(self) -> None:
        _member_path(self.path, label="file index path", error_type=BundleError)
        _digest(self.sha256, label="file index sha256", error_type=BundleError)
        _size(self.size, label="file index size", error_type=BundleError)

    @classmethod
    def from_dict(cls, raw: Mapping[str, object]) -> FileIndexEntry:
        _keys(
            raw,
            allowed={"path", "sha256", "size"},
            label="file index entry",
            error_type=BundleVerificationError,
        )
        return cls(
            path=_member_path(
                raw.get("path"), label="file index path", error_type=BundleVerificationError
            ),
            sha256=_digest(
                raw.get("sha256"), label="file index sha256", error_type=BundleVerificationError
            ),
            size=_size(
                raw.get("size"), label="file index size", error_type=BundleVerificationError
            ),
        )

    def to_dict(self) -> dict[str, object]:
        return {"path": self.path, "sha256": self.sha256, "size": self.size}

    def to_json(self) -> str:
        return _json_text(self.to_dict())


@dataclass(frozen=True)
class FileIndex:
    """Sorted SHA-256 identities for every non-metadata bundle member."""

    files: tuple[FileIndexEntry, ...]
    schema_version: str = FILE_INDEX_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.schema_version != FILE_INDEX_SCHEMA_VERSION:
            raise BundleError(f"unsupported file index schema version: {self.schema_version!r}")
        files = tuple(self.files)
        paths = tuple(item.path for item in files)
        if not files:
            raise BundleError("file index must not be empty")
        if paths != tuple(sorted(paths)):
            raise BundleError("file index entries must be sorted by path")
        if len(set(paths)) != len(paths):
            raise BundleError("file index contains duplicate paths")
        if len({path.casefold() for path in paths}) != len(paths):
            raise BundleError("file index contains casefolded path collisions")
        object.__setattr__(self, "files", files)

    @classmethod
    def from_dict(cls, raw: Mapping[str, object]) -> FileIndex:
        _keys(
            raw,
            allowed={"files", "schema_version"},
            label="file index",
            error_type=BundleVerificationError,
        )
        schema_version = _required_string(
            raw.get("schema_version"),
            label="file index schema_version",
            error_type=BundleVerificationError,
        )
        files_raw = raw.get("files")
        if isinstance(files_raw, (str, bytes)) or not isinstance(files_raw, Sequence):
            raise BundleVerificationError("file index files must be an array")
        files = tuple(
            FileIndexEntry.from_dict(
                _mapping(item, label="file index entry", error_type=BundleVerificationError)
            )
            for item in files_raw
        )
        try:
            return cls(files=files, schema_version=schema_version)
        except BundleError as exc:
            raise BundleVerificationError(str(exc)) from None

    def to_dict(self) -> dict[str, object]:
        return {
            "files": [item.to_dict() for item in self.files],
            "schema_version": self.schema_version,
        }

    def to_json(self) -> str:
        return _json_text(self.to_dict())

    def to_json_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())


@dataclass(frozen=True)
class BundleFile:
    """A root-level public bundle file and its identity."""

    path: str
    sha256: str
    size: int

    def __post_init__(self) -> None:
        _project_path(self.path, label="bundle file path", error_type=BundleError)
        _digest(self.sha256, label="bundle file sha256", error_type=BundleError)
        _size(self.size, label="bundle file size", error_type=BundleError)

    @classmethod
    def from_dict(cls, raw: Mapping[str, object], *, label: str = "bundle file") -> BundleFile:
        _keys(
            raw, allowed={"path", "sha256", "size"}, label=label, error_type=BundleVerificationError
        )
        return cls(
            path=_project_path(
                raw.get("path"), label=f"{label}.path", error_type=BundleVerificationError
            ),
            sha256=_digest(
                raw.get("sha256"), label=f"{label}.sha256", error_type=BundleVerificationError
            ),
            size=_size(raw.get("size"), label=f"{label}.size", error_type=BundleVerificationError),
        )

    def to_dict(self) -> dict[str, object]:
        return {"path": self.path, "sha256": self.sha256, "size": self.size}

    def to_json(self) -> str:
        return _json_text(self.to_dict())


@dataclass(frozen=True)
class BundleEntry:
    """A declared Flow entry's source identity and archive location."""

    name: str
    source_path: str
    member_path: str
    sha256: str
    size: int

    def __post_init__(self) -> None:
        if _ENTRY_NAME_RE.fullmatch(self.name) is None:
            raise BundleError("bundle entry name is invalid")
        source_path = _project_path(
            self.source_path, label="bundle entry source_path", error_type=BundleError
        )
        member_path = _member_path(
            self.member_path, label="bundle entry member_path", error_type=BundleError
        )
        if member_path != ENTRY_MEMBER_PREFIX + source_path:
            raise BundleError("bundle entry member_path does not match its source_path")
        _digest(self.sha256, label="bundle entry sha256", error_type=BundleError)
        _size(self.size, label="bundle entry size", error_type=BundleError)

    @classmethod
    def from_dict(cls, raw: Mapping[str, object]) -> BundleEntry:
        _keys(
            raw,
            allowed={"member_path", "name", "path", "sha256", "size"},
            label="bundle entry",
            error_type=BundleVerificationError,
        )
        name = _required_string(
            raw.get("name"), label="bundle entry name", error_type=BundleVerificationError
        )
        if _ENTRY_NAME_RE.fullmatch(name) is None:
            raise BundleVerificationError("bundle entry name is invalid")
        return cls(
            name=name,
            source_path=_project_path(
                raw.get("path"), label="bundle entry path", error_type=BundleVerificationError
            ),
            member_path=_member_path(
                raw.get("member_path"),
                label="bundle entry member_path",
                error_type=BundleVerificationError,
            ),
            sha256=_digest(
                raw.get("sha256"), label="bundle entry sha256", error_type=BundleVerificationError
            ),
            size=_size(
                raw.get("size"), label="bundle entry size", error_type=BundleVerificationError
            ),
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "member_path": self.member_path,
            "name": self.name,
            "path": self.source_path,
            "sha256": self.sha256,
            "size": self.size,
        }

    def to_json(self) -> str:
        return _json_text(self.to_dict())


@dataclass(frozen=True)
class BundleManifest:
    """The canonical public metadata for a schema-1.0 Flow bundle."""

    flow_version: str
    project_name: str
    project_version: str | None
    project_lock: BundleFile
    entries: tuple[BundleEntry, ...]
    file_index_sha256: str
    extension_lock: BundleFile | None = None
    policy: BundleFile | None = None
    profile: str | None = None
    schema_version: str = BUNDLE_SCHEMA_VERSION
    file_index_path: str = BUNDLE_FILES_MEMBER
    excludes_extension_code: bool = True
    excludes_resolved_secrets: bool = True

    def __post_init__(self) -> None:
        if self.schema_version != BUNDLE_SCHEMA_VERSION:
            raise BundleError(f"unsupported bundle schema version: {self.schema_version!r}")
        _required_string(self.flow_version, label="flow_version", error_type=BundleError)
        _required_string(self.project_name, label="project name", error_type=BundleError)
        if self.project_version is not None:
            _required_string(self.project_version, label="project version", error_type=BundleError)
        if self.profile is not None and _ENTRY_NAME_RE.fullmatch(self.profile) is None:
            raise BundleError("bundle profile is invalid")
        _digest(self.file_index_sha256, label="file index sha256", error_type=BundleError)
        if self.file_index_path != BUNDLE_FILES_MEMBER:
            raise BundleError("bundle manifest must use the canonical file index member")
        entries = tuple(self.entries)
        names = tuple(item.name for item in entries)
        paths = tuple(item.source_path for item in entries)
        if not entries:
            raise BundleError("bundle manifest must contain at least one entry")
        if names != tuple(sorted(names)):
            raise BundleError("bundle entries must be sorted by name")
        if len(set(names)) != len(names) or len(set(paths)) != len(paths):
            raise BundleError("bundle entries must have unique names and source paths")
        if not self.excludes_extension_code or not self.excludes_resolved_secrets:
            raise BundleError("bundle manifest must exclude extension code and resolved secrets")
        metadata_paths = [self.project_lock.path]
        if self.extension_lock is not None:
            metadata_paths.append(self.extension_lock.path)
        if self.policy is not None:
            metadata_paths.append(self.policy.path)
        reserved = {MANIFEST_MEMBER, BUNDLE_MANIFEST_MEMBER, BUNDLE_FILES_MEMBER}
        reserved_folded = {path.casefold() for path in reserved}
        if any(
            path.casefold() in reserved_folded or path.casefold().startswith(ENTRY_MEMBER_PREFIX)
            for path in metadata_paths
        ):
            raise BundleError("bundle metadata file path is reserved")
        if len({path.casefold() for path in metadata_paths}) != len(metadata_paths):
            raise BundleError("bundle metadata file paths must be unique")
        object.__setattr__(self, "entries", entries)

    @classmethod
    def from_dict(cls, raw: Mapping[str, object]) -> BundleManifest:
        _keys(
            raw,
            allowed={
                "entries",
                "exclusions",
                "extension_lock",
                "file_index",
                "flow_version",
                "policy",
                "profile",
                "project",
                "project_lock",
                "schema_version",
            },
            label="bundle manifest",
            error_type=BundleVerificationError,
        )
        schema_version = _required_string(
            raw.get("schema_version"),
            label="bundle manifest schema_version",
            error_type=BundleVerificationError,
        )
        flow_version = _required_string(
            raw.get("flow_version"),
            label="bundle manifest flow_version",
            error_type=BundleVerificationError,
        )
        project = _mapping(
            raw.get("project"), label="bundle manifest project", error_type=BundleVerificationError
        )
        _keys(
            project,
            allowed={"name", "version"},
            label="bundle manifest project",
            error_type=BundleVerificationError,
        )
        project_name = _required_string(
            project.get("name"),
            label="bundle manifest project.name",
            error_type=BundleVerificationError,
        )
        project_version = _optional_string(
            project.get("version"),
            label="bundle manifest project.version",
            error_type=BundleVerificationError,
        )
        profile = _optional_string(
            raw.get("profile"),
            label="bundle manifest profile",
            error_type=BundleVerificationError,
        )
        project_lock = BundleFile.from_dict(
            _mapping(
                raw.get("project_lock"),
                label="bundle manifest project_lock",
                error_type=BundleVerificationError,
            ),
            label="bundle manifest project_lock",
        )
        entries_raw = raw.get("entries")
        if isinstance(entries_raw, (str, bytes)) or not isinstance(entries_raw, Sequence):
            raise BundleVerificationError("bundle manifest entries must be an array")
        entries = tuple(
            BundleEntry.from_dict(
                _mapping(item, label="bundle manifest entry", error_type=BundleVerificationError)
            )
            for item in entries_raw
        )
        extension_raw = raw.get("extension_lock")
        extension_lock = (
            None
            if extension_raw is None
            else BundleFile.from_dict(
                _mapping(
                    extension_raw,
                    label="bundle manifest extension_lock",
                    error_type=BundleVerificationError,
                ),
                label="bundle manifest extension_lock",
            )
        )
        policy_raw = raw.get("policy")
        policy = (
            None
            if policy_raw is None
            else BundleFile.from_dict(
                _mapping(
                    policy_raw, label="bundle manifest policy", error_type=BundleVerificationError
                ),
                label="bundle manifest policy",
            )
        )
        file_index = _mapping(
            raw.get("file_index"),
            label="bundle manifest file_index",
            error_type=BundleVerificationError,
        )
        _keys(
            file_index,
            allowed={"path", "sha256"},
            label="bundle manifest file_index",
            error_type=BundleVerificationError,
        )
        index_path = _member_path(
            file_index.get("path"),
            label="bundle manifest file_index.path",
            error_type=BundleVerificationError,
        )
        index_sha256 = _digest(
            file_index.get("sha256"),
            label="bundle manifest file_index.sha256",
            error_type=BundleVerificationError,
        )
        exclusions = _mapping(
            raw.get("exclusions"),
            label="bundle manifest exclusions",
            error_type=BundleVerificationError,
        )
        _keys(
            exclusions,
            allowed={"extension_code", "resolved_secrets"},
            label="bundle manifest exclusions",
            error_type=BundleVerificationError,
        )
        extension_code = exclusions.get("extension_code")
        resolved_secrets = exclusions.get("resolved_secrets")
        if not isinstance(extension_code, bool) or not isinstance(resolved_secrets, bool):
            raise BundleVerificationError("bundle manifest exclusions must be booleans")
        try:
            return cls(
                schema_version=schema_version,
                flow_version=flow_version,
                project_name=project_name,
                project_version=project_version,
                project_lock=project_lock,
                entries=entries,
                extension_lock=extension_lock,
                policy=policy,
                profile=profile,
                file_index_path=index_path,
                file_index_sha256=index_sha256,
                excludes_extension_code=extension_code,
                excludes_resolved_secrets=resolved_secrets,
            )
        except BundleError as exc:
            raise BundleVerificationError(str(exc)) from None

    def to_dict(self) -> dict[str, object]:
        return {
            "entries": [entry.to_dict() for entry in self.entries],
            "exclusions": {
                "extension_code": self.excludes_extension_code,
                "resolved_secrets": self.excludes_resolved_secrets,
            },
            "extension_lock": None
            if self.extension_lock is None
            else self.extension_lock.to_dict(),
            "file_index": {"path": self.file_index_path, "sha256": self.file_index_sha256},
            "flow_version": self.flow_version,
            "policy": None if self.policy is None else self.policy.to_dict(),
            "profile": self.profile,
            "project": {"name": self.project_name, "version": self.project_version},
            "project_lock": self.project_lock.to_dict(),
            "schema_version": self.schema_version,
        }

    def to_json(self) -> str:
        return _json_text(self.to_dict())

    def to_json_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())


@dataclass(frozen=True)
class BundleInspection:
    """Verified public bundle metadata for non-executing inspection surfaces."""

    manifest: BundleManifest
    file_index: FileIndex
    member_count: int
    total_uncompressed_size: int

    def __post_init__(self) -> None:
        if self.member_count < 0 or self.total_uncompressed_size < 0:
            raise BundleError("bundle inspection sizes must be non-negative")

    def to_dict(self) -> dict[str, object]:
        return {
            "file_index": self.file_index.to_dict(),
            "manifest": self.manifest.to_dict(),
            "member_count": self.member_count,
            "total_uncompressed_size": self.total_uncompressed_size,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, object]) -> BundleInspection:
        _keys(
            raw,
            allowed={"file_index", "manifest", "member_count", "total_uncompressed_size"},
            label="bundle inspection",
            error_type=BundleVerificationError,
        )
        member_count = _size(
            raw.get("member_count"),
            label="bundle inspection member_count",
            error_type=BundleVerificationError,
        )
        total_size = raw.get("total_uncompressed_size")
        if isinstance(total_size, bool) or not isinstance(total_size, int) or total_size < 0:
            raise BundleVerificationError(
                "bundle inspection total_uncompressed_size must be a non-negative integer"
            )
        try:
            return cls(
                manifest=BundleManifest.from_dict(
                    _mapping(
                        raw.get("manifest"),
                        label="bundle inspection manifest",
                        error_type=BundleVerificationError,
                    )
                ),
                file_index=FileIndex.from_dict(
                    _mapping(
                        raw.get("file_index"),
                        label="bundle inspection file_index",
                        error_type=BundleVerificationError,
                    )
                ),
                member_count=member_count,
                total_uncompressed_size=total_size,
            )
        except BundleError as exc:
            raise BundleVerificationError(str(exc)) from None

    def to_json(self) -> str:
        return _json_text(self.to_dict())


def _strict_json_mapping(data: bytes, *, label: str) -> Mapping[str, object]:
    """Parse a strict JSON object while rejecting duplicate keys and JS constants."""

    def reject_constant(value: str) -> object:
        raise ValueError(f"unsupported JSON constant: {value}")

    def reject_duplicates(pairs: list[tuple[str, object]]) -> Mapping[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON object key")
            result[key] = value
        return result

    try:
        decoded = data.decode("utf-8")
        raw = json.loads(
            decoded,
            object_pairs_hook=reject_duplicates,
            parse_constant=reject_constant,
        )
    except (UnicodeDecodeError, ValueError, json.JSONDecodeError):
        raise BundleVerificationError(f"{label} is not valid JSON") from None
    return _mapping(raw, label=label, error_type=BundleVerificationError)


def _strict_json(data: bytes, *, label: str) -> Mapping[str, object]:
    """Parse canonical JSON while rejecting duplicate keys and JS constants."""

    mapping = _strict_json_mapping(data, label=label)
    try:
        canonical = canonical_json_bytes(mapping)
    except Exception:
        raise BundleVerificationError(f"{label} is not valid canonical JSON") from None
    if canonical != data:
        raise BundleVerificationError(f"{label} is not canonical JSON")
    return mapping


def _input_file(root: Path, value: PathInput, *, label: str) -> tuple[Path, str]:
    """Resolve one existing regular input without allowing a root escape."""

    try:
        requested = Path(value)
    except TypeError:
        raise BundleCreationError(f"{label} is not a path") from None
    candidate = requested if requested.is_absolute() else root / requested
    try:
        resolved = candidate.resolve(strict=True)
    except (OSError, RuntimeError):
        raise BundleCreationError(f"{label} cannot be resolved") from None
    try:
        identity = resolved.relative_to(root).as_posix()
    except ValueError:
        raise BundleCreationError(f"{label} escapes the project root") from None
    try:
        mode = resolved.stat().st_mode
    except OSError:
        raise BundleCreationError(f"{label} cannot be read") from None
    if not stat.S_ISREG(mode):
        raise BundleCreationError(f"{label} must be a regular file")
    return resolved, _project_path(identity, label=label, error_type=BundleCreationError)


def _read_input(path: Path, *, label: str) -> bytes:
    try:
        size = path.stat().st_size
    except OSError:
        raise BundleCreationError(f"{label} cannot be read") from None
    if size < 0 or size > MAX_MEMBER_SIZE:
        raise BundleCreationError(f"{label} exceeds the bundle member limit")
    try:
        data = path.read_bytes()
    except OSError:
        raise BundleCreationError(f"{label} cannot be read") from None
    if len(data) != size:
        raise BundleCreationError(f"{label} changed while it was read")
    return data


def _coerce_entry_paths(
    raw_entries: EntryPaths | None,
    *,
    root: Path,
    manifest: ProjectManifest,
) -> tuple[tuple[str, Path, str], ...]:
    declared = manifest.entry_map
    supplied: dict[str, PathInput]
    if raw_entries is None:
        supplied = {name: path for name, path in declared.items()}
    elif isinstance(raw_entries, Mapping):
        supplied = {}
        for name, path in raw_entries.items():
            if not isinstance(name, str):
                raise BundleCreationError("entry names must be strings")
            supplied[name] = path
    else:
        supplied = {}
        for item in raw_entries:
            if not isinstance(item, tuple) or len(item) != 2 or not isinstance(item[0], str):
                raise BundleCreationError("entry paths must contain (name, path) pairs")
            if item[0] in supplied:
                raise BundleCreationError("entry paths contain duplicate names")
            supplied[item[0]] = item[1]
    if set(supplied) != set(declared):
        raise BundleCreationError("entry paths must contain exactly the declared project entries")
    entries: list[tuple[str, Path, str]] = []
    for name in sorted(declared):
        path, _identity = _input_file(root, supplied[name], label=f"entry {name}")
        expected_path, _ = _input_file(root, declared[name], label=f"declared entry {name}")
        if path != expected_path:
            raise BundleCreationError(f"entry {name} does not match its declared project path")
        entries.append((name, path, declared[name]))
    return tuple(entries)


def _optional_input(
    root: Path,
    value: PathInput | None,
    *,
    label: str,
    expected_identity: str | None,
) -> tuple[Path, str] | None:
    if value is None:
        if expected_identity is None:
            return None
        candidate = root / expected_identity
        if not candidate.exists():
            return None
        path, identity = _input_file(root, candidate, label=label)
    else:
        path, identity = _input_file(root, value, label=label)
    if expected_identity is not None and identity != expected_identity:
        raise BundleCreationError(f"{label} does not match its declared project path")
    return path, identity


def _canonical_manifest(manifest_bytes: bytes, *, error_type: type[BundleError]) -> ProjectManifest:
    try:
        parsed = tomllib.loads(manifest_bytes.decode("utf-8"))
        raw = _mapping(parsed, label="flow.toml", error_type=error_type)
        manifest = ProjectManifest.from_dict(raw)
        # ``from_dict`` validates the schema shape.  Resolve every profile as
        # well so an unrelated cycle cannot hitch a ride in an otherwise valid
        # bundle.
        for profile in manifest.profiles:
            manifest.resolve_profile(profile.name)
    except (UnicodeDecodeError, tomllib.TOMLDecodeError, ProjectManifestError, BundleError) as exc:
        if isinstance(exc, error_type):
            raise
        raise error_type("flow.toml is not a valid schema-1.0 project manifest") from None
    return manifest


def _file_record(path: str, data: bytes) -> BundleFile:
    return BundleFile(path=path, sha256=_sha256(data), size=len(data))


def _validate_extension_lock_bytes(
    data: bytes,
    *,
    sources: tuple[str, ...],
    error_type: type[BundleError],
) -> None:
    """Validate embedded extension metadata without importing its source code."""

    try:
        raw = _strict_json_mapping(data, label="extension lock")
        lock = ExtensionLock.from_dict(raw)
        selection = (
            ExtensionSelection.parse(sources, include_environment=False) if sources else None
        )
        validate_lock(lock, selection=selection)
    except (BundleVerificationError, ExtensionError):
        raise error_type("extension lock is malformed or does not match flow.toml") from None


def _validate_policy_bytes(
    data: bytes,
    *,
    path: str,
    error_type: type[BundleError],
) -> None:
    """Validate embedded schema-1.0 policy data without resolving any values."""

    try:
        suffix = Path(path).suffix.lower()
        if suffix == ".toml":
            ExecutionPolicy.from_toml(data)
        elif suffix == ".json":
            ExecutionPolicy.from_json(data)
        else:
            raise PolicyError("unsupported-policy-format")
    except PolicyError:
        raise error_type("policy is malformed or uses an unsupported schema") from None


def _validate_lock_digest(  # noqa: PLR0913
    raw: Mapping[str, object],
    *,
    manifest: ProjectManifest,
    manifest_bytes: bytes,
    entries: Mapping[str, tuple[str, bytes]],
    extension: BundleFile | None,
    extension_sources: tuple[str, ...],
    policy: BundleFile | None,
    profile: str | None,
    error_type: type[BundleError],
) -> str:
    """Validate the public freshness-relevant portion of a project lock.

    This intentionally works over canonical JSON data rather than invoking any
    extension loader.  It mirrors the project-lock's stable identity fields so
    bundle verification remains self-contained and non-executing.
    """

    try:
        parsed_lock = ProjectLock.from_dict(raw)
    except ProjectLockError:
        raise error_type("project lock is malformed") from None
    if parsed_lock.to_json_bytes() != canonical_json_bytes(raw):
        raise error_type("project lock is not canonical JSON")

    _validate_profile_lock_coverage(parsed_lock, manifest=manifest, error_type=error_type)

    required = {"entries", "flow_version", "manifest", "project", "schema_version"}
    missing = sorted(required - set(raw))
    if missing:
        raise error_type(f"project lock is missing required key(s): {', '.join(missing)}")
    if raw.get("schema_version") != BUNDLE_SCHEMA_VERSION:
        raise error_type("project lock has an unsupported schema version")
    flow_version = _required_string(
        raw.get("flow_version"), label="project lock flow_version", error_type=error_type
    )
    project = _mapping(raw.get("project"), label="project lock project", error_type=error_type)
    project_name = _required_string(
        project.get("name"), label="project lock project.name", error_type=error_type
    )
    if project_name != manifest.project.name or project.get("version") != manifest.project.version:
        raise error_type("project lock project identity does not match flow.toml")
    lock_manifest = _mapping(
        raw.get("manifest"), label="project lock manifest", error_type=error_type
    )
    _validate_digest_record(
        lock_manifest,
        expected_path=MANIFEST_MEMBER,
        expected_data=manifest_bytes,
        label="project lock manifest",
        error_type=error_type,
    )
    lock_entries = raw.get("entries")
    if isinstance(lock_entries, (str, bytes)) or not isinstance(lock_entries, Sequence):
        raise error_type("project lock entries must be an array")
    lock_by_name: dict[str, Mapping[str, object]] = {}
    for item in lock_entries:
        item_mapping = _mapping(item, label="project lock entry", error_type=error_type)
        name = _required_string(
            item_mapping.get("name"), label="project lock entry name", error_type=error_type
        )
        if name in lock_by_name:
            raise error_type("project lock contains duplicate entry names")
        lock_by_name[name] = item_mapping
    if set(lock_by_name) != set(entries):
        raise error_type("project lock entries do not match flow.toml")
    for name in sorted(entries):
        source_path, source_bytes = entries[name]
        _validate_digest_record(
            lock_by_name[name],
            expected_path=source_path,
            expected_data=source_bytes,
            label=f"project lock entry {name}",
            error_type=error_type,
        )
    selected_extensions: ExtensionLockDigest | None = parsed_lock.extensions
    selected_policy: PolicyDigest | None = parsed_lock.policy
    if profile is not None and parsed_lock.profiles:
        profile_evidence = next(
            (item for item in parsed_lock.profiles if item.name == profile),
            None,
        )
        if profile_evidence is None:
            raise error_type("project lock does not cover the selected profile")
        selected_extensions = profile_evidence.extensions
        selected_policy = profile_evidence.policy

    _validate_lock_optional_file(
        None if selected_extensions is None else selected_extensions.to_dict(),
        expected=extension,
        expected_sources=extension_sources,
        path_keys=("lock_path", "path"),
        label="project lock extensions",
        error_type=error_type,
    )
    _validate_lock_optional_file(
        None if selected_policy is None else selected_policy.to_dict(),
        expected=policy,
        expected_sources=None,
        path_keys=("path",),
        label="project lock policy",
        error_type=error_type,
    )
    return flow_version


def _validate_profile_lock_coverage(
    lock: ProjectLock,
    *,
    manifest: ProjectManifest,
    error_type: type[BundleError],
) -> None:
    """Ensure a bundle lock covers every manifest profile's public artifacts.

    A selected-profile bundle embeds only the artifacts it needs to execute or
    inspect that profile.  Its project lock nevertheless commits to all
    declared profile identities, so validate profile names, paths, and
    extension source selections against ``flow.toml`` before trusting the
    selected evidence below.
    """

    def validate_artifacts(
        label: str,
        extensions: ExtensionLockDigest | None,
        policy: PolicyDigest | None,
        profile_name: str | None,
    ) -> None:
        resolved = manifest.resolve_profile(profile_name)
        if extensions is None:
            if resolved.extensions.sources:
                raise error_type(f"project lock omits extension evidence for {label}")
        elif (
            extensions.lock_path != resolved.extensions.lockfile
            or extensions.sources != tuple(sorted(resolved.extensions.sources))
        ):
            raise error_type(f"project lock extension evidence does not match {label}")
        if policy is None:
            if resolved.policy_path is not None:
                raise error_type(f"project lock omits policy evidence for {label}")
        elif policy.path != resolved.policy_path:
            raise error_type(f"project lock policy evidence does not match {label}")

    validate_artifacts("the default profile", lock.extensions, lock.policy, None)
    expected_names = {profile.name for profile in manifest.profiles}
    actual_by_name = {profile.name: profile for profile in lock.profiles}
    if set(actual_by_name) != expected_names:
        raise error_type("project lock profile coverage does not match flow.toml")
    for profile_name in sorted(expected_names):
        evidence = actual_by_name[profile_name]
        validate_artifacts(
            f"profile {profile_name}",
            evidence.extensions,
            evidence.policy,
            profile_name,
        )


def _validate_digest_record(
    record: Mapping[str, object],
    *,
    expected_path: str,
    expected_data: bytes,
    label: str,
    error_type: type[BundleError],
) -> None:
    path = _project_path(record.get("path"), label=f"{label}.path", error_type=error_type)
    if path != expected_path:
        raise error_type(f"{label} path does not match the bundled file")
    digest = _digest(record.get("sha256"), label=f"{label}.sha256", error_type=error_type)
    size = _size(record.get("size"), label=f"{label}.size", error_type=error_type)
    if digest != _sha256(expected_data) or size != len(expected_data):
        raise error_type(f"{label} digest does not match the bundled file")


def _validate_lock_optional_file(  # noqa: PLR0913
    raw: object,
    *,
    expected: BundleFile | None,
    expected_sources: tuple[str, ...] | None,
    path_keys: tuple[str, ...],
    label: str,
    error_type: type[BundleError],
) -> None:
    if expected is None:
        if raw is None:
            return
        mapping = _mapping(raw, label=label, error_type=error_type)
        path_value = next((mapping.get(key) for key in path_keys if key in mapping), None)
        if path_value is None:
            return
        raise error_type(f"{label} is present but not bundled")
    mapping = _mapping(raw, label=label, error_type=error_type)
    path_value = next((mapping.get(key) for key in path_keys if key in mapping), None)
    path = _project_path(path_value, label=f"{label}.path", error_type=error_type)
    if path != expected.path:
        raise error_type(f"{label} path does not match the bundled file")
    digest = _digest(mapping.get("sha256"), label=f"{label}.sha256", error_type=error_type)
    if digest != expected.sha256:
        raise error_type(f"{label} digest does not match the bundled file")
    if expected_sources is not None:
        sources = mapping.get("sources")
        if isinstance(sources, (str, bytes)) or not isinstance(sources, Sequence):
            raise error_type(f"{label}.sources must be an array")
        source_values = tuple(
            _required_string(value, label=f"{label}.sources", error_type=error_type)
            for value in sources
        )
        if source_values != expected_sources:
            raise error_type(f"{label}.sources do not match flow.toml")


def _build_zip_bytes(members: Mapping[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    try:
        with zipfile.ZipFile(
            buffer,
            mode="w",
            compression=zipfile.ZIP_STORED,
            allowZip64=False,
            strict_timestamps=True,
        ) as archive:
            archive.comment = b""
            for name in sorted(members):
                data = members[name]
                info = zipfile.ZipInfo(filename=name, date_time=FIXED_ZIP_DATE_TIME)
                info.compress_type = zipfile.ZIP_STORED
                info.create_system = 3
                info.create_version = 20
                info.extract_version = 20
                info.external_attr = REGULAR_FILE_MODE << 16
                info.internal_attr = 0
                info.extra = b""
                info.comment = b""
                archive.writestr(info, data, compress_type=zipfile.ZIP_STORED)
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        raise BundleCreationError(
            f"bundle ZIP serialization failed: {type(exc).__name__}"
        ) from None
    return buffer.getvalue()


def _write_no_replace(destination: Path, data: bytes) -> None:
    """Create a completed destination atomically without clobbering a file."""

    if destination.exists():
        raise BundleCreationError("bundle output already exists; pass replace=True to replace it")
    temporary_path: Path | None = None
    descriptor: int | None = None
    try:
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=f".{destination.name}.", suffix=".tmp", dir=destination.parent
        )
        temporary_path = Path(temporary_name)
        with os.fdopen(descriptor, "wb") as temporary_file:
            descriptor = None
            written = temporary_file.write(data)
            if written != len(data):
                raise OSError("incomplete temporary bundle write")
            temporary_file.flush()
            sync = getattr(os, "fsync", None)
            if sync is not None:
                sync(temporary_file.fileno())
            os.chmod(temporary_path, 0o600)
        # A same-directory hard link supplies no-clobber publication on both
        # POSIX and NTFS.  It either publishes the full temporary file or
        # raises FileExistsError if another writer won the race.
        os.link(temporary_path, destination)
        temporary_path.unlink()
        temporary_path = None
        _sync_directory_best_effort(destination.parent)
    except FileExistsError:
        raise BundleCreationError(
            "bundle output already exists; pass replace=True to replace it"
        ) from None
    except OSError as exc:
        raise BundleCreationError(f"atomic bundle write failed: {type(exc).__name__}") from None
    finally:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                pass
        if temporary_path is not None:
            try:
                temporary_path.unlink()
            except OSError:
                pass


def _write_bundle(destination: Path, data: bytes, *, replace: bool) -> None:
    if destination.parent.exists() and not destination.parent.is_dir():
        raise BundleCreationError("bundle output parent is not a directory")
    if not destination.parent.exists():
        raise BundleCreationError("bundle output parent does not exist")
    if replace:
        try:
            atomic_write_bytes(destination, data, mode=0o600)
        except AtomicWriteError as exc:
            raise BundleCreationError(f"atomic bundle write failed: {exc.stage}") from None
        return
    _write_no_replace(destination, data)


def _sync_directory_best_effort(directory: Path) -> None:
    """Persist completed output-directory metadata where directory fsync works."""

    if os.name == "nt":
        return
    descriptor: int | None = None
    try:
        descriptor = os.open(directory, os.O_RDONLY)
        sync = getattr(os, "fsync", None)
        if sync is not None:
            sync(descriptor)
    except OSError:
        return
    finally:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                pass


def create_bundle(  # noqa: PLR0912, PLR0913, PLR0915
    project_root: PathInput,
    manifest_path: PathInput,
    project_lock_path: PathInput,
    entry_paths: EntryPaths | None = None,
    output: PathInput | None = None,
    *,
    entries: EntryPaths | None = None,
    extension_lock_path: PathInput | None = None,
    policy_path: PathInput | None = None,
    profile: str | None = None,
    flow_version: str | None = None,
    replace: bool = False,
) -> BundleManifest:
    """Create a byte-reproducible bundle from fresh, public project inputs.

    ``entry_paths`` is normally a mapping of declared entry name to source path.
    Omit it to use every declared entry.  ``entries`` is a backwards-friendly
    spelling for callers that prefer that noun.  The function does no extension
    import and never resolves environment values; it validates the project lock
    only through its canonical public identity fields.
    """

    if output is None:
        raise BundleCreationError("bundle output path is required")
    if not isinstance(replace, bool):
        raise BundleCreationError("replace must be a boolean")
    if entry_paths is not None and entries is not None:
        raise BundleCreationError("supply either entry_paths or entries, not both")
    raw_entries = entry_paths if entry_paths is not None else entries
    try:
        root = Path(project_root).resolve(strict=True)
    except (OSError, RuntimeError, TypeError):
        raise BundleCreationError("project root cannot be resolved") from None
    if not root.is_dir():
        raise BundleCreationError("project root must be a directory")
    manifest_file, manifest_identity = _input_file(root, manifest_path, label="manifest")
    if manifest_identity != MANIFEST_MEMBER:
        raise BundleCreationError("manifest path must be flow.toml")
    manifest_bytes = _read_input(manifest_file, label="manifest")
    manifest = _canonical_manifest(manifest_bytes, error_type=BundleCreationError)
    try:
        manifest.validate_paths(root)
    except ProjectManifestError:
        raise BundleCreationError("project manifest paths are invalid") from None
    try:
        resolved_config = manifest.resolve_profile(profile)
    except ProjectManifestError:
        raise BundleCreationError("project profile is invalid") from None
    lock_file, lock_identity = _input_file(root, project_lock_path, label="project lock")
    if lock_identity != manifest.locking.path:
        raise BundleCreationError("project lock does not match flow.toml")
    lock_bytes = _read_input(lock_file, label="project lock")
    lock_raw = _strict_json_for_creation(lock_bytes, label="project lock")
    try:
        lock = ProjectLock.from_dict(lock_raw)
        lock_selection = resolve_project_selection(
            start=root,
            profile=profile,
            require_project=True,
        )
        if lock_selection.manifest_path is None or lock_selection.manifest_path != manifest_file:
            raise ProjectManifestError("bundle manifest does not match the selected project")
        lock_status = check_selected_project_lock(
            lock_selection,
            flow_version=flow_version or lock.flow_version,
        )
    except (ProjectLifecycleError, ProjectLockError, ProjectManifestError):
        raise BundleCreationError("project lock freshness cannot be validated") from None
    if not lock_status.is_fresh:
        # A bundle embeds only the selected profile's files, but its project
        # lock attests to every declared profile.  Never package a project
        # whose dormant profile evidence has drifted.
        raise BundleCreationError("project lock is stale")
    resolved_entries = _coerce_entry_paths(raw_entries, root=root, manifest=manifest)
    entry_payloads: dict[str, tuple[str, bytes]] = {}
    bundle_entries: list[BundleEntry] = []
    payloads: dict[str, bytes] = {MANIFEST_MEMBER: manifest_bytes, lock_identity: lock_bytes}
    for name, source_path, source_identity in resolved_entries:
        source_bytes = _read_input(source_path, label=f"entry {name}")
        entry_payloads[name] = (source_identity, source_bytes)
        member_path = ENTRY_MEMBER_PREFIX + source_identity
        payloads[member_path] = source_bytes
        bundle_entries.append(
            BundleEntry(
                name=name,
                source_path=source_identity,
                member_path=member_path,
                sha256=_sha256(source_bytes),
                size=len(source_bytes),
            )
        )
    extension_input = _optional_input(
        root,
        extension_lock_path,
        label="extension lock",
        expected_identity=resolved_config.extensions.lockfile,
    )
    extension: BundleFile | None = None
    if extension_input is not None:
        extension_file, extension_identity = extension_input
        extension_bytes = _read_input(extension_file, label="extension lock")
        _validate_extension_lock_bytes(
            extension_bytes,
            sources=resolved_config.extensions.sources,
            error_type=BundleCreationError,
        )
        extension = _file_record(extension_identity, extension_bytes)
        payloads[extension_identity] = extension_bytes
    if resolved_config.extensions.sources and extension is None:
        raise BundleCreationError(
            "project declares extension sources but no extension lock is available"
        )
    policy_input = _optional_input(
        root,
        policy_path,
        label="policy",
        expected_identity=resolved_config.policy_path,
    )
    policy: BundleFile | None = None
    if policy_input is not None:
        policy_file, policy_identity = policy_input
        policy_bytes = _read_input(policy_file, label="policy")
        _validate_policy_bytes(
            policy_bytes,
            path=policy_identity,
            error_type=BundleCreationError,
        )
        policy = _file_record(policy_identity, policy_bytes)
        payloads[policy_identity] = policy_bytes
    elif resolved_config.policy_path is not None:
        raise BundleCreationError("project declares a policy but no policy file is available")
    lock_flow_version = _validate_lock_digest(
        lock_raw,
        manifest=manifest,
        manifest_bytes=manifest_bytes,
        entries=entry_payloads,
        extension=extension,
        extension_sources=resolved_config.extensions.sources,
        policy=policy,
        profile=resolved_config.profile,
        error_type=BundleCreationError,
    )
    if flow_version is not None and flow_version != lock_flow_version:
        raise BundleCreationError("flow_version does not match the fresh project lock")
    file_index = FileIndex(
        files=tuple(
            FileIndexEntry(path=name, sha256=_sha256(data), size=len(data))
            for name, data in sorted(payloads.items())
        )
    )
    file_index_bytes = file_index.to_json_bytes()
    bundle_manifest = BundleManifest(
        flow_version=lock_flow_version,
        project_name=manifest.project.name,
        project_version=manifest.project.version,
        project_lock=_file_record(lock_identity, lock_bytes),
        entries=tuple(bundle_entries),
        extension_lock=extension,
        policy=policy,
        profile=resolved_config.profile,
        file_index_sha256=_sha256(file_index_bytes),
    )
    members = dict(payloads)
    members[BUNDLE_FILES_MEMBER] = file_index_bytes
    members[BUNDLE_MANIFEST_MEMBER] = bundle_manifest.to_json_bytes()
    if len(members) > MAX_MEMBER_COUNT:
        raise BundleCreationError("bundle exceeds the member-count limit")
    if sum(len(data) for data in members.values()) > MAX_TOTAL_UNCOMPRESSED_SIZE:
        raise BundleCreationError("bundle exceeds the uncompressed-size limit")
    _write_bundle(Path(output), _build_zip_bytes(members), replace=replace)
    return bundle_manifest


def _strict_json_for_creation(data: bytes, *, label: str) -> Mapping[str, object]:
    try:
        return _strict_json(data, label=label)
    except BundleVerificationError as exc:
        raise BundleCreationError(str(exc)) from None


def _zip_info_name(info: zipfile.ZipInfo) -> str:
    raw_name = getattr(info, "orig_filename", info.filename)
    if not isinstance(raw_name, str):
        raise BundleVerificationError("ZIP member name is invalid")
    return raw_name


def _validate_zip_infos(  # noqa: PLR0912, PLR0915
    archive: zipfile.ZipFile,
) -> tuple[dict[str, zipfile.ZipInfo], int]:
    if archive.comment:
        raise BundleVerificationError("bundle ZIP comment is not permitted")
    infos = archive.infolist()
    if not infos:
        raise BundleVerificationError("bundle archive is empty")
    if len(infos) > MAX_MEMBER_COUNT:
        raise BundleVerificationError("bundle exceeds the member-count limit")
    raw_names: set[str] = set()
    normalized_names: set[str] = set()
    casefolded_names: set[str] = set()
    result: dict[str, zipfile.ZipInfo] = {}
    total_size = 0
    for info in infos:
        raw_name = _zip_info_name(info)
        if raw_name in raw_names:
            raise BundleVerificationError("bundle contains duplicate raw member names")
        raw_names.add(raw_name)
        name = _member_path(raw_name, label="ZIP member", error_type=BundleVerificationError)
        normalized = unicodedata.normalize("NFC", name)
        if normalized in normalized_names:
            raise BundleVerificationError("bundle contains duplicate normalized member names")
        normalized_names.add(normalized)
        casefolded = normalized.casefold()
        if casefolded in casefolded_names:
            raise BundleVerificationError("bundle contains casefolded member-name collisions")
        casefolded_names.add(casefolded)
        if info.filename != raw_name or "\x00" in raw_name:
            raise BundleVerificationError("ZIP member name is ambiguous")
        if info.is_dir() or raw_name.endswith("/"):
            raise BundleVerificationError("bundle directory members are not permitted")
        if info.flag_bits & 0x1:
            raise BundleVerificationError("encrypted bundle members are not permitted")
        if info.flag_bits & ~0x800:
            raise BundleVerificationError("bundle member has unsupported ZIP flags")
        if info.compress_type != zipfile.ZIP_STORED:
            raise BundleVerificationError("bundle member uses unsupported compression")
        if info.date_time != FIXED_ZIP_DATE_TIME:
            raise BundleVerificationError("bundle member timestamp is not normalized")
        if info.create_system != 3:
            raise BundleVerificationError("bundle member platform metadata is not normalized")
        if info.external_attr != REGULAR_FILE_MODE << 16:
            raise BundleVerificationError("bundle member is not a normalized regular file")
        mode = info.external_attr >> 16
        if stat.S_IFMT(mode) != stat.S_IFREG:
            raise BundleVerificationError("bundle symlink or special-file member is not permitted")
        if info.internal_attr != 0 or info.extra or info.comment:
            raise BundleVerificationError("bundle member metadata is not normalized")
        if info.file_size < 0 or info.compress_size < 0 or info.file_size > MAX_MEMBER_SIZE:
            raise BundleVerificationError("bundle member exceeds the size limit")
        if info.file_size > MAX_COMPRESSION_RATIO * max(info.compress_size, 1):
            raise BundleVerificationError("bundle member exceeds the compression-ratio limit")
        total_size += info.file_size
        if total_size > MAX_TOTAL_UNCOMPRESSED_SIZE:
            raise BundleVerificationError("bundle exceeds the uncompressed-size limit")
        result[name] = info
    return result, total_size


def _read_member(archive: zipfile.ZipFile, info: zipfile.ZipInfo) -> bytes:
    try:
        with archive.open(info, mode="r") as member:
            data = member.read(MAX_MEMBER_SIZE + 1)
    except (EOFError, OSError, RuntimeError, zipfile.BadZipFile, NotImplementedError) as exc:
        raise BundleVerificationError(
            f"bundle member cannot be read: {type(exc).__name__}"
        ) from None
    if len(data) != info.file_size or len(data) > MAX_MEMBER_SIZE:
        raise BundleVerificationError("bundle member size does not match ZIP metadata")
    return data


def _index_record(index: Mapping[str, FileIndexEntry], record: BundleFile, *, label: str) -> None:
    indexed = index.get(record.path)
    if indexed is None:
        raise BundleVerificationError(f"{label} is missing from the file index")
    if indexed.sha256 != record.sha256 or indexed.size != record.size:
        raise BundleVerificationError(f"{label} does not match its file-index identity")


def _validate_bundle_structure(  # noqa: PLR0912
    bundle_manifest: BundleManifest,
    file_index: FileIndex,
    infos: Mapping[str, zipfile.ZipInfo],
    payloads: Mapping[str, bytes],
) -> None:
    index_by_path = {item.path: item for item in file_index.files}
    expected_payloads = {MANIFEST_MEMBER, bundle_manifest.project_lock.path}
    expected_payloads.update(entry.member_path for entry in bundle_manifest.entries)
    if bundle_manifest.extension_lock is not None:
        expected_payloads.add(bundle_manifest.extension_lock.path)
    if bundle_manifest.policy is not None:
        expected_payloads.add(bundle_manifest.policy.path)
    if set(index_by_path) != expected_payloads:
        raise BundleVerificationError(
            "file index does not declare exactly the bundle payload members"
        )
    expected_members = expected_payloads | {BUNDLE_MANIFEST_MEMBER, BUNDLE_FILES_MEMBER}
    if set(infos) != expected_members:
        raise BundleVerificationError("bundle contains missing or undeclared members")
    for index_entry in file_index.files:
        data = payloads.get(index_entry.path)
        if data is None:
            raise BundleVerificationError("file-index member was not read")
        if len(data) != index_entry.size or _sha256(data) != index_entry.sha256:
            raise BundleVerificationError("file-index digest mismatch")
        info = infos[index_entry.path]
        if info.file_size != index_entry.size:
            raise BundleVerificationError("file-index size does not match ZIP metadata")
    _index_record(index_by_path, bundle_manifest.project_lock, label="project lock")
    for entry in bundle_manifest.entries:
        indexed = index_by_path.get(entry.member_path)
        if indexed is None:
            raise BundleVerificationError("bundle entry is missing from the file index")
        if indexed.sha256 != entry.sha256 or indexed.size != entry.size:
            raise BundleVerificationError("bundle entry does not match its file-index identity")
    if bundle_manifest.extension_lock is not None:
        _index_record(index_by_path, bundle_manifest.extension_lock, label="extension lock")
    if bundle_manifest.policy is not None:
        _index_record(index_by_path, bundle_manifest.policy, label="policy")


def _validate_embedded_project(  # noqa: PLR0912 - explicit artifact consistency checks
    bundle_manifest: BundleManifest,
    payloads: Mapping[str, bytes],
) -> None:
    manifest = _canonical_manifest(payloads[MANIFEST_MEMBER], error_type=BundleVerificationError)
    try:
        resolved_config = manifest.resolve_profile(bundle_manifest.profile)
    except ProjectManifestError:
        raise BundleVerificationError("bundle profile does not match flow.toml") from None
    if resolved_config.profile != bundle_manifest.profile:
        raise BundleVerificationError("bundle profile does not match flow.toml")
    if (
        manifest.project.name != bundle_manifest.project_name
        or manifest.project.version != bundle_manifest.project_version
    ):
        raise BundleVerificationError("bundle project identity does not match flow.toml")
    bundled_entries = tuple((entry.name, entry.source_path) for entry in bundle_manifest.entries)
    if bundled_entries != manifest.entries:
        raise BundleVerificationError("bundle entries do not match flow.toml")
    if bundle_manifest.project_lock.path != manifest.locking.path:
        raise BundleVerificationError("bundle project lock path does not match flow.toml")
    if bundle_manifest.extension_lock is not None:
        if bundle_manifest.extension_lock.path != resolved_config.extensions.lockfile:
            raise BundleVerificationError("bundle extension lock path does not match flow.toml")
    elif resolved_config.extensions.sources:
        raise BundleVerificationError("bundle omits the declared extension lock")
    if bundle_manifest.policy is None:
        if resolved_config.policy_path is not None:
            raise BundleVerificationError("bundle omits the declared policy")
    elif bundle_manifest.policy.path != resolved_config.policy_path:
        raise BundleVerificationError("bundle policy path does not match flow.toml")
    for entry in bundle_manifest.entries:
        try:
            decode_utf8_source(payloads[entry.member_path])
        except PortabilityError:
            raise BundleVerificationError("bundle entry is not valid UTF-8") from None
    if bundle_manifest.extension_lock is not None:
        _validate_extension_lock_bytes(
            payloads[bundle_manifest.extension_lock.path],
            sources=resolved_config.extensions.sources,
            error_type=BundleVerificationError,
        )
    if bundle_manifest.policy is not None:
        _validate_policy_bytes(
            payloads[bundle_manifest.policy.path],
            path=bundle_manifest.policy.path,
            error_type=BundleVerificationError,
        )
    entry_payloads = {
        entry.name: (entry.source_path, payloads[entry.member_path])
        for entry in bundle_manifest.entries
    }
    extension = bundle_manifest.extension_lock
    policy = bundle_manifest.policy
    lock_raw = _strict_json(payloads[bundle_manifest.project_lock.path], label="project lock")
    lock_version = _validate_lock_digest(
        lock_raw,
        manifest=manifest,
        manifest_bytes=payloads[MANIFEST_MEMBER],
        entries=entry_payloads,
        extension=extension,
        extension_sources=resolved_config.extensions.sources,
        policy=policy,
        profile=resolved_config.profile,
        error_type=BundleVerificationError,
    )
    if lock_version != bundle_manifest.flow_version:
        raise BundleVerificationError("bundle Flow version does not match project lock")


def verify_bundle(path: PathInput) -> BundleInspection:
    """Verify a bundle without extraction, execution, imports, or secret resolution."""

    try:
        bundle_path = Path(path)
    except TypeError:
        raise BundleVerificationError("bundle path is not valid") from None
    try:
        with zipfile.ZipFile(bundle_path, mode="r") as archive:
            infos, total_size = _validate_zip_infos(archive)
            if BUNDLE_MANIFEST_MEMBER not in infos or BUNDLE_FILES_MEMBER not in infos:
                raise BundleVerificationError("bundle is missing required metadata members")
            manifest_bytes = _read_member(archive, infos[BUNDLE_MANIFEST_MEMBER])
            index_bytes = _read_member(archive, infos[BUNDLE_FILES_MEMBER])
            raw_manifest = _strict_json(manifest_bytes, label="bundle manifest")
            raw_index = _strict_json(index_bytes, label="bundle file index")
            bundle_manifest = BundleManifest.from_dict(raw_manifest)
            file_index = FileIndex.from_dict(raw_index)
            if bundle_manifest.file_index_path != BUNDLE_FILES_MEMBER:
                raise BundleVerificationError("bundle manifest file-index path is invalid")
            if bundle_manifest.file_index_sha256 != _sha256(index_bytes):
                raise BundleVerificationError("bundle file-index digest mismatch")
            payloads = {
                index_entry.path: _read_member(archive, infos[index_entry.path])
                for index_entry in file_index.files
                if index_entry.path in infos
            }
            _validate_bundle_structure(bundle_manifest, file_index, infos, payloads)
            _validate_embedded_project(bundle_manifest, payloads)
            return BundleInspection(
                manifest=bundle_manifest,
                file_index=file_index,
                member_count=len(infos),
                total_uncompressed_size=total_size,
            )
    except BundleVerificationError:
        raise
    except (FileNotFoundError, IsADirectoryError):
        raise BundleVerificationError("bundle file does not exist") from None
    except (
        OSError,
        RuntimeError,
        UnicodeDecodeError,
        ValueError,
        zipfile.BadZipFile,
        zipfile.LargeZipFile,
    ) as exc:
        raise BundleVerificationError(f"bundle cannot be opened: {type(exc).__name__}") from None


def inspect_bundle(path: PathInput) -> BundleInspection:
    """Return verified public bundle metadata using the same safe verifier."""

    return verify_bundle(path)


__all__ = [
    "BUNDLE_FILES_MEMBER",
    "BUNDLE_MANIFEST_MEMBER",
    "BUNDLE_SCHEMA_VERSION",
    "ENTRY_MEMBER_PREFIX",
    "FILE_INDEX_SCHEMA_VERSION",
    "FIXED_ZIP_DATE_TIME",
    "MANIFEST_MEMBER",
    "MAX_COMPRESSION_RATIO",
    "MAX_MEMBER_COUNT",
    "MAX_MEMBER_SIZE",
    "MAX_TOTAL_UNCOMPRESSED_SIZE",
    "REGULAR_FILE_MODE",
    "BundleCreationError",
    "BundleEntry",
    "BundleError",
    "BundleFile",
    "BundleInspection",
    "BundleManifest",
    "BundleVerificationError",
    "FileIndex",
    "FileIndexEntry",
    "create_bundle",
    "inspect_bundle",
    "verify_bundle",
]
