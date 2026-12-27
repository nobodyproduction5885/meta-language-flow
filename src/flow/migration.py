"""Strict, non-executing migration from legacy Flow project configuration.

Only ``flow.json``, ``flow.yaml``, and ``flow.yml`` are legacy migration
inputs.  The normal project loader deliberately does not use this module: a
migration is an explicit, inspectable conversion to schema-1.0 ``flow.toml``.

The public report is intentionally safe to print or serialize.  It records
digests and field identities, never legacy literal secret values.  Calling the
report builder is read-only; the separate write helper is the sole operation
that changes the filesystem.
"""

from __future__ import annotations

import hashlib
import importlib
import json
import math
import os
import re
import tempfile
import tomllib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final, Literal, cast

from .atomic import AtomicWriteError, atomic_write_bytes, canonical_json_bytes
from .extensions.lock import ExtensionSource
from .project_manifest import (
    DEFAULT_EXTENSION_LOCK_FILENAME,
    DEFAULT_PROJECT_LOCK_FILENAME,
    MANIFEST_FILENAME,
    MANIFEST_SCHEMA_VERSION,
    ProjectManifest,
    ProjectManifestError,
)

MIGRATION_SCHEMA_VERSION: Final = "1.0"
LEGACY_FILENAMES: Final[tuple[str, ...]] = ("flow.json", "flow.yaml", "flow.yml")
MIGRATION_BACKUP_SUFFIX: Final = ".migration-backup"

_SHA256_RE: Final = re.compile(r"^[0-9a-f]{64}$")
_PROJECT_NAME_RE: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_ENV_NAME_RE: Final = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_IDENTIFIER_RE: Final = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*$")
_SECRET_NAME_RE: Final = re.compile(
    r"(?:^|_)(?:API_?KEY|AUTH|CREDENTIAL|PASSWORD|PRIVATE_?KEY|SECRET|TOKEN)(?:_|$)",
    re.IGNORECASE,
)
# A bare legacy scalar gives the migration no trustworthy classification.  Keep
# only the small set of conventional, non-credential operational settings as
# literals.  Everything else is converted to a required secret reference unless
# the legacy mapping explicitly declared ``secret = false``.  This is deliberately
# conservative: a migration must never make a plausible credential printable in
# a proposed canonical manifest merely because its name evades a heuristic such
# as ``DATABASE_URL`` or ``ACCESS_KEY``.
_PUBLIC_LITERAL_ENV_NAMES: Final[frozenset[str]] = frozenset(
    {
        "CI",
        "DEBUG",
        "ENV",
        "ENVIRONMENT",
        "LANG",
        "LANGUAGE",
        "LOCALE",
        "LOG_FORMAT",
        "LOG_LEVEL",
        "MODE",
        "PORT",
        "REGION",
        "TIMEZONE",
        "TZ",
    }
)
_PUBLIC_LITERAL_ENV_SUFFIXES: Final[tuple[str, ...]] = (
    "_DEBUG",
    "_ENV",
    "_ENVIRONMENT",
    "_LOG_FORMAT",
    "_LOG_LEVEL",
    "_MODE",
    "_PORT",
    "_REGION",
)

_TOP_LEVEL_KEYS: Final[frozenset[str]] = frozenset(
    {
        "default_entry",
        "default_profile",
        "description",
        "entries",
        "entry",
        "entrypoint",
        "env",
        "environment",
        "extensions",
        "flow_file",
        "locking",
        "metadata",
        "name",
        "policy",
        "profiles",
        "runtime",
        "version",
    }
)
_PROFILE_KEYS: Final[frozenset[str]] = frozenset(
    {
        "default_entry",
        "description",
        "env",
        "environment",
        "extensions",
        "extends",
        "metadata",
        "name",
        "policy",
        "runtime",
    }
)
_ENVIRONMENT_KEYS: Final[frozenset[str]] = frozenset(
    {"from_env", "required", "secret", "value"}
)
_EXTENSION_KEYS: Final[frozenset[str]] = frozenset({"lockfile", "modules", "sources"})
_RUNTIME_KEYS: Final[frozenset[str]] = frozenset(
    {"observability_host", "observability_port", "shell_timeout", "working_dir"}
)

DiagnosticSeverity = Literal["error", "info", "warning"]


class MigrationError(ValueError):
    """A bounded migration failure that excludes legacy configuration values."""

    def __init__(
        self,
        category: str,
        *,
        exception_type: str | None = None,
    ) -> None:
        self.category = category
        self.exception_type = exception_type
        details = [f"category={category}"]
        if exception_type is not None:
            details.append(f"exception_type={exception_type}")
        guidance = ""
        if category == "yaml-optional-dependency-required":
            guidance = "; install PyYAML (for example: flow-lang[formats])"
        super().__init__("Migration error (" + ", ".join(details) + ")" + guidance)

    def to_dict(self) -> dict[str, str | None]:
        """Return a deterministic public representation of the bounded failure."""

        return {"category": self.category, "exception_type": self.exception_type}


@dataclass(frozen=True)
class MigrationDiagnostic:
    """One safe, deterministic diagnostic from a legacy-to-canonical mapping."""

    code: str
    severity: DiagnosticSeverity
    field: str | None = None

    @classmethod
    def from_dict(cls, raw: Mapping[str, object]) -> MigrationDiagnostic:
        if set(raw) != {"code", "field", "severity"}:
            raise MigrationError("malformed-diagnostic")
        code = raw["code"]
        severity = raw["severity"]
        field = raw["field"]
        if not isinstance(code, str) or not code:
            raise MigrationError("malformed-diagnostic")
        if severity not in {"error", "info", "warning"}:
            raise MigrationError("malformed-diagnostic")
        if field is not None and (not isinstance(field, str) or not field):
            raise MigrationError("malformed-diagnostic")
        return cls(
            code=code,
            severity=severity,
            field=field,
        )

    @property
    def message(self) -> str:
        """Return a stable explanation that never interpolates legacy values."""

        messages = {
            "ambiguous-entry": "Multiple legacy entry candidates require an explicit choice.",
            "ambiguous-literal-redacted": (
                "A legacy environment literal with unknown sensitivity was replaced with an "
                "environment reference."
            ),
            "canonical-output-ready": "A schema-1.0 canonical manifest was generated.",
            "canonical-validation-failed": "The proposed manifest is not valid schema-1.0 data.",
            "entry-validation-failed": "A proposed entry is not a confined UTF-8 regular file.",
            "invalid-field": "A legacy field has an unsupported type or value.",
            "legacy-locking-disabled": (
                "The migrated project keeps lock enforcement disabled for compatibility."
            ),
            "legacy-project-name-normalized": (
                "The legacy project name was normalized for schema-1.0."
            ),
            "missing-entry": "No unambiguous legacy Flow entry could be found.",
            "profile-environment-unset": (
                "A legacy profile unsets an environment variable, which schema-1.0 does not model."
            ),
            "secret-literal-redacted": (
                "A probable secret literal was replaced with an environment reference."
            ),
            "unsupported-field": "A legacy field cannot be represented without changing behavior.",
        }
        return messages.get(self.code, "Migration diagnostic.")

    def to_dict(self) -> dict[str, str | None]:
        return {"code": self.code, "field": self.field, "severity": self.severity}

    def to_json(self) -> str:
        return canonical_json_bytes(self.to_dict()).decode("utf-8")


@dataclass(frozen=True)
class _MigrationWriteContext:
    """Private provenance retained only by a freshly built report.

    Public migration JSON deliberately contains basename-only identities so it
    cannot disclose checkout paths.  It therefore cannot safely reconstitute a
    filesystem authority.  A report parsed from that public JSON is useful for
    inspection, but it must never be accepted as authorization to write.
    """

    source_path: Path
    target_path: Path
    source_sha256: str
    canonical_sha256: str


@dataclass(frozen=True)
class MigrationReport:
    """A read-only proposed conversion and its safe diagnostics.

    ``canonical_toml`` and ``canonical_sha256`` are ``None`` whenever the
    report contains an error.  Warnings, including secret redaction notices,
    do not prevent an explicit write.
    """

    source_path: Path
    source_format: Literal["json", "yaml"]
    source_sha256: str
    target_path: Path
    canonical_toml: str | None
    canonical_sha256: str | None
    diagnostics: tuple[MigrationDiagnostic, ...]
    schema_version: str = MIGRATION_SCHEMA_VERSION
    _write_context: _MigrationWriteContext | None = field(
        default=None,
        repr=False,
        compare=False,
    )

    @property
    def has_errors(self) -> bool:
        return any(item.severity == "error" for item in self.diagnostics)

    @property
    def can_write(self) -> bool:
        return not self.has_errors and self.canonical_toml is not None

    @classmethod
    def from_dict(cls, raw: Mapping[str, object]) -> MigrationReport:  # noqa: PLR0912
        """Restore a public report for inspection, never for filesystem writes."""
        expected = {
            "can_write",
            "canonical_toml",
            "diagnostics",
            "schema_version",
            "source",
            "target",
        }
        if set(raw) != expected or raw.get("schema_version") != MIGRATION_SCHEMA_VERSION:
            raise MigrationError("malformed-report")
        source = _required_mapping(raw.get("source"), category="malformed-report")
        target = _required_mapping(raw.get("target"), category="malformed-report")
        if set(source) != {"format", "path", "sha256"} or set(target) != {"path", "sha256"}:
            raise MigrationError("malformed-report")
        source_format = source["format"]
        source_path = source["path"]
        source_sha256 = source["sha256"]
        target_path = target["path"]
        canonical_sha256 = target["sha256"]
        canonical_toml = raw["canonical_toml"]
        diagnostics_raw = raw["diagnostics"]
        if source_format not in {"json", "yaml"}:
            raise MigrationError("malformed-report")
        if not isinstance(source_path, str) or not source_path:
            raise MigrationError("malformed-report")
        if not isinstance(target_path, str) or not target_path:
            raise MigrationError("malformed-report")
        if not isinstance(source_sha256, str) or not _is_sha256(source_sha256):
            raise MigrationError("malformed-report")
        if canonical_toml is not None and not isinstance(canonical_toml, str):
            raise MigrationError("malformed-report")
        if canonical_toml is None:
            if canonical_sha256 is not None:
                raise MigrationError("malformed-report")
        else:
            if not isinstance(canonical_sha256, str) or not _is_sha256(canonical_sha256):
                raise MigrationError("malformed-report")
            if _sha256_text(canonical_toml) != canonical_sha256:
                raise MigrationError("malformed-report")
        if isinstance(diagnostics_raw, (str, bytes)) or not isinstance(diagnostics_raw, Sequence):
            raise MigrationError("malformed-report")
        diagnostics = tuple(
            MigrationDiagnostic.from_dict(_required_mapping(item, category="malformed-report"))
            for item in diagnostics_raw
        )
        report = cls(
            source_path=Path(source_path),
            source_format=source_format,
            source_sha256=source_sha256,
            target_path=Path(target_path),
            canonical_toml=canonical_toml,
            canonical_sha256=canonical_sha256,
            diagnostics=_sorted_diagnostics(diagnostics),
            _write_context=None,
        )
        if raw["can_write"] is not report.can_write:
            raise MigrationError("malformed-report")
        return report

    def to_dict(self) -> dict[str, object]:
        return {
            "can_write": self.can_write,
            "canonical_toml": self.canonical_toml,
            "diagnostics": [item.to_dict() for item in self.diagnostics],
            "schema_version": self.schema_version,
            "source": {
                "format": self.source_format,
                "path": _display_path(self.source_path),
                "sha256": self.source_sha256,
            },
            "target": {
                "path": _display_path(self.target_path),
                "sha256": self.canonical_sha256,
            },
        }

    def to_json(self) -> str:
        return canonical_json_bytes(self.to_dict()).decode("utf-8")


@dataclass(frozen=True)
class MigrationWriteResult:
    """The bounded public result of an explicitly authorized migration write."""

    source_path: Path
    target_path: Path
    backup_path: Path | None

    @classmethod
    def from_dict(cls, raw: Mapping[str, object]) -> MigrationWriteResult:
        if set(raw) != {"backup_path", "source_path", "target_path"}:
            raise MigrationError("malformed-write-result")
        source = raw["source_path"]
        target = raw["target_path"]
        backup = raw["backup_path"]
        if not isinstance(source, str) or not source or not isinstance(target, str) or not target:
            raise MigrationError("malformed-write-result")
        if backup is not None and (not isinstance(backup, str) or not backup):
            raise MigrationError("malformed-write-result")
        return cls(
            source_path=Path(source),
            target_path=Path(target),
            backup_path=Path(backup) if backup else None,
        )

    def to_dict(self) -> dict[str, str | None]:
        return {
            "backup_path": (
                _display_path(self.backup_path) if self.backup_path is not None else None
            ),
            "source_path": _display_path(self.source_path),
            "target_path": _display_path(self.target_path),
        }

    def to_json(self) -> str:
        return canonical_json_bytes(self.to_dict()).decode("utf-8")


@dataclass(frozen=True)
class _LegacySource:
    path: Path
    format: Literal["json", "yaml"]
    sha256: str
    mapping: Mapping[str, object]


@dataclass
class _MigrationBuilder:
    source: _LegacySource
    diagnostics: list[MigrationDiagnostic]

    @property
    def root(self) -> Path:
        return self.source.path.parent

    def add(self, code: str, severity: DiagnosticSeverity, field: str | None = None) -> None:
        self.diagnostics.append(MigrationDiagnostic(code=code, severity=severity, field=field))

    @property
    def has_errors(self) -> bool:
        return any(item.severity == "error" for item in self.diagnostics)


class _DuplicateKeyError(ValueError):
    """Private parser sentinel used to avoid permissive duplicate-key behavior."""


def discover_legacy_config(start: str | Path | None = None) -> Path:
    """Find one legacy JSON/YAML configuration without treating TOML as legacy.

    The nearest directory containing exactly one legacy candidate wins.  More
    than one legacy candidate in that directory is deliberately ambiguous
    rather than selected by an accidental loader-precedence rule.
    """

    initial = Path.cwd() if start is None else Path(start)
    try:
        resolved = initial.resolve()
    except (OSError, RuntimeError) as exc:
        raise MigrationError("invalid-start", exception_type=type(exc).__name__) from None
    if resolved.is_file():
        if resolved.name not in LEGACY_FILENAMES:
            raise MigrationError("unsupported-legacy-source")
        return resolved
    for directory in (resolved, *resolved.parents):
        candidates = tuple(
            candidate for name in LEGACY_FILENAMES if (candidate := directory / name).is_file()
        )
        if len(candidates) > 1:
            raise MigrationError("ambiguous-legacy-config")
        if candidates:
            return candidates[0]
    raise MigrationError("missing-legacy-config")


def build_migration_report(start: str | Path | None = None) -> MigrationReport:
    """Read and map a legacy project without importing code or writing files."""

    source = _load_legacy_source(discover_legacy_config(start))
    builder = _MigrationBuilder(source=source, diagnostics=[])
    raw = source.mapping
    _record_unknown_top_level_fields(builder, raw)
    manifest = _map_manifest(builder, raw)
    canonical_toml: str | None = None
    canonical_sha256: str | None = None
    if manifest is not None:
        try:
            manifest.validate_paths(builder.root)
        except ProjectManifestError:
            builder.add("entry-validation-failed", "error")
        if not builder.has_errors:
            canonical_toml = manifest.to_toml()
            canonical_sha256 = _sha256_text(canonical_toml)
            builder.add("canonical-output-ready", "info")
    return MigrationReport(
        source_path=source.path,
        source_format=source.format,
        source_sha256=source.sha256,
        target_path=source.path.parent / MANIFEST_FILENAME,
        canonical_toml=canonical_toml,
        canonical_sha256=canonical_sha256,
        diagnostics=_sorted_diagnostics(builder.diagnostics),
        _write_context=(
            _MigrationWriteContext(
                source_path=source.path,
                target_path=source.path.parent / MANIFEST_FILENAME,
                source_sha256=source.sha256,
                canonical_sha256=canonical_sha256,
            )
            if canonical_toml is not None and canonical_sha256 is not None
            else None
        ),
    )


def write_migration(  # noqa: PLR0912
    report: MigrationReport, *, replace: bool = False
) -> MigrationWriteResult:
    """Atomically write an approved report, optionally backing up ``flow.toml``.

    A report is never written when it has migration errors.  If a canonical
    manifest already exists, ``replace=True`` is required and the exact prior
    bytes are saved as ``flow.toml.migration-backup`` before replacement.  An
    existing deterministic backup is never overwritten.
    """

    if not isinstance(report, MigrationReport):
        raise MigrationError("migration-report-required")
    if not isinstance(replace, bool):
        raise MigrationError("invalid-replace-option")
    source_path, target, canonical_bytes = _validate_write_report(report)
    backup: Path | None = None
    backup_created = False
    try:
        exists = target.exists() or target.is_symlink()
    except OSError as exc:
        raise MigrationError("cannot-inspect-target", exception_type=type(exc).__name__) from None
    if exists:
        if not replace:
            raise MigrationError("existing-manifest")
        try:
            if target.is_symlink() or not target.is_file():
                raise MigrationError("existing-manifest-not-file")
            previous_bytes = target.read_bytes()
        except MigrationError:
            raise
        except OSError as exc:
            raise MigrationError("cannot-read-target", exception_type=type(exc).__name__) from None
        backup = target.with_name(target.name + MIGRATION_BACKUP_SUFFIX)
        try:
            _atomic_write_no_replace(
                backup,
                previous_bytes,
                existing_category="existing-migration-backup",
                failure_category="backup-write-failed",
            )
            backup_created = True
            # ``--replace`` authorizes replacing the exact regular file that
            # was backed up, not an arbitrary file that appeared meanwhile.
            if target.is_symlink() or not target.is_file() or target.read_bytes() != previous_bytes:
                raise MigrationError("target-changed-during-migration")
            atomic_write_bytes(target, canonical_bytes, mode=0o600)
        except MigrationError:
            if backup_created and _remove_created_backup(backup, previous_bytes):
                backup = None
            raise
        except AtomicWriteError as exc:
            cleanup_succeeded = not backup_created or _remove_created_backup(backup, previous_bytes)
            category = (
                "manifest-write-failed"
                if cleanup_succeeded
                else "manifest-write-failed-backup-retained"
            )
            raise MigrationError(category, exception_type=type(exc).__name__) from None
        except OSError as exc:
            cleanup_succeeded = not backup_created or _remove_created_backup(backup, previous_bytes)
            category = (
                "manifest-write-failed"
                if cleanup_succeeded
                else "manifest-write-failed-backup-retained"
            )
            raise MigrationError(category, exception_type=type(exc).__name__) from None
    else:
        _atomic_write_no_replace(
            target,
            canonical_bytes,
            existing_category="existing-manifest",
            failure_category="manifest-write-failed",
        )
    return MigrationWriteResult(
        source_path=source_path,
        target_path=target,
        backup_path=backup,
    )


def _validate_write_report(report: MigrationReport) -> tuple[Path, Path, bytes]:
    """Return current, root-bound inputs for one authorized migration write."""

    if not report.can_write or report.canonical_toml is None or report.canonical_sha256 is None:
        raise MigrationError("migration-not-ready")
    context = report._write_context
    if context is None:
        raise MigrationError("unbound-migration-report")
    try:
        source_path = report.source_path.resolve(strict=True)
        source_parent = source_path.parent.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise MigrationError("cannot-inspect-source", exception_type=type(exc).__name__) from None
    target = source_parent / MANIFEST_FILENAME
    if (
        source_path != context.source_path
        or report.target_path != context.target_path
        or target != context.target_path
        or report.source_sha256 != context.source_sha256
        or report.canonical_sha256 != context.canonical_sha256
        or source_path.name not in LEGACY_FILENAMES
    ):
        raise MigrationError("migration-report-provenance-mismatch")
    try:
        source_bytes = source_path.read_bytes()
    except OSError as exc:
        raise MigrationError("cannot-read-source", exception_type=type(exc).__name__) from None
    if hashlib.sha256(source_bytes).hexdigest() != report.source_sha256:
        raise MigrationError("stale-legacy-source")
    if _sha256_text(report.canonical_toml) != report.canonical_sha256:
        raise MigrationError("migration-report-provenance-mismatch")
    try:
        parsed = tomllib.loads(report.canonical_toml)
        canonical_mapping = _required_mapping(parsed, category="invalid-canonical-output")
        manifest = ProjectManifest.from_dict(canonical_mapping)
        manifest.validate_paths(source_parent)
        if manifest.to_toml() != report.canonical_toml:
            raise ProjectManifestError("canonical serializer mismatch")
    except (ProjectManifestError, tomllib.TOMLDecodeError, TypeError, ValueError):
        raise MigrationError("canonical-validation-failed") from None
    return source_path, target, report.canonical_toml.encode("utf-8")


def _atomic_write_no_replace(
    destination: Path,
    data: bytes,
    *,
    existing_category: str,
    failure_category: str,
) -> None:
    """Publish complete bytes only if *destination* did not already exist.

    A hard-link claim of a same-directory temporary file gives the no-clobber
    branch an atomic ``O_EXCL``-like publish step without exposing a partial
    target.  It is intentionally local to migration because a replacement is
    still appropriate for the separately authorized lock/receipt writers.
    """

    temporary_path: Path | None = None
    descriptor: int | None = None
    try:
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=f".{destination.name}.",
            suffix=".tmp",
            dir=destination.parent,
        )
        temporary_path = Path(temporary_name)
        with os.fdopen(descriptor, "wb") as temporary_file:
            descriptor = None
            written = temporary_file.write(data)
            if written != len(data):
                raise OSError("incomplete temporary-file write")
            temporary_file.flush()
            os.fsync(temporary_file.fileno())
        os.chmod(temporary_path, 0o600)
        try:
            os.link(temporary_path, destination)
        except FileExistsError:
            raise MigrationError(existing_category) from None
        try:
            temporary_path.unlink()
        except OSError:
            # The destination is already complete and durable enough to return
            # success.  Preserve no-clobber semantics instead of reporting a
            # false failure after publication.
            pass
        temporary_path = None
        _sync_directory_best_effort(destination.parent)
    except MigrationError:
        raise
    except OSError as exc:
        raise MigrationError(failure_category, exception_type=type(exc).__name__) from None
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


def _remove_created_backup(backup: Path | None, expected_bytes: bytes) -> bool:
    """Remove only the backup created by this invocation after target failure."""

    if backup is None:
        return True
    try:
        if backup.is_symlink() or not backup.is_file() or backup.read_bytes() != expected_bytes:
            return False
        backup.unlink()
    except OSError:
        return False
    return True


def _sync_directory_best_effort(directory: Path) -> None:
    """Persist a completed directory entry where the platform supports it."""

    if os.name == "nt":
        return
    descriptor: int | None = None
    try:
        descriptor = os.open(directory, os.O_RDONLY)
        os.fsync(descriptor)
    except OSError:
        return
    finally:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                pass


def migrate_project(
    start: str | Path | None = None,
    *,
    write: bool = False,
    replace: bool = False,
) -> MigrationReport | MigrationWriteResult:
    """Convenience API for ``--check`` and explicitly authorized ``--write`` modes."""

    if not isinstance(write, bool) or not isinstance(replace, bool):
        raise MigrationError("invalid-migration-option")
    if replace and not write:
        raise MigrationError("replace-requires-write")
    report = build_migration_report(start)
    return write_migration(report, replace=replace) if write else report


def _load_legacy_source(path: Path) -> _LegacySource:
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise MigrationError("cannot-read-source", exception_type=type(exc).__name__) from None
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise MigrationError("invalid-source-utf8", exception_type=type(exc).__name__) from None
    if path.suffix.lower() == ".json":
        mapping = _load_json_mapping(text)
        source_format: Literal["json", "yaml"] = "json"
    elif path.suffix.lower() in {".yaml", ".yml"}:
        mapping = _load_yaml_mapping(text)
        source_format = "yaml"
    else:  # ``discover_legacy_config`` and public direct-file selection guard this.
        raise MigrationError("unsupported-legacy-source")
    return _LegacySource(
        path=path,
        format=source_format,
        sha256=hashlib.sha256(raw_bytes).hexdigest(),
        mapping=mapping,
    )


def _load_json_mapping(text: str) -> Mapping[str, object]:
    def reject_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise _DuplicateKeyError
            result[key] = value
        return result

    def reject_constant(_: str) -> None:
        raise _DuplicateKeyError

    try:
        raw = json.loads(
            text,
            object_pairs_hook=reject_pairs,
            parse_constant=reject_constant,
        )
    except _DuplicateKeyError:
        raise MigrationError("duplicate-legacy-key") from None
    except (TypeError, ValueError):
        raise MigrationError("malformed-json") from None
    return _required_mapping(raw, category="legacy-root-not-mapping")


def _load_yaml_mapping(text: str) -> Mapping[str, object]:
    try:
        yaml_module = importlib.import_module("yaml")
    except ModuleNotFoundError:
        raise MigrationError("yaml-optional-dependency-required") from None
    try:
        raw = _yaml_load_no_duplicate_keys(cast(Any, yaml_module), text)
    except _DuplicateKeyError:
        raise MigrationError("duplicate-legacy-key") from None
    except Exception as exc:
        raise MigrationError("malformed-yaml", exception_type=type(exc).__name__) from None
    return _required_mapping(raw, category="legacy-root-not-mapping")


def _yaml_load_no_duplicate_keys(yaml_module: Any, text: str) -> object:
    """Use PyYAML's safe loader while making duplicate mappings invalid."""

    class UniqueKeySafeLoader(yaml_module.SafeLoader):
        pass

    def construct_mapping(loader: Any, node: Any, deep: bool = False) -> dict[str, object]:
        result: dict[str, object] = {}
        for key_node, value_node in node.value:
            key = loader.construct_object(key_node, deep=deep)
            if not isinstance(key, str) or key in result:
                raise _DuplicateKeyError
            result[key] = loader.construct_object(value_node, deep=deep)
        return result

    UniqueKeySafeLoader.add_constructor(
        yaml_module.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
        construct_mapping,
    )
    return yaml_module.load(text, Loader=UniqueKeySafeLoader)


def _record_unknown_top_level_fields(
    builder: _MigrationBuilder,
    raw: Mapping[str, object],
) -> None:
    for key in sorted(raw):
        if not isinstance(key, str) or key not in _TOP_LEVEL_KEYS:
            builder.add("unsupported-field", "error", str(key))


def _map_manifest(
    builder: _MigrationBuilder,
    raw: Mapping[str, object],
) -> ProjectManifest | None:
    project = _map_project_settings(builder, raw)
    entries, default_entry = _map_entries(builder, raw)
    environment = _map_environment(
        builder,
        _select_environment(builder, raw, field="environment"),
        field="environment",
        profile=False,
    )
    extensions = _map_extensions(builder, raw.get("extensions"), field="extensions")
    runtime = _map_runtime(builder, raw.get("runtime"), field="runtime", profile=False)
    policy = _map_policy(builder, raw.get("policy"), field="policy")
    profiles = _map_profiles(builder, raw.get("profiles"))
    _record_unsupported_root_behavior(builder, raw)

    if default_entry is not None:
        project["default_entry"] = default_entry
    default_profile = raw.get("default_profile")
    if default_profile is not None:
        if isinstance(default_profile, str) and default_profile:
            project["default_profile"] = default_profile
        else:
            builder.add("invalid-field", "error", "default_profile")

    payload: dict[str, object] = {
        "entries": entries,
        "extensions": extensions,
        "locking": {"path": DEFAULT_PROJECT_LOCK_FILENAME, "required": False},
        "project": project,
        "runtime": runtime,
    }
    if environment:
        payload["environment"] = environment
    if policy is not None:
        payload["policy"] = policy
    if profiles:
        payload["profiles"] = profiles
    try:
        manifest = ProjectManifest.from_dict(payload)
    except ProjectManifestError:
        builder.add("canonical-validation-failed", "error")
        return None
    return manifest


def _map_project_settings(
    builder: _MigrationBuilder,
    raw: Mapping[str, object],
) -> dict[str, object]:
    name_value = raw.get("name", "flow-project")
    if not isinstance(name_value, str) or not name_value.strip():
        builder.add("invalid-field", "error", "name")
        name = "flow-project"
    else:
        name = _normalize_project_name(name_value)
        if name != name_value:
            builder.add("legacy-project-name-normalized", "warning", "name")
    project: dict[str, object] = {
        "name": name,
        "schema_version": MANIFEST_SCHEMA_VERSION,
    }
    version = raw.get("version")
    if version is not None:
        if isinstance(version, str) and version:
            project["version"] = version
        else:
            builder.add("invalid-field", "error", "version")
    description = raw.get("description")
    if description is not None:
        if isinstance(description, str) and description:
            project["description"] = description
        else:
            builder.add("invalid-field", "error", "description")
    return project


def _map_entries(  # noqa: PLR0912
    builder: _MigrationBuilder,
    raw: Mapping[str, object],
) -> tuple[dict[str, str], str | None]:
    entries: dict[str, str] = {}
    raw_entries = raw.get("entries")
    if raw_entries is not None:
        mapping = _optional_mapping(builder, raw_entries, field="entries")
        if mapping is not None:
            for name in sorted(mapping, key=str):
                value = mapping[name]
                if not isinstance(name, str) or not isinstance(value, str) or not value:
                    builder.add("invalid-field", "error", "entries")
                    continue
                entries[name] = value
        for key in ("entry", "entrypoint", "flow_file"):
            if key in raw:
                builder.add("ambiguous-entry", "error", key)
    else:
        candidates: list[str] = []
        for key in ("entry", "entrypoint", "flow_file"):
            if key not in raw:
                continue
            value = raw[key]
            if not isinstance(value, str) or not value:
                builder.add("invalid-field", "error", key)
                continue
            candidates.append(value)
        unique_candidates = tuple(sorted(set(candidates)))
        if len(unique_candidates) == 1:
            entries["main"] = unique_candidates[0]
        elif len(unique_candidates) > 1:
            builder.add("ambiguous-entry", "error")
        else:
            discovered = tuple(
                identity
                for identity in ("flows/main.flow", "main.flow")
                if (builder.root / identity).is_file()
            )
            if len(discovered) == 1:
                entries["main"] = discovered[0]
            elif len(discovered) > 1:
                builder.add("ambiguous-entry", "error")
            else:
                builder.add("missing-entry", "error")
    default_entry = raw.get("default_entry")
    if default_entry is None:
        if len(entries) == 1:
            return entries, next(iter(entries))
        if len(entries) > 1:
            builder.add("ambiguous-entry", "error", "default_entry")
        return entries, None
    if not isinstance(default_entry, str) or not default_entry:
        builder.add("invalid-field", "error", "default_entry")
        return entries, None
    return entries, default_entry


def _select_environment(
    builder: _MigrationBuilder,
    raw: Mapping[str, object],
    *,
    field: str,
) -> object:
    env = raw.get("env")
    environment = raw.get("environment")
    if env is not None and environment is not None:
        builder.add("ambiguous-entry", "error", field)
        return {}
    return environment if environment is not None else (env if env is not None else {})


def _map_environment(
    builder: _MigrationBuilder,
    value: object,
    *,
    field: str,
    profile: bool,
) -> dict[str, object]:
    mapping = _optional_mapping(builder, value, field=field)
    if mapping is None:
        return {}
    result: dict[str, object] = {}
    for name in sorted(mapping, key=str):
        raw_definition = mapping[name]
        field_name = f"{field}.{name}"
        if not isinstance(name, str) or _ENV_NAME_RE.fullmatch(name) is None:
            builder.add("invalid-field", "error", field_name)
            continue
        converted = _map_environment_definition(
            builder,
            name,
            raw_definition,
            field=field_name,
            profile=profile,
        )
        if converted is not None:
            result[name] = converted
    return result


def _map_environment_definition(  # noqa: PLR0911, PLR0912
    builder: _MigrationBuilder,
    name: str,
    raw: object,
    *,
    field: str,
    profile: bool,
) -> dict[str, object] | None:
    if raw is None:
        builder.add("profile-environment-unset" if profile else "invalid-field", "error", field)
        return None
    secret = _is_secret_name(name)
    explicitly_public = False
    required = False
    literal: str | None = None
    reference: str | None = None
    if isinstance(raw, Mapping):
        unknown = set(raw) - _ENVIRONMENT_KEYS
        if unknown:
            builder.add("unsupported-field", "error", field)
            return None
        has_value = "value" in raw
        has_reference = "from_env" in raw
        if has_value == has_reference:
            builder.add("invalid-field", "error", field)
            return None
        if "secret" in raw:
            if not isinstance(raw["secret"], bool):
                builder.add("invalid-field", "error", f"{field}.secret")
                return None
            explicitly_public = raw["secret"] is False
            secret = secret or raw["secret"]
        if "required" in raw:
            if not isinstance(raw["required"], bool):
                builder.add("invalid-field", "error", f"{field}.required")
                return None
            required = raw["required"]
        if has_value:
            literal = _legacy_scalar_text(raw["value"])
            if literal is None:
                builder.add("invalid-field", "error", f"{field}.value")
                return None
        else:
            reference_value = raw["from_env"]
            if (
                not isinstance(reference_value, str)
                or _ENV_NAME_RE.fullmatch(reference_value) is None
            ):
                builder.add("invalid-field", "error", f"{field}.from_env")
                return None
            reference = reference_value
    else:
        literal = _legacy_scalar_text(raw)
        if literal is None:
            builder.add("invalid-field", "error", field)
            return None
    if literal is not None:
        if secret:
            builder.add("secret-literal-redacted", "warning", field)
            return {
                "from_env": _secret_environment_reference(name),
                "required": required or True,
                "secret": True,
            }
        if not _is_safely_classifiable_public_literal(name, explicitly_public):
            builder.add("ambiguous-literal-redacted", "warning", field)
            return {
                "from_env": _secret_environment_reference(name),
                "required": required or True,
                "secret": True,
            }
        return {"required": required, "secret": False, "value": literal}
    assert reference is not None
    return {"from_env": reference, "required": required, "secret": secret}


def _map_extensions(  # noqa: PLR0912
    builder: _MigrationBuilder,
    raw: object,
    *,
    field: str,
) -> dict[str, object]:
    if raw is None:
        return {"lockfile": DEFAULT_EXTENSION_LOCK_FILENAME, "sources": []}
    lockfile = DEFAULT_EXTENSION_LOCK_FILENAME
    selectors_value: object = raw
    if isinstance(raw, Mapping):
        unknown = set(raw) - _EXTENSION_KEYS
        if unknown:
            builder.add("unsupported-field", "error", field)
            return {"lockfile": lockfile, "sources": []}
        if "modules" in raw and "sources" in raw:
            builder.add("ambiguous-entry", "error", field)
            return {"lockfile": lockfile, "sources": []}
        selectors_value = raw.get("sources", raw.get("modules", []))
        if "lockfile" in raw:
            supplied_lockfile = raw["lockfile"]
            if not isinstance(supplied_lockfile, str) or not supplied_lockfile:
                builder.add("invalid-field", "error", f"{field}.lockfile")
            else:
                lockfile = supplied_lockfile
    if isinstance(selectors_value, str):
        candidates: Sequence[object] = (selectors_value,)
    elif isinstance(selectors_value, Sequence) and not isinstance(selectors_value, (bytes, str)):
        candidates = selectors_value
    else:
        builder.add("invalid-field", "error", field)
        return {"lockfile": lockfile, "sources": []}
    selectors: list[str] = []
    for candidate in candidates:
        if not isinstance(candidate, str):
            builder.add("invalid-field", "error", field)
            continue
        try:
            selectors.append(ExtensionSource.parse(candidate).selector)
        except Exception:
            builder.add("invalid-field", "error", field)
    return {"lockfile": lockfile, "sources": sorted(set(selectors))}


def _map_runtime(
    builder: _MigrationBuilder,
    raw: object,
    *,
    field: str,
    profile: bool,
) -> dict[str, object]:
    if raw is None:
        return {} if profile else {"shell_timeout": 10, "working_dir": "."}
    mapping = _optional_mapping(builder, raw, field=field)
    if mapping is None:
        return {} if profile else {"shell_timeout": 10, "working_dir": "."}
    unknown = set(mapping) - _RUNTIME_KEYS
    if unknown:
        builder.add("unsupported-field", "error", field)
    result: dict[str, object] = {}
    if "working_dir" in mapping:
        working_dir = mapping["working_dir"]
        if isinstance(working_dir, str) and working_dir:
            result["working_dir"] = working_dir
        else:
            builder.add("invalid-field", "error", f"{field}.working_dir")
    if "shell_timeout" in mapping:
        timeout = _positive_integer(mapping["shell_timeout"])
        if timeout is None:
            builder.add("invalid-field", "error", f"{field}.shell_timeout")
        else:
            result["shell_timeout"] = timeout
    if profile:
        return result
    return {
        "shell_timeout": cast(int, result.get("shell_timeout", 10)),
        "working_dir": cast(str, result.get("working_dir", ".")),
    }


def _map_policy(
    builder: _MigrationBuilder,
    raw: object,
    *,
    field: str,
) -> dict[str, object] | None:
    if raw is None:
        return None
    path: object = raw
    if isinstance(raw, Mapping):
        if set(raw) != {"path"}:
            builder.add("unsupported-field", "error", field)
            return None
        path = raw["path"]
    if not isinstance(path, str) or not path:
        builder.add("invalid-field", "error", field)
        return None
    return {"path": path}


def _map_profiles(  # noqa: PLR0912
    builder: _MigrationBuilder, raw: object
) -> dict[str, object]:
    if raw is None:
        return {}
    mapping = _optional_mapping(builder, raw, field="profiles")
    if mapping is None:
        return {}
    result: dict[str, object] = {}
    for name in sorted(mapping, key=str):
        definition = mapping[name]
        field = f"profiles.{name}"
        if not isinstance(name, str) or _IDENTIFIER_RE.fullmatch(name) is None:
            builder.add("invalid-field", "error", field)
            continue
        profile = _optional_mapping(builder, definition, field=field)
        if profile is None:
            continue
        unknown = set(profile) - _PROFILE_KEYS
        if unknown:
            builder.add("unsupported-field", "error", field)
        for unsupported in ("description", "metadata", "name"):
            if unsupported in profile:
                builder.add("unsupported-field", "error", f"{field}.{unsupported}")
        result_definition: dict[str, object] = {}
        if "extends" in profile:
            extends = profile["extends"]
            if isinstance(extends, str):
                if extends:
                    result_definition["extends"] = extends
            else:
                builder.add("invalid-field", "error", f"{field}.extends")
        if "default_entry" in profile:
            default_entry = profile["default_entry"]
            if isinstance(default_entry, str) and default_entry:
                result_definition["default_entry"] = default_entry
            else:
                builder.add("invalid-field", "error", f"{field}.default_entry")
        environment = _map_environment(
            builder,
            _select_environment(builder, profile, field=field),
            field=f"{field}.environment",
            profile=True,
        )
        if environment:
            result_definition["environment"] = environment
        if "extensions" in profile:
            result_definition["extensions"] = _map_extensions(
                builder,
                profile["extensions"],
                field=f"{field}.extensions",
            )
        if "runtime" in profile:
            runtime = _map_runtime(
                builder,
                profile["runtime"],
                field=f"{field}.runtime",
                profile=True,
            )
            if runtime:
                result_definition["runtime"] = runtime
        if "policy" in profile:
            policy = _map_policy(builder, profile["policy"], field=f"{field}.policy")
            if policy is not None:
                result_definition["policy"] = policy
        if result_definition:
            result[name] = result_definition
        else:
            builder.add("unsupported-field", "error", field)
    return result


def _record_unsupported_root_behavior(
    builder: _MigrationBuilder, raw: Mapping[str, object]
) -> None:
    if "locking" in raw:
        builder.add("unsupported-field", "error", "locking")
    if "metadata" in raw:
        builder.add("unsupported-field", "error", "metadata")
    builder.add("legacy-locking-disabled", "info", "locking.required")


def _optional_mapping(
    builder: _MigrationBuilder,
    value: object,
    *,
    field: str,
) -> Mapping[str, object] | None:
    if not isinstance(value, Mapping):
        builder.add("invalid-field", "error", field)
        return None
    if any(not isinstance(key, str) for key in value):
        builder.add("invalid-field", "error", field)
        return None
    return cast(Mapping[str, object], value)


def _required_mapping(value: object, *, category: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping) or any(not isinstance(key, str) for key in value):
        raise MigrationError(category)
    return cast(Mapping[str, object], value)


def _legacy_scalar_text(value: object) -> str | None:
    if isinstance(value, str):
        return value if value else None
    if isinstance(value, bool):
        return str(value)
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float) and math.isfinite(value):
        return str(value)
    return None


def _positive_integer(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value > 0 else None
    if isinstance(value, str) and value.isascii() and value.isdecimal():
        converted = int(value)
        return converted if converted > 0 else None
    return None


def _normalize_project_name(value: str) -> str:
    stripped = value.strip()
    if _PROJECT_NAME_RE.fullmatch(stripped) is not None:
        return stripped
    normalized = re.sub(r"[^A-Za-z0-9._-]+", "-", stripped)
    normalized = normalized.strip("._-")
    if _PROJECT_NAME_RE.fullmatch(normalized) is not None:
        return normalized
    return "flow-project"


def _is_secret_name(name: str) -> bool:
    return _SECRET_NAME_RE.search(name) is not None


def _is_safely_classifiable_public_literal(name: str, explicitly_public: bool) -> bool:
    """Whether one legacy literal may remain public in canonical TOML.

    An explicit legacy ``secret = false`` annotation is treated as a deliberate
    public classification.  Bare legacy scalar values are retained only for a
    narrow set of operational names; unknown names are converted to references
    rather than risking secret disclosure in reports, TOML, or backups.
    """

    if explicitly_public:
        return True
    normalized = name.upper()
    return normalized in _PUBLIC_LITERAL_ENV_NAMES or normalized.endswith(
        _PUBLIC_LITERAL_ENV_SUFFIXES
    )


def _secret_environment_reference(name: str) -> str:
    normalized = re.sub(r"[^A-Za-z0-9]+", "_", name).strip("_").upper()
    return normalized if normalized.startswith("FLOW_") else "FLOW_" + normalized


def _sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _is_sha256(value: object) -> bool:
    return isinstance(value, str) and _SHA256_RE.fullmatch(value) is not None


def _display_path(path: Path) -> str:
    """Return the stable public identity for known migration source/target files."""

    return path.name


def _sorted_diagnostics(
    diagnostics: Sequence[MigrationDiagnostic],
) -> tuple[MigrationDiagnostic, ...]:
    severity_order = {"error": 0, "warning": 1, "info": 2}
    return tuple(
        sorted(
            diagnostics,
            key=lambda item: (severity_order[item.severity], item.code, item.field or ""),
        )
    )


__all__ = [
    "LEGACY_FILENAMES",
    "MIGRATION_BACKUP_SUFFIX",
    "MIGRATION_SCHEMA_VERSION",
    "MigrationDiagnostic",
    "MigrationError",
    "MigrationReport",
    "MigrationWriteResult",
    "build_migration_report",
    "discover_legacy_config",
    "migrate_project",
    "write_migration",
]
