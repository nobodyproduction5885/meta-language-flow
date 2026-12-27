"""Strict deterministic, non-executing diagnostics for Flow authors."""

from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final, Literal, TypeAlias, cast
from urllib.parse import unquote, urlparse

from .inspection import inspect_source
from .workflows import WorkflowAnalysisContext

AUTHORING_DIAGNOSTIC_SCHEMA_VERSION: Final = "1.0"
AUTHORING_BATCH_SCHEMA_VERSION: Final = "1.0"
MAX_CODE_LENGTH: Final = 80
MAX_MESSAGE_LENGTH: Final = 500
MAX_EXCERPT_LENGTH: Final = 240
MAX_RELATED_LOCATIONS: Final = 32
MAX_BATCH_REPORTS: Final = 512
Severity: TypeAlias = Literal["error", "warning", "information", "hint"]
Result: TypeAlias = Literal["ok", "error"]
_SEVERITIES: Final = frozenset({"error", "warning", "information", "hint"})


class AuthoringSchemaError(ValueError):
    """A bounded failure category while decoding public authoring payloads."""

    def __init__(self, category: str) -> None:
        self.category = category
        super().__init__(f"authoring-schema:{category}")


def _mapping(raw: object, *, keys: frozenset[str]) -> Mapping[str, object]:
    if not isinstance(raw, Mapping):
        raise AuthoringSchemaError("mapping-required")
    if set(raw) != keys:
        raise AuthoringSchemaError("keys")
    return cast(Mapping[str, object], raw)


def _text(
    raw: object,
    *,
    maximum: int,
    nullable: bool = False,
    allow_empty: bool = False,
) -> str | None:
    if raw is None and nullable:
        return None
    if (
        not isinstance(raw, str)
        or len(raw) > maximum
        or (not allow_empty and not raw)
    ):
        raise AuthoringSchemaError("text")
    try:
        raw.encode("utf-8")
    except UnicodeEncodeError:
        raise AuthoringSchemaError("text-unicode") from None
    return raw


def _positive_int(raw: object) -> int:
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 1:
        raise AuthoringSchemaError("position")
    return raw


def public_identity(value: str) -> str:
    """Return a bounded identity that never discloses an absolute parent path."""

    if not isinstance(value, str):
        raise AuthoringSchemaError("identity")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise AuthoringSchemaError("identity-unicode") from None
    raw = value.replace("\\", "/")
    if raw == "<memory>":
        return raw
    drive_path = bool(re.match(r"^[A-Za-z]:", value))
    try:
        parsed = urlparse(raw)
    except ValueError:
        raise AuthoringSchemaError("identity-uri") from None
    if parsed.scheme.casefold() == "file":
        name = unquote(parsed.path).replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
        return name or "<external>"
    if parsed.scheme.casefold() in {"untitled", "vscode-untitled"}:
        name = parsed.path.rsplit("/", 1)[-1][: MAX_MESSAGE_LENGTH - 20]
        return f"{parsed.scheme}:{name or '<memory>'}"
    absolute = (
        raw.startswith(("/", "\\"))
        or raw.startswith("//")
        or drive_path
        or value.startswith("\\\\")
    )
    if absolute:
        without_drive = re.sub(r"^[A-Za-z]:", "", raw)
        name = without_drive.rstrip("/").rsplit("/", 1)[-1]
        return name[:MAX_MESSAGE_LENGTH] or "<external>"
    if parsed.scheme:
        name = parsed.path.rstrip("/").rsplit("/", 1)[-1]
        return f"{parsed.scheme}:{name or '<memory>'}"[:MAX_MESSAGE_LENGTH]
    return raw.lstrip("./")[:MAX_MESSAGE_LENGTH] or "<memory>"


def _counts(diagnostics: tuple[AuthoringDiagnostic, ...]) -> dict[str, int]:
    return {
        severity: sum(item.severity == severity for item in diagnostics)
        for severity in ("error", "warning", "information", "hint")
    }


def _validate_counts(raw: object, expected: Mapping[str, int]) -> None:
    if not isinstance(raw, Mapping) or set(raw) != set(expected):
        raise AuthoringSchemaError("severity-counts")
    for value in raw.values():
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise AuthoringSchemaError("severity-counts")
    if dict(raw) != dict(expected):
        raise AuthoringSchemaError("severity-counts")


@dataclass(frozen=True, order=True)
class AuthoringPosition:
    """A one-based, positive CLI source position."""

    line: int
    column: int = 1

    def __post_init__(self) -> None:
        _positive_int(self.line)
        _positive_int(self.column)

    def to_dict(self) -> dict[str, int]:
        return {"column": self.column, "line": self.line}

    @classmethod
    def from_dict(cls, raw: object) -> AuthoringPosition:
        value = _mapping(raw, keys=frozenset({"line", "column"}))
        return cls(_positive_int(value["line"]), _positive_int(value["column"]))


@dataclass(frozen=True, order=True)
class AuthoringRange:
    start: AuthoringPosition
    end: AuthoringPosition | None = None

    def __post_init__(self) -> None:
        if self.end is not None and self.end < self.start:
            raise AuthoringSchemaError("range-order")

    def to_dict(self) -> dict[str, object]:
        return {
            "end": None if self.end is None else self.end.to_dict(),
            "start": self.start.to_dict(),
        }

    @classmethod
    def from_dict(cls, raw: object) -> AuthoringRange:
        value = _mapping(raw, keys=frozenset({"start", "end"}))
        end = value["end"]
        return cls(
            AuthoringPosition.from_dict(value["start"]),
            None if end is None else AuthoringPosition.from_dict(end),
        )


@dataclass(frozen=True, order=True)
class RelatedLocation:
    file: str
    range: AuthoringRange
    message: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "file", public_identity(self.file))
        _text(self.file, maximum=MAX_MESSAGE_LENGTH)
        _text(self.message, maximum=MAX_MESSAGE_LENGTH)

    def to_dict(self) -> dict[str, object]:
        return {"file": self.file, "message": self.message, "range": self.range.to_dict()}

    @classmethod
    def from_dict(cls, raw: object) -> RelatedLocation:
        value = _mapping(raw, keys=frozenset({"file", "range", "message"}))
        file = _text(value["file"], maximum=MAX_MESSAGE_LENGTH)
        message = _text(value["message"], maximum=MAX_MESSAGE_LENGTH)
        if file is None or message is None:
            raise AuthoringSchemaError("related-location")
        return cls(file, AuthoringRange.from_dict(value["range"]), message)


@dataclass(frozen=True, order=True)
class AuthoringDiagnostic:
    code: str
    severity: Severity
    message: str
    subsystem: str
    range: AuthoringRange
    source_excerpt: str | None = None
    suggestion: str | None = None
    related: tuple[RelatedLocation, ...] = ()
    tags: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _text(self.code, maximum=MAX_CODE_LENGTH)
        _text(self.message, maximum=MAX_MESSAGE_LENGTH)
        _text(self.subsystem, maximum=MAX_CODE_LENGTH)
        _text(self.source_excerpt, maximum=MAX_EXCERPT_LENGTH, nullable=True)
        _text(self.suggestion, maximum=MAX_MESSAGE_LENGTH, nullable=True)
        if self.severity not in _SEVERITIES or len(self.related) > MAX_RELATED_LOCATIONS:
            raise AuthoringSchemaError("diagnostic")
        if (
            any(not isinstance(tag, str) for tag in self.tags)
            or len(set(self.tags)) != len(self.tags)
            or tuple(sorted(self.tags)) != self.tags
            or any(tag not in {"deprecated", "unnecessary"} for tag in self.tags)
        ):
            raise AuthoringSchemaError("tags")

    def to_dict(self) -> dict[str, object]:
        return {
            "code": self.code,
            "message": self.message,
            "range": self.range.to_dict(),
            "related": [item.to_dict() for item in self.related],
            "severity": self.severity,
            "source_excerpt": self.source_excerpt,
            "subsystem": self.subsystem,
            "suggestion": self.suggestion,
            "tags": list(self.tags),
        }

    @classmethod
    def from_dict(cls, raw: object) -> AuthoringDiagnostic:
        value = _mapping(
            raw,
            keys=frozenset(
                {
                    "code",
                    "severity",
                    "message",
                    "subsystem",
                    "range",
                    "source_excerpt",
                    "suggestion",
                    "related",
                    "tags",
                }
            ),
        )
        related = value["related"]
        tags = value["tags"]
        if not isinstance(related, list) or not isinstance(tags, list):
            raise AuthoringSchemaError("sequence")
        code = _text(value["code"], maximum=MAX_CODE_LENGTH)
        message = _text(value["message"], maximum=MAX_MESSAGE_LENGTH)
        subsystem = _text(value["subsystem"], maximum=MAX_CODE_LENGTH)
        excerpt = _text(value["source_excerpt"], maximum=MAX_EXCERPT_LENGTH, nullable=True)
        suggestion = _text(value["suggestion"], maximum=MAX_MESSAGE_LENGTH, nullable=True)
        if value["severity"] not in _SEVERITIES:
            raise AuthoringSchemaError("severity")
        if code is None or message is None or subsystem is None:
            raise AuthoringSchemaError("diagnostic")
        return cls(
            code,
            cast(Severity, value["severity"]),
            message,
            subsystem,
            AuthoringRange.from_dict(value["range"]),
            excerpt,
            suggestion,
            tuple(RelatedLocation.from_dict(item) for item in related),
            tuple(cast(str, item) for item in tags),
        )


@dataclass(frozen=True)
class AuthoringReport:
    file: str
    diagnostics: tuple[AuthoringDiagnostic, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.file, str):
            raise AuthoringSchemaError("identity")
        object.__setattr__(self, "file", public_identity(self.file))
        if any(not isinstance(item, AuthoringDiagnostic) for item in self.diagnostics):
            raise AuthoringSchemaError("diagnostics")

    @property
    def result(self) -> Result:
        return "error" if any(item.severity == "error" for item in self.diagnostics) else "ok"

    def to_dict(self) -> dict[str, object]:
        diagnostics = tuple(
            sorted(
                self.diagnostics,
                key=lambda item: (
                    item.range.start.line,
                    item.range.start.column,
                    item.code,
                    item.message,
                ),
            )
        )
        counts = _counts(diagnostics)
        return {
            "diagnostics": [item.to_dict() for item in diagnostics],
            "execution_performed": False,
            "extensions_imported": False,
            "file": self.file,
            "result": self.result,
            "schema_version": AUTHORING_DIAGNOSTIC_SCHEMA_VERSION,
            "secrets_resolved": False,
            "severity_counts": counts,
        }

    @classmethod
    def from_dict(cls, raw: object) -> AuthoringReport:
        value = _mapping(
            raw,
            keys=frozenset(
                {
                    "schema_version",
                    "file",
                    "diagnostics",
                    "severity_counts",
                    "result",
                    "execution_performed",
                    "extensions_imported",
                    "secrets_resolved",
                }
            ),
        )
        if value["schema_version"] != AUTHORING_DIAGNOSTIC_SCHEMA_VERSION or any(
            value[name] is not False
            for name in ("execution_performed", "extensions_imported", "secrets_resolved")
        ):
            raise AuthoringSchemaError("report-contract")
        file = _text(value["file"], maximum=MAX_MESSAGE_LENGTH)
        diagnostics = value["diagnostics"]
        counts = value["severity_counts"]
        if not isinstance(diagnostics, list) or not isinstance(counts, Mapping) or file is None:
            raise AuthoringSchemaError("report-shape")
        parsed_diagnostics = tuple(
            AuthoringDiagnostic.from_dict(item) for item in diagnostics
        )
        canonical = tuple(
            sorted(
                parsed_diagnostics,
                key=lambda item: (
                    item.range.start.line,
                    item.range.start.column,
                    item.code,
                    item.message,
                ),
            )
        )
        if parsed_diagnostics != canonical:
            raise AuthoringSchemaError("diagnostic-order")
        result = cls(file, parsed_diagnostics)
        _validate_counts(counts, _counts(result.diagnostics))
        if value["result"] != result.result:
            raise AuthoringSchemaError("report-consistency")
        return result

    def to_json(self) -> str:
        return (
            json.dumps(
                self.to_dict(),
                ensure_ascii=False,
                sort_keys=True,
                allow_nan=False,
                separators=(",", ":"),
            )
            + "\n"
        )


@dataclass(frozen=True)
class AuthoringBatchReport:
    """One deterministic project-wide diagnostic result."""

    reports: tuple[AuthoringReport, ...]
    project: str | None = None
    profile: str | None = None

    def __post_init__(self) -> None:
        if len(self.reports) > MAX_BATCH_REPORTS or any(
            not isinstance(report, AuthoringReport) for report in self.reports
        ):
            raise AuthoringSchemaError("batch-reports")
        for value in (self.project, self.profile):
            if value is not None:
                _text(value, maximum=MAX_MESSAGE_LENGTH)
        if self.project is not None:
            object.__setattr__(self, "project", public_identity(self.project))
        if self.profile is not None and ("/" in self.profile or "\\" in self.profile):
            object.__setattr__(self, "profile", public_identity(self.profile))
        identities = [
            unicodedata.normalize("NFC", report.file).casefold() for report in self.reports
        ]
        if len(identities) != len(set(identities)):
            raise AuthoringSchemaError("batch-identities")

    @property
    def result(self) -> Result:
        return "error" if any(report.result == "error" for report in self.reports) else "ok"

    def to_dict(self) -> dict[str, object]:
        reports = tuple(sorted(self.reports, key=lambda report: report.file))
        counts = {
            severity: sum(_counts(report.diagnostics)[severity] for report in reports)
            for severity in ("error", "warning", "information", "hint")
        }
        return {
            "execution_performed": False,
            "extensions_imported": False,
            "profile": self.profile,
            "project": self.project,
            "reports": [report.to_dict() for report in reports],
            "result": self.result,
            "schema_version": AUTHORING_BATCH_SCHEMA_VERSION,
            "secrets_resolved": False,
            "severity_counts": counts,
        }

    @classmethod
    def from_dict(cls, raw: object) -> AuthoringBatchReport:
        value = _mapping(
            raw,
            keys=frozenset(
                {
                    "schema_version", "project", "profile", "reports", "severity_counts",
                    "result", "execution_performed", "extensions_imported", "secrets_resolved",
                }
            ),
        )
        if value["schema_version"] != AUTHORING_BATCH_SCHEMA_VERSION:
            raise AuthoringSchemaError("batch-version")
        if any(
            value[name] is not False
            for name in ("execution_performed", "extensions_imported", "secrets_resolved")
        ):
            raise AuthoringSchemaError("batch-effects")
        reports = value["reports"]
        if not isinstance(reports, list):
            raise AuthoringSchemaError("batch-reports")
        project = _text(value["project"], maximum=MAX_MESSAGE_LENGTH, nullable=True)
        profile = _text(value["profile"], maximum=MAX_MESSAGE_LENGTH, nullable=True)
        batch = cls(tuple(AuthoringReport.from_dict(item) for item in reports), project, profile)
        rendered = batch.to_dict()
        _validate_counts(
            value["severity_counts"], cast(Mapping[str, int], rendered["severity_counts"])
        )
        if value["result"] != batch.result:
            raise AuthoringSchemaError("batch-consistency")
        if [item.to_dict() for item in batch.reports] != rendered["reports"]:
            raise AuthoringSchemaError("batch-order")
        return batch

    def to_json(self) -> str:
        return (
            json.dumps(self.to_dict(), ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            + "\n"
        )


def report_source(
    source: str, *, file: str = "<memory>", context: WorkflowAnalysisContext | None = None
) -> AuthoringReport:
    report = inspect_source(source, file=file, context=context)
    return AuthoringReport(
        public_identity(file),
        tuple(
            AuthoringDiagnostic(
                code=issue.code[:MAX_CODE_LENGTH],
                severity="error",
                message=issue.message[:MAX_MESSAGE_LENGTH],
                subsystem=("workflow" if issue.code != "compile-error" else "compiler"),
                range=AuthoringRange(AuthoringPosition(max(issue.line, 1))),
                source_excerpt=issue.source[:MAX_EXCERPT_LENGTH] if issue.source else None,
                suggestion=issue.suggestion[:MAX_MESSAGE_LENGTH] if issue.suggestion else None,
            )
            for issue in report.diagnostics
        ),
    )


__all__ = [
    "AUTHORING_BATCH_SCHEMA_VERSION",
    "AUTHORING_DIAGNOSTIC_SCHEMA_VERSION",
    "AuthoringBatchReport",
    "AuthoringDiagnostic",
    "AuthoringPosition",
    "AuthoringRange",
    "AuthoringReport",
    "AuthoringSchemaError",
    "RelatedLocation",
    "public_identity",
    "report_source",
]
