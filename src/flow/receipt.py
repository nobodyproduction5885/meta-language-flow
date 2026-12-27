"""Canonical, privacy-safe run receipts for Flow execution preflight and runs.

Receipts record public reproducibility identity separately from bounded runtime
observation.  They deliberately contain neither resolved environment values nor
raw exception messages, output bodies, request payloads, or runtime objects.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from os import PathLike
from pathlib import Path
from typing import Final, Literal, TypeAlias, cast

from .atomic import AtomicWriteError, atomic_write_bytes, canonical_json_bytes
from .planning import PlanReport

RECEIPT_SCHEMA_VERSION: Final = "1.0"

ReceiptExitCategory: TypeAlias = Literal[
    "success",
    "project-validation-failed",
    "stale-lock",
    "policy-denied",
    "destructive-acknowledgement-denied",
    "extension-failed",
    "compile-failed",
    "runtime-failed",
    "interrupted",
]
ReceiptErrorStage: TypeAlias = Literal[
    "project-validation",
    "project-lock",
    "policy",
    "destructive-acknowledgement",
    "extension",
    "compile",
    "runtime",
    "interruption",
]

_EXIT_CATEGORIES: Final = frozenset(
    {
        "success",
        "project-validation-failed",
        "stale-lock",
        "policy-denied",
        "destructive-acknowledgement-denied",
        "extension-failed",
        "compile-failed",
        "runtime-failed",
        "interrupted",
    }
)
_ERROR_STAGES: Final = frozenset(
    {
        "project-validation",
        "project-lock",
        "policy",
        "destructive-acknowledgement",
        "extension",
        "compile",
        "runtime",
        "interruption",
    }
)
_STAGE_BY_CATEGORY: Final[dict[str, str]] = {
    "project-validation-failed": "project-validation",
    "stale-lock": "project-lock",
    "policy-denied": "policy",
    "destructive-acknowledgement-denied": "destructive-acknowledgement",
    "extension-failed": "extension",
    "compile-failed": "compile",
    "runtime-failed": "runtime",
    "interrupted": "interruption",
}
_PRE_EXECUTION_CATEGORIES: Final = frozenset(
    {
        "project-validation-failed",
        "stale-lock",
        "policy-denied",
        "destructive-acknowledgement-denied",
        "extension-failed",
        "compile-failed",
    }
)
_SHA256_RE: Final = re.compile(r"[0-9a-f]{64}\Z")
_FLOW_VERSION_RE: Final = re.compile(
    r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){0,2}(?:(?:a|b|rc)[0-9]+)?\Z"
)
_IDENTIFIER_RE: Final = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*\Z")
_PROJECT_RE: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\Z")
_PUBLIC_TOKEN_RE: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]*\Z")
_EXCEPTION_TYPE_RE: Final = re.compile(r"[A-Za-z_][A-Za-z0-9_.]*\Z")


class ReceiptError(RuntimeError):
    """A bounded receipt validation, persistence, or verification error."""

    def __init__(self, category: str, *, exception_type: str | None = None) -> None:
        self.category = category
        self.exception_type = exception_type
        details = [f"category={category}"]
        if exception_type is not None:
            details.append(f"exception_type={exception_type}")
        super().__init__("Receipt error (" + ", ".join(details) + ")")

    def to_dict(self) -> dict[str, str | None]:
        """Return safe diagnostic metadata without raw failure text."""

        return {"category": self.category, "exception_type": self.exception_type}


class _CanonicalModel:
    """Shared deterministic JSON support for immutable public receipt models."""

    def to_dict(self) -> dict[str, object]:
        raise NotImplementedError

    def to_json_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    def to_json(self) -> str:
        return self.to_json_bytes().decode("utf-8")


def _require_mapping(value: object, *, category: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping) or not all(isinstance(key, str) for key in value):
        raise ReceiptError(category)
    return cast(Mapping[str, object], value)


def _require_exact_keys(
    raw: Mapping[str, object],
    required: frozenset[str],
    *,
    category: str,
) -> None:
    if set(raw) != required:
        raise ReceiptError(category)


def _require_text(value: object, *, category: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip() or "\x00" in value:
        raise ReceiptError(category)
    return value


def _require_optional_text(value: object, *, category: str) -> str | None:
    if value is None:
        return None
    return _require_text(value, category=category)


def _require_digest(value: object, *, category: str) -> str:
    if not isinstance(value, str) or _SHA256_RE.fullmatch(value) is None:
        raise ReceiptError(category)
    return value


def _require_bool(value: object, *, category: str) -> bool:
    if not isinstance(value, bool):
        raise ReceiptError(category)
    return value


def _require_duration(value: object, *, category: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ReceiptError(category)
    return value


def _is_sequence(value: object) -> bool:
    return isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray))


def _normalise_public_tokens(value: object, *, category: str) -> tuple[str, ...]:
    if not _is_sequence(value):
        raise ReceiptError(category)
    tokens: list[str] = []
    for item in cast(Sequence[object], value):
        token = _require_text(item, category=category)
        if _PUBLIC_TOKEN_RE.fullmatch(token) is None:
            raise ReceiptError(category)
        tokens.append(token)
    if len(tokens) != len(set(tokens)):
        raise ReceiptError(category)
    return tuple(sorted(tokens))


def _normalise_difference_fields(value: object, *, category: str) -> tuple[str, ...]:
    return _normalise_public_tokens(value, category=category)


def _flow_version(value: object, *, category: str) -> str:
    if not isinstance(value, str) or _FLOW_VERSION_RE.fullmatch(value) is None:
        raise ReceiptError(category)
    return value


def _identifier(value: object, *, category: str) -> str:
    if not isinstance(value, str) or _IDENTIFIER_RE.fullmatch(value) is None:
        raise ReceiptError(category)
    return value


def _project_name(value: object, *, category: str) -> str:
    if not isinstance(value, str) or _PROJECT_RE.fullmatch(value) is None:
        raise ReceiptError(category)
    return value


def _exception_type(value: object, *, category: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or _EXCEPTION_TYPE_RE.fullmatch(value) is None:
        raise ReceiptError(category)
    return value


@dataclass(frozen=True)
class ReceiptIdentity(_CanonicalModel):
    """Deterministic, public inputs that identify one intended execution."""

    flow_version: str
    source_sha256: str | None
    plan_sha256: str
    project: str | None = None
    entry: str | None = None
    project_lock_sha256: str | None = None
    extension_lock_sha256: str | None = None
    policy_sha256: str | None = None
    profile: str | None = None

    def __post_init__(self) -> None:
        _flow_version(self.flow_version, category="invalid-flow-version")
        if self.source_sha256 is not None:
            _require_digest(self.source_sha256, category="invalid-source-digest")
        _require_digest(self.plan_sha256, category="invalid-plan-digest")
        if self.project is None:
            if self.entry is not None or self.profile is not None:
                raise ReceiptError("project-context-required")
        else:
            _project_name(self.project, category="invalid-project-identity")
        if self.entry is not None:
            _identifier(self.entry, category="invalid-entry-identity")
        if self.profile is not None:
            _identifier(self.profile, category="invalid-profile-identity")
        for digest, category in (
            (self.project_lock_sha256, "invalid-project-lock-digest"),
            (self.extension_lock_sha256, "invalid-extension-lock-digest"),
            (self.policy_sha256, "invalid-policy-digest"),
        ):
            if digest is not None:
                _require_digest(digest, category=category)

    def to_dict(self) -> dict[str, object]:
        return {
            "entry": self.entry,
            "extension_lock_sha256": self.extension_lock_sha256,
            "flow_version": self.flow_version,
            "plan_sha256": self.plan_sha256,
            "policy_sha256": self.policy_sha256,
            "profile": self.profile,
            "project": self.project,
            "project_lock_sha256": self.project_lock_sha256,
            "source_sha256": self.source_sha256,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, object]) -> ReceiptIdentity:
        payload = _require_mapping(raw, category="malformed-receipt-identity")
        _require_exact_keys(
            payload,
            frozenset(
                {
                    "flow_version",
                    "project",
                    "entry",
                    "source_sha256",
                    "project_lock_sha256",
                    "extension_lock_sha256",
                    "policy_sha256",
                    "plan_sha256",
                    "profile",
                }
            ),
            category="malformed-receipt-identity",
        )
        project = _require_optional_text(payload["project"], category="invalid-project-identity")
        entry = _require_optional_text(payload["entry"], category="invalid-entry-identity")
        profile = _require_optional_text(payload["profile"], category="invalid-profile-identity")
        return cls(
            flow_version=_flow_version(payload["flow_version"], category="invalid-flow-version"),
            source_sha256=_optional_digest(
                payload["source_sha256"], category="invalid-source-digest"
            ),
            plan_sha256=_require_digest(payload["plan_sha256"], category="invalid-plan-digest"),
            project=project,
            entry=entry,
            project_lock_sha256=_optional_digest(
                payload["project_lock_sha256"], category="invalid-project-lock-digest"
            ),
            extension_lock_sha256=_optional_digest(
                payload["extension_lock_sha256"], category="invalid-extension-lock-digest"
            ),
            policy_sha256=_optional_digest(
                payload["policy_sha256"], category="invalid-policy-digest"
            ),
            profile=profile,
        )


def _optional_digest(value: object, *, category: str) -> str | None:
    if value is None:
        return None
    return _require_digest(value, category=category)


@dataclass(frozen=True)
class ReceiptPlan(_CanonicalModel):
    """Static plan evidence that was checked before an execution attempt."""

    complete: bool
    capabilities: tuple[str, ...] = field(default_factory=tuple)
    side_effects: tuple[str, ...] = field(default_factory=tuple)
    destructive_acknowledgement: bool = False

    def __post_init__(self) -> None:
        _require_bool(self.complete, category="invalid-receipt-plan")
        _require_bool(self.destructive_acknowledgement, category="invalid-receipt-plan")
        capabilities = _normalise_public_tokens(
            self.capabilities, category="invalid-receipt-plan-capabilities"
        )
        side_effects = _normalise_public_tokens(
            self.side_effects, category="invalid-receipt-plan-side-effects"
        )
        object.__setattr__(self, "capabilities", capabilities)
        object.__setattr__(self, "side_effects", side_effects)

    @classmethod
    def from_plan_report(
        cls,
        report: PlanReport,
        *,
        destructive_acknowledgement: bool = False,
    ) -> ReceiptPlan:
        """Project safe static evidence from an existing non-executing plan."""

        if not isinstance(report, PlanReport):
            raise ReceiptError("plan-report-required")
        capabilities = tuple(
            sorted(
                {
                    step.capability
                    for step in report.steps
                    if isinstance(step.capability, str) and step.capability
                }
            )
        )
        side_effects = tuple(
            sorted({effect for step in report.steps for effect in step.side_effects})
        )
        return cls(
            complete=report.plan_complete,
            capabilities=capabilities,
            side_effects=side_effects,
            destructive_acknowledgement=destructive_acknowledgement,
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "capabilities": list(self.capabilities),
            "complete": self.complete,
            "destructive_acknowledgement": self.destructive_acknowledgement,
            "side_effects": list(self.side_effects),
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, object]) -> ReceiptPlan:
        payload = _require_mapping(raw, category="malformed-receipt-plan")
        _require_exact_keys(
            payload,
            frozenset(
                {
                    "complete",
                    "capabilities",
                    "side_effects",
                    "destructive_acknowledgement",
                }
            ),
            category="malformed-receipt-plan",
        )
        return cls(
            complete=_require_bool(payload["complete"], category="invalid-receipt-plan"),
            capabilities=_normalise_public_tokens(
                payload["capabilities"], category="invalid-receipt-plan-capabilities"
            ),
            side_effects=_normalise_public_tokens(
                payload["side_effects"], category="invalid-receipt-plan-side-effects"
            ),
            destructive_acknowledgement=_require_bool(
                payload["destructive_acknowledgement"], category="invalid-receipt-plan"
            ),
        )


@dataclass(frozen=True)
class ReceiptErrorInfo(_CanonicalModel):
    """Bounded failure identity: stage, category, and exception type only."""

    stage: ReceiptErrorStage
    category: ReceiptExitCategory
    exception_type: str | None = None

    def __post_init__(self) -> None:
        if self.stage not in _ERROR_STAGES or self.category not in _STAGE_BY_CATEGORY:
            raise ReceiptError("invalid-receipt-error")
        if _STAGE_BY_CATEGORY[self.category] != self.stage:
            raise ReceiptError("contradictory-receipt-error")
        _exception_type(self.exception_type, category="invalid-receipt-exception-type")

    def to_dict(self) -> dict[str, object]:
        return {
            "category": self.category,
            "exception_type": self.exception_type,
            "stage": self.stage,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, object]) -> ReceiptErrorInfo:
        payload = _require_mapping(raw, category="malformed-receipt-error")
        _require_exact_keys(
            payload,
            frozenset({"stage", "category", "exception_type"}),
            category="malformed-receipt-error",
        )
        stage = _require_text(payload["stage"], category="invalid-receipt-error")
        category = _require_text(payload["category"], category="invalid-receipt-error")
        return cls(
            stage=cast(ReceiptErrorStage, stage),
            category=cast(ReceiptExitCategory, category),
            exception_type=_exception_type(
                payload["exception_type"], category="invalid-receipt-exception-type"
            ),
        )


@dataclass(frozen=True)
class ReceiptExecution(_CanonicalModel):
    """Bounded runtime observation; no raw exceptions or output are retained."""

    started: bool
    completed: bool
    exit_category: ReceiptExitCategory
    duration_ms: int | None = None
    error: ReceiptErrorInfo | None = None
    incomplete: bool = False

    def __post_init__(self) -> None:
        started = _require_bool(self.started, category="invalid-receipt-execution")
        completed = _require_bool(self.completed, category="invalid-receipt-execution")
        incomplete = _require_bool(self.incomplete, category="invalid-receipt-execution")
        if self.exit_category not in _EXIT_CATEGORIES:
            raise ReceiptError("invalid-receipt-exit-category")
        _require_duration(self.duration_ms, category="invalid-receipt-duration")
        if self.error is not None and not isinstance(self.error, ReceiptErrorInfo):
            raise ReceiptError("invalid-receipt-error")
        if completed and not started:
            raise ReceiptError("contradictory-receipt-execution")
        if self.exit_category == "success":
            if not started or not completed or self.error is not None or incomplete:
                raise ReceiptError("contradictory-receipt-execution")
            return
        if self.error is None:
            raise ReceiptError("missing-receipt-error")
        if self.error.category != self.exit_category:
            raise ReceiptError("contradictory-receipt-error")
        if self.exit_category in _PRE_EXECUTION_CATEGORIES and started:
            raise ReceiptError("contradictory-receipt-execution")
        if self.exit_category == "runtime-failed" and not started:
            raise ReceiptError("contradictory-receipt-execution")

    def to_dict(self) -> dict[str, object]:
        return {
            "completed": self.completed,
            "duration_ms": self.duration_ms,
            "error": None if self.error is None else self.error.to_dict(),
            "exit_category": self.exit_category,
            "incomplete": self.incomplete,
            "started": self.started,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, object]) -> ReceiptExecution:
        payload = _require_mapping(raw, category="malformed-receipt-execution")
        _require_exact_keys(
            payload,
            frozenset(
                {"started", "completed", "exit_category", "duration_ms", "error", "incomplete"}
            ),
            category="malformed-receipt-execution",
        )
        error_raw = payload["error"]
        if error_raw is not None and not isinstance(error_raw, Mapping):
            raise ReceiptError("malformed-receipt-error")
        exit_category = _require_text(
            payload["exit_category"], category="invalid-receipt-exit-category"
        )
        return cls(
            started=_require_bool(payload["started"], category="invalid-receipt-execution"),
            completed=_require_bool(payload["completed"], category="invalid-receipt-execution"),
            exit_category=cast(ReceiptExitCategory, exit_category),
            duration_ms=_require_duration(
                payload["duration_ms"], category="invalid-receipt-duration"
            ),
            error=None
            if error_raw is None
            else ReceiptErrorInfo.from_dict(
                _require_mapping(error_raw, category="malformed-receipt-error")
            ),
            incomplete=_require_bool(payload["incomplete"], category="invalid-receipt-execution"),
        )


@dataclass(frozen=True)
class RunReceipt(_CanonicalModel):
    """Schema-``1.0`` public record of one Flow run or preflight failure."""

    identity: ReceiptIdentity
    plan: ReceiptPlan
    execution: ReceiptExecution
    operating_system_sandbox: bool = False
    schema_version: str = RECEIPT_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.schema_version != RECEIPT_SCHEMA_VERSION:
            raise ReceiptError("unsupported-receipt-schema")
        if not isinstance(self.identity, ReceiptIdentity) or not isinstance(self.plan, ReceiptPlan):
            raise ReceiptError("malformed-receipt")
        if not isinstance(self.execution, ReceiptExecution):
            raise ReceiptError("malformed-receipt")
        _require_bool(self.operating_system_sandbox, category="invalid-receipt-sandbox")

    @property
    def sha256(self) -> str:
        """Return the SHA-256 identity of canonical receipt bytes."""

        return hashlib.sha256(self.to_json_bytes()).hexdigest()

    @property
    def digest(self) -> str:
        """Compatibility-friendly alias for ``sha256``."""

        return self.sha256

    def to_dict(self) -> dict[str, object]:
        return {
            "execution": self.execution.to_dict(),
            "identity": self.identity.to_dict(),
            "operating_system_sandbox": self.operating_system_sandbox,
            "plan": self.plan.to_dict(),
            "schema_version": self.schema_version,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, object]) -> RunReceipt:
        payload = _require_mapping(raw, category="malformed-receipt")
        _require_exact_keys(
            payload,
            frozenset(
                {
                    "schema_version",
                    "identity",
                    "plan",
                    "execution",
                    "operating_system_sandbox",
                }
            ),
            category="malformed-receipt",
        )
        for name in ("identity", "plan", "execution"):
            if not isinstance(payload[name], Mapping):
                raise ReceiptError("malformed-receipt")
        return cls(
            schema_version=_require_text(
                payload["schema_version"], category="unsupported-receipt-schema"
            ),
            identity=ReceiptIdentity.from_dict(
                _require_mapping(payload["identity"], category="malformed-receipt-identity")
            ),
            plan=ReceiptPlan.from_dict(
                _require_mapping(payload["plan"], category="malformed-receipt-plan")
            ),
            execution=ReceiptExecution.from_dict(
                _require_mapping(payload["execution"], category="malformed-receipt-execution")
            ),
            operating_system_sandbox=_require_bool(
                payload["operating_system_sandbox"], category="invalid-receipt-sandbox"
            ),
        )

    @classmethod
    def from_json(cls, source: str | bytes) -> RunReceipt:
        """Load canonical JSON text after parsing the strict receipt schema."""

        if isinstance(source, bytes):
            try:
                source = source.decode("utf-8")
            except UnicodeDecodeError as error:
                raise ReceiptError(
                    "malformed-receipt", exception_type=type(error).__name__
                ) from None
        if not isinstance(source, str):
            raise ReceiptError("malformed-receipt")
        payload = _strict_json(source.encode("utf-8"))
        receipt = cls.from_dict(payload)
        if source.encode("utf-8") != receipt.to_json_bytes():
            raise ReceiptError("noncanonical-receipt")
        return receipt


@dataclass(frozen=True)
class ReceiptVerification(_CanonicalModel):
    """Non-executing verification result, optionally against supplied context."""

    receipt_sha256: str
    valid: bool
    reasons: tuple[str, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        _require_digest(self.receipt_sha256, category="invalid-receipt-digest")
        _require_bool(self.valid, category="invalid-receipt-verification")
        reasons = _normalise_difference_fields(
            self.reasons, category="invalid-receipt-verification"
        )
        if self.valid != (not reasons):
            raise ReceiptError("contradictory-receipt-verification")
        object.__setattr__(self, "reasons", reasons)

    def to_dict(self) -> dict[str, object]:
        return {
            "receipt_sha256": self.receipt_sha256,
            "reasons": list(self.reasons),
            "valid": self.valid,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, object]) -> ReceiptVerification:
        payload = _require_mapping(raw, category="malformed-receipt-verification")
        _require_exact_keys(
            payload,
            frozenset({"receipt_sha256", "valid", "reasons"}),
            category="malformed-receipt-verification",
        )
        return cls(
            receipt_sha256=_require_digest(
                payload["receipt_sha256"], category="invalid-receipt-digest"
            ),
            valid=_require_bool(payload["valid"], category="invalid-receipt-verification"),
            reasons=_normalise_difference_fields(
                payload["reasons"], category="invalid-receipt-verification"
            ),
        )


@dataclass(frozen=True)
class ReceiptComparison(_CanonicalModel):
    """Stable categorized differences between two receipt records."""

    identity_differences: tuple[str, ...] = field(default_factory=tuple)
    plan_differences: tuple[str, ...] = field(default_factory=tuple)
    policy_acknowledgement_differences: tuple[str, ...] = field(default_factory=tuple)
    runtime_differences: tuple[str, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        for name in (
            "identity_differences",
            "plan_differences",
            "policy_acknowledgement_differences",
            "runtime_differences",
        ):
            value = _normalise_difference_fields(
                getattr(self, name), category="invalid-receipt-comparison"
            )
            object.__setattr__(self, name, value)

    @property
    def equal(self) -> bool:
        """Whether every identity, plan, policy, and runtime field matches."""

        return not (
            self.identity_differences
            or self.plan_differences
            or self.policy_acknowledgement_differences
            or self.runtime_differences
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "identity_differences": list(self.identity_differences),
            "plan_differences": list(self.plan_differences),
            "policy_acknowledgement_differences": list(
                self.policy_acknowledgement_differences
            ),
            "runtime_differences": list(self.runtime_differences),
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, object]) -> ReceiptComparison:
        payload = _require_mapping(raw, category="malformed-receipt-comparison")
        fields = frozenset(
            {
                "identity_differences",
                "plan_differences",
                "policy_acknowledgement_differences",
                "runtime_differences",
            }
        )
        _require_exact_keys(payload, fields, category="malformed-receipt-comparison")
        return cls(
            identity_differences=_normalise_difference_fields(
                payload["identity_differences"], category="invalid-receipt-comparison"
            ),
            plan_differences=_normalise_difference_fields(
                payload["plan_differences"], category="invalid-receipt-comparison"
            ),
            policy_acknowledgement_differences=_normalise_difference_fields(
                payload["policy_acknowledgement_differences"],
                category="invalid-receipt-comparison",
            ),
            runtime_differences=_normalise_difference_fields(
                payload["runtime_differences"], category="invalid-receipt-comparison"
            ),
        )


def _strict_json(data: bytes) -> Mapping[str, object]:
    """Parse canonical JSON while rejecting duplicate keys and non-finite values."""

    def reject_constant(_value: str) -> object:
        raise ValueError("unsupported JSON constant")

    def reject_duplicates(pairs: list[tuple[str, object]]) -> Mapping[str, object]:
        payload: dict[str, object] = {}
        for key, value in pairs:
            if key in payload:
                raise ValueError("duplicate JSON key")
            payload[key] = value
        return payload

    try:
        decoded = data.decode("utf-8")
        payload = json.loads(
            decoded,
            object_pairs_hook=reject_duplicates,
            parse_constant=reject_constant,
        )
    except (UnicodeDecodeError, ValueError, json.JSONDecodeError) as error:
        raise ReceiptError("malformed-receipt", exception_type=type(error).__name__) from None
    return _require_mapping(payload, category="malformed-receipt")


def _receipt_from_value(value: RunReceipt | str | PathLike[str]) -> RunReceipt:
    if isinstance(value, RunReceipt):
        validate_receipt(value)
        return value
    if isinstance(value, (str, PathLike)):
        return load_receipt(value)
    raise ReceiptError("receipt-object-required")


def _identity_difference_fields(
    first: ReceiptIdentity,
    second: ReceiptIdentity,
) -> tuple[str, ...]:
    return tuple(
        f"identity.{field}"
        for field in (
            "flow_version",
            "source_sha256",
            "project",
            "entry",
            "project_lock_sha256",
            "extension_lock_sha256",
            "profile",
        )
        if getattr(first, field) != getattr(second, field)
    )


def _plan_evidence_difference_fields(
    first: ReceiptPlan,
    second: ReceiptPlan,
) -> tuple[str, ...]:
    return tuple(
        f"plan.{field}"
        for field in ("complete", "capabilities", "side_effects")
        if getattr(first, field) != getattr(second, field)
    )


def _plan_difference_fields(
    first: RunReceipt,
    second: RunReceipt,
) -> tuple[str, ...]:
    differences = list(_plan_evidence_difference_fields(first.plan, second.plan))
    if first.identity.plan_sha256 != second.identity.plan_sha256:
        differences.append("identity.plan_sha256")
    return tuple(differences)


def _policy_acknowledgement_difference_fields(
    first: RunReceipt,
    second: RunReceipt,
) -> tuple[str, ...]:
    differences: list[str] = []
    if first.identity.policy_sha256 != second.identity.policy_sha256:
        differences.append("identity.policy_sha256")
    if first.plan.destructive_acknowledgement != second.plan.destructive_acknowledgement:
        differences.append("plan.destructive_acknowledgement")
    return tuple(differences)


def _runtime_difference_fields(first: RunReceipt, second: RunReceipt) -> tuple[str, ...]:
    differences = [
        f"execution.{field}"
        for field in (
            "started",
            "completed",
            "exit_category",
            "duration_ms",
            "error",
            "incomplete",
        )
        if getattr(first.execution, field) != getattr(second.execution, field)
    ]
    if first.operating_system_sandbox != second.operating_system_sandbox:
        differences.append("operating_system_sandbox")
    return tuple(differences)


def plan_sha256(report: PlanReport) -> str:
    """Hash canonical JSON for exactly the static plan supplied to preflight."""

    if not isinstance(report, PlanReport):
        raise ReceiptError("plan-report-required")
    return hashlib.sha256(canonical_json_bytes(report.to_dict())).hexdigest()


def plan_digest(report: PlanReport) -> str:
    """Alias for :func:`plan_sha256` used by receipt callers."""

    return plan_sha256(report)


def validate_receipt(receipt: RunReceipt) -> RunReceipt:
    """Validate an in-memory receipt without filesystem or runtime effects."""

    if not isinstance(receipt, RunReceipt):
        raise ReceiptError("receipt-object-required")
    # Reconstruct through strict schema validation so dataclass construction and
    # deserialization have identical invariants.
    return RunReceipt.from_dict(receipt.to_dict())


def write_receipt(
    receipt: RunReceipt,
    path: str | PathLike[str],
    *,
    mode: int = 0o600,
) -> Path:
    """Atomically persist canonical receipt bytes without exposing raw errors."""

    validated = validate_receipt(receipt)
    try:
        return atomic_write_bytes(path, validated.to_json_bytes(), mode=mode)
    except AtomicWriteError as error:
        raise ReceiptError(
            "receipt-write-failed", exception_type=type(error).__name__
        ) from None


def load_receipt(path: str | PathLike[str]) -> RunReceipt:
    """Load a strict, canonical receipt without executing workflow code."""

    receipt_path = Path(path)
    try:
        raw = receipt_path.read_bytes()
    except FileNotFoundError as error:
        raise ReceiptError("missing-receipt", exception_type=type(error).__name__) from None
    except (OSError, TypeError, ValueError) as error:
        raise ReceiptError("receipt-read-failed", exception_type=type(error).__name__) from None
    payload = _strict_json(raw)
    receipt = RunReceipt.from_dict(payload)
    if raw != receipt.to_json_bytes():
        raise ReceiptError("noncanonical-receipt")
    return receipt


def verify_receipt(
    receipt: RunReceipt | str | PathLike[str],
    *,
    expected_identity: ReceiptIdentity | None = None,
    expected_plan: ReceiptPlan | None = None,
    plan_report: PlanReport | None = None,
) -> ReceiptVerification:
    """Verify schema and optional current static context without re-executing.

    A malformed, noncanonical, or contradictory receipt raises ``ReceiptError``.
    A well-formed receipt that differs from explicitly supplied public context
    returns a deterministic non-valid result with public field names.
    """

    actual = _receipt_from_value(receipt)
    if expected_identity is not None and not isinstance(expected_identity, ReceiptIdentity):
        raise ReceiptError("invalid-expected-identity")
    if expected_plan is not None and not isinstance(expected_plan, ReceiptPlan):
        raise ReceiptError("invalid-expected-plan")
    if plan_report is not None and not isinstance(plan_report, PlanReport):
        raise ReceiptError("plan-report-required")

    reasons: list[str] = []
    if expected_identity is not None:
        reasons.extend(_identity_difference_fields(actual.identity, expected_identity))
        if actual.identity.plan_sha256 != expected_identity.plan_sha256:
            reasons.append("identity.plan_sha256")
        if actual.identity.policy_sha256 != expected_identity.policy_sha256:
            reasons.append("identity.policy_sha256")
    if expected_plan is not None:
        reasons.extend(_plan_evidence_difference_fields(actual.plan, expected_plan))
        if actual.plan.destructive_acknowledgement != expected_plan.destructive_acknowledgement:
            reasons.append("plan.destructive_acknowledgement")
    if plan_report is not None:
        if actual.identity.plan_sha256 != plan_sha256(plan_report):
            reasons.append("identity.plan_sha256")
        reported_plan = ReceiptPlan.from_plan_report(
            plan_report,
            destructive_acknowledgement=actual.plan.destructive_acknowledgement,
        )
        reasons.extend(_plan_evidence_difference_fields(actual.plan, reported_plan))

    canonical_reasons = tuple(sorted(set(reasons)))
    return ReceiptVerification(
        receipt_sha256=actual.sha256,
        valid=not canonical_reasons,
        reasons=canonical_reasons,
    )


def compare_receipts(
    first: RunReceipt | str | PathLike[str],
    second: RunReceipt | str | PathLike[str],
) -> ReceiptComparison:
    """Classify deterministic identity, plan, policy, and runtime differences."""

    first_receipt = _receipt_from_value(first)
    second_receipt = _receipt_from_value(second)
    return ReceiptComparison(
        identity_differences=_identity_difference_fields(
            first_receipt.identity, second_receipt.identity
        ),
        plan_differences=_plan_difference_fields(first_receipt, second_receipt),
        policy_acknowledgement_differences=_policy_acknowledgement_difference_fields(
            first_receipt, second_receipt
        ),
        runtime_differences=_runtime_difference_fields(first_receipt, second_receipt),
    )


__all__ = [
    "RECEIPT_SCHEMA_VERSION",
    "ReceiptComparison",
    "ReceiptError",
    "ReceiptErrorInfo",
    "ReceiptErrorStage",
    "ReceiptExecution",
    "ReceiptExitCategory",
    "ReceiptIdentity",
    "ReceiptPlan",
    "ReceiptVerification",
    "RunReceipt",
    "compare_receipts",
    "load_receipt",
    "plan_digest",
    "plan_sha256",
    "validate_receipt",
    "verify_receipt",
    "write_receipt",
]
