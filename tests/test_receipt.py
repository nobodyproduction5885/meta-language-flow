"""Focused coverage for canonical, privacy-safe run receipts."""

from __future__ import annotations

import json
from dataclasses import FrozenInstanceError, replace
from pathlib import Path

import pytest

from flow.planning import PlanReport, plan_source
from flow.receipt import (
    RECEIPT_SCHEMA_VERSION,
    ReceiptComparison,
    ReceiptError,
    ReceiptErrorInfo,
    ReceiptExecution,
    ReceiptIdentity,
    ReceiptPlan,
    ReceiptVerification,
    RunReceipt,
    compare_receipts,
    load_receipt,
    plan_digest,
    plan_sha256,
    validate_receipt,
    verify_receipt,
    write_receipt,
)


def _report() -> PlanReport:
    return plan_source(
        'read("inputs/source.txt")\nwrite("outputs/result.txt", "done")\n',
        file="example.flow",
    )


def _receipt(*, report: PlanReport | None = None) -> RunReceipt:
    static_report = _report() if report is None else report
    return RunReceipt(
        identity=ReceiptIdentity(
            flow_version="2.2.0a1",
            project="example",
            entry="main",
            source_sha256="a" * 64,
            project_lock_sha256="b" * 64,
            extension_lock_sha256="c" * 64,
            policy_sha256="d" * 64,
            plan_sha256=plan_sha256(static_report),
            profile="development",
        ),
        plan=ReceiptPlan.from_plan_report(static_report),
        execution=ReceiptExecution(
            started=True,
            completed=True,
            exit_category="success",
            duration_ms=12,
        ),
    )


def test_receipt_is_immutable_and_round_trips_canonical_json_atomically(tmp_path: Path) -> None:
    receipt = _receipt()
    path = tmp_path / "run.json"

    assert receipt.schema_version == RECEIPT_SCHEMA_VERSION == "1.0"
    assert receipt.to_json().endswith("\n")
    assert receipt.to_json() == receipt.to_json()
    assert RunReceipt.from_json(receipt.to_json()) == receipt
    assert write_receipt(receipt, path) == path
    assert load_receipt(path) == receipt
    assert verify_receipt(path).valid is True
    with pytest.raises(FrozenInstanceError):
        receipt.identity = receipt.identity  # type: ignore[misc]


def test_receipt_plan_evidence_and_digest_are_derived_from_the_same_static_plan() -> None:
    report = _report()
    evidence = ReceiptPlan.from_plan_report(report, destructive_acknowledgement=True)
    receipt = _receipt(report=report)

    assert evidence.complete is True
    assert evidence.capabilities == ("filesystem",)
    assert evidence.side_effects == ("filesystem-read", "filesystem-write")
    assert evidence.destructive_acknowledgement is True
    assert receipt.identity.plan_sha256 == plan_sha256(report)
    assert verify_receipt(receipt, plan_report=report).to_dict()["valid"] is True

    changed_report = plan_source('sh("git status")\n', file="example.flow")
    verification = verify_receipt(receipt, plan_report=changed_report)
    assert verification.valid is False
    assert "identity.plan_sha256" in verification.reasons


def test_receipt_rejects_contradictory_statuses_and_raw_error_text() -> None:
    with pytest.raises(ReceiptError, match="contradictory-receipt-execution"):
        ReceiptExecution(started=False, completed=True, exit_category="success")

    with pytest.raises(ReceiptError, match="contradictory-receipt-error"):
        ReceiptExecution(
            started=False,
            completed=False,
            exit_category="policy-denied",
            error=ReceiptErrorInfo(
                stage="runtime",
                category="runtime-failed",
                exception_type="RuntimeError",
            ),
        )

    failure = ReceiptExecution(
        started=False,
        completed=False,
        exit_category="policy-denied",
        error=ReceiptErrorInfo(
            stage="policy",
            category="policy-denied",
            exception_type="PolicyError",
        ),
        incomplete=True,
    )
    payload = replace(_receipt(), execution=failure).to_json()
    assert "PolicyError" in payload
    assert "TOP_SECRET_VALUE" not in payload
    assert "message" not in payload


def test_receipt_load_rejects_tampered_noncanonical_and_invalid_digest_bytes(
    tmp_path: Path,
) -> None:
    receipt = _receipt()
    path = tmp_path / "run.json"
    path.write_bytes(receipt.to_json_bytes().rstrip(b"\n"))

    with pytest.raises(ReceiptError, match="noncanonical-receipt"):
        load_receipt(path)

    path.write_text(
        '{"schema_version":"1.0","schema_version":"1.0"}\n', encoding="utf-8"
    )
    with pytest.raises(ReceiptError, match="malformed-receipt"):
        load_receipt(path)

    with pytest.raises(ReceiptError, match="invalid-source-digest"):
        ReceiptIdentity(
            flow_version="2.2.0a1",
            source_sha256="not-a-digest",
            plan_sha256="a" * 64,
        )


def test_receipt_verification_and_comparison_keep_difference_classes_separate() -> None:
    first = _receipt()
    changed_identity = replace(first.identity, source_sha256="e" * 64, policy_sha256="f" * 64)
    changed_plan = replace(first.plan, complete=False, destructive_acknowledgement=True)
    changed_runtime = replace(first.execution, duration_ms=99)
    second = RunReceipt(
        identity=changed_identity,
        plan=changed_plan,
        execution=changed_runtime,
    )

    comparison = compare_receipts(first, second)

    assert isinstance(comparison, ReceiptComparison)
    assert comparison.equal is False
    assert comparison.identity_differences == ("identity.source_sha256",)
    assert comparison.plan_differences == ("plan.complete",)
    assert comparison.policy_acknowledgement_differences == (
        "identity.policy_sha256",
        "plan.destructive_acknowledgement",
    )
    assert comparison.runtime_differences == ("execution.duration_ms",)
    assert ReceiptComparison.from_dict(comparison.to_dict()) == comparison


def test_public_receipt_models_are_bounded_normalized_and_strict() -> None:
    identity = ReceiptIdentity(
        flow_version="1.2.3",
        source_sha256=None,
        plan_sha256="a" * 64,
    )
    plan = ReceiptPlan(
        complete=False,
        capabilities=("filesystem", "archive"),
        side_effects=("filesystem-write", "filesystem-read"),
    )
    error = ReceiptError("receipt-read-failed", exception_type="PermissionError")

    assert identity.to_dict() == {
        "entry": None,
        "extension_lock_sha256": None,
        "flow_version": "1.2.3",
        "plan_sha256": "a" * 64,
        "policy_sha256": None,
        "profile": None,
        "project": None,
        "project_lock_sha256": None,
        "source_sha256": None,
    }
    assert plan.capabilities == ("archive", "filesystem")
    assert plan.side_effects == ("filesystem-read", "filesystem-write")
    assert error.to_dict() == {
        "category": "receipt-read-failed",
        "exception_type": "PermissionError",
    }

    public_payload = _receipt().to_dict()
    assert set(public_payload) == {
        "execution",
        "identity",
        "operating_system_sandbox",
        "plan",
        "schema_version",
    }
    assert "message" not in json.dumps(public_payload)
    assert "environment" not in json.dumps(public_payload)
    assert "TOP_SECRET_VALUE" not in json.dumps(public_payload)

    with pytest.raises(ReceiptError, match="project-context-required"):
        ReceiptIdentity(
            flow_version="1.2.3",
            source_sha256=None,
            plan_sha256="a" * 64,
            entry="main",
        )
    with pytest.raises(ReceiptError, match="invalid-receipt-plan-capabilities"):
        ReceiptPlan(complete=True, capabilities=("filesystem", "filesystem"))
    with pytest.raises(ReceiptError, match="invalid-receipt-plan-side-effects"):
        ReceiptPlan(complete=True, side_effects=("unsafe/value",))


def test_receipt_deserialization_rejects_unknown_unbounded_and_wrongly_typed_fields() -> None:
    payload = json.loads(_receipt().to_json())
    payload["unexpected"] = "TOP_SECRET_VALUE"
    with pytest.raises(ReceiptError, match="malformed-receipt"):
        RunReceipt.from_dict(payload)

    payload = json.loads(_receipt().to_json())
    payload["identity"]["unbounded_detail"] = "TOP_SECRET_VALUE"
    with pytest.raises(ReceiptError, match="malformed-receipt-identity"):
        RunReceipt.from_dict(payload)

    payload = json.loads(_receipt().to_json())
    payload["plan"]["capabilities"] = "filesystem"
    with pytest.raises(ReceiptError, match="invalid-receipt-plan-capabilities"):
        RunReceipt.from_dict(payload)

    payload = json.loads(_receipt().to_json())
    payload["execution"]["started"] = 1
    with pytest.raises(ReceiptError, match="invalid-receipt-execution"):
        RunReceipt.from_dict(payload)

    payload = json.loads(_receipt().to_json())
    payload["execution"]["error"] = "raw error text"
    with pytest.raises(ReceiptError, match="malformed-receipt-error"):
        RunReceipt.from_dict(payload)

    with pytest.raises(ReceiptError, match="invalid-receipt-error"):
        ReceiptErrorInfo.from_dict(
            {
                "category": "policy-denied",
                "exception_type": None,
                "stage": "untrusted-stage",
            }
        )


@pytest.mark.parametrize(
    ("category", "stage", "started"),
    [
        ("project-validation-failed", "project-validation", False),
        ("stale-lock", "project-lock", False),
        ("policy-denied", "policy", False),
        ("destructive-acknowledgement-denied", "destructive-acknowledgement", False),
        ("extension-failed", "extension", False),
        ("compile-failed", "compile", False),
        ("runtime-failed", "runtime", True),
        ("interrupted", "interruption", True),
    ],
)
def test_receipt_execution_models_all_bounded_failure_categories(
    category: str,
    stage: str,
    started: bool,
) -> None:
    execution = ReceiptExecution(
        started=started,
        completed=False,
        exit_category=category,  # type: ignore[arg-type]
        duration_ms=0,
        error=ReceiptErrorInfo(
            stage=stage,  # type: ignore[arg-type]
            category=category,  # type: ignore[arg-type]
        ),
        incomplete=True,
    )

    assert ReceiptExecution.from_dict(execution.to_dict()) == execution


def test_receipt_execution_rejects_contradictory_and_unbounded_failure_shapes() -> None:
    policy_error = ReceiptErrorInfo(stage="policy", category="policy-denied")
    runtime_error = ReceiptErrorInfo(stage="runtime", category="runtime-failed")

    with pytest.raises(ReceiptError, match="invalid-receipt-error"):
        ReceiptErrorInfo(stage="unknown", category="policy-denied")  # type: ignore[arg-type]
    with pytest.raises(ReceiptError, match="invalid-receipt-exit-category"):
        ReceiptExecution(
            started=False,
            completed=False,
            exit_category="unknown",  # type: ignore[arg-type]
            error=policy_error,
        )
    with pytest.raises(ReceiptError, match="missing-receipt-error"):
        ReceiptExecution(started=False, completed=False, exit_category="policy-denied")
    with pytest.raises(ReceiptError, match="contradictory-receipt-execution"):
        ReceiptExecution(
            started=True,
            completed=False,
            exit_category="policy-denied",
            error=policy_error,
        )
    with pytest.raises(ReceiptError, match="contradictory-receipt-execution"):
        ReceiptExecution(
            started=False,
            completed=False,
            exit_category="runtime-failed",
            error=runtime_error,
        )
    with pytest.raises(ReceiptError, match="invalid-receipt-duration"):
        ReceiptExecution(
            started=False,
            completed=False,
            exit_category="policy-denied",
            duration_ms=True,
            error=policy_error,
        )


def test_strict_json_and_filesystem_receipt_failures_are_bounded(tmp_path: Path) -> None:
    for source in (b"\xff", '{"schema_version":NaN}\n', 42):
        with pytest.raises(ReceiptError, match="malformed-receipt"):
            RunReceipt.from_json(source)  # type: ignore[arg-type]

    missing_path = tmp_path / "missing.json"
    with pytest.raises(ReceiptError, match="missing-receipt") as missing_error:
        load_receipt(missing_path)
    assert missing_error.value.to_dict() == {
        "category": "missing-receipt",
        "exception_type": "FileNotFoundError",
    }

    with pytest.raises(ReceiptError, match="receipt-read-failed"):
        load_receipt(tmp_path)
    with pytest.raises(ReceiptError, match="receipt-write-failed") as write_error:
        write_receipt(_receipt(), tmp_path / "run.json", mode=True)
    assert write_error.value.to_dict() == {
        "category": "receipt-write-failed",
        "exception_type": "AtomicWriteError",
    }


def test_receipt_verification_reports_all_public_context_differences_canonically() -> None:
    receipt = _receipt()
    expected_identity = replace(
        receipt.identity,
        flow_version="3.0.0",
        source_sha256="e" * 64,
        project="other-project",
        entry="other_entry",
        project_lock_sha256="f" * 64,
        extension_lock_sha256="0" * 64,
        policy_sha256="1" * 64,
        plan_sha256="2" * 64,
        profile="audit",
    )
    expected_plan = ReceiptPlan(
        complete=False,
        capabilities=("network",),
        side_effects=("network-http",),
        destructive_acknowledgement=True,
    )

    verification = verify_receipt(
        receipt,
        expected_identity=expected_identity,
        expected_plan=expected_plan,
    )

    assert verification == ReceiptVerification(
        receipt_sha256=receipt.sha256,
        valid=False,
        reasons=(
            "identity.entry",
            "identity.extension_lock_sha256",
            "identity.flow_version",
            "identity.plan_sha256",
            "identity.policy_sha256",
            "identity.profile",
            "identity.project",
            "identity.project_lock_sha256",
            "identity.source_sha256",
            "plan.capabilities",
            "plan.complete",
            "plan.destructive_acknowledgement",
            "plan.side_effects",
        ),
    )
    assert ReceiptVerification.from_dict(verification.to_dict()) == verification
    assert plan_digest(_report()) == plan_sha256(_report())
    assert validate_receipt(receipt) == receipt

    with pytest.raises(ReceiptError, match="invalid-expected-identity"):
        verify_receipt(receipt, expected_identity=object())  # type: ignore[arg-type]
    with pytest.raises(ReceiptError, match="invalid-expected-plan"):
        verify_receipt(receipt, expected_plan=object())  # type: ignore[arg-type]
    with pytest.raises(ReceiptError, match="plan-report-required"):
        verify_receipt(receipt, plan_report=object())  # type: ignore[arg-type]
    with pytest.raises(ReceiptError, match="plan-report-required"):
        plan_sha256(object())  # type: ignore[arg-type]
    with pytest.raises(ReceiptError, match="receipt-object-required"):
        validate_receipt(object())  # type: ignore[arg-type]


def test_receipt_comparison_tracks_all_public_runtime_dimensions_from_files(
    tmp_path: Path,
) -> None:
    first = _receipt()
    second = RunReceipt(
        identity=replace(
            first.identity,
            flow_version="3.0.0",
            source_sha256="e" * 64,
            project="other-project",
            entry="other_entry",
            project_lock_sha256="f" * 64,
            extension_lock_sha256="0" * 64,
            policy_sha256="1" * 64,
            plan_sha256="2" * 64,
            profile="audit",
        ),
        plan=ReceiptPlan(
            complete=False,
            capabilities=("network",),
            side_effects=("network-http",),
            destructive_acknowledgement=True,
        ),
        execution=ReceiptExecution(
            started=True,
            completed=False,
            exit_category="runtime-failed",
            duration_ms=99,
            error=ReceiptErrorInfo(
                stage="runtime",
                category="runtime-failed",
                exception_type="RuntimeError",
            ),
            incomplete=True,
        ),
        operating_system_sandbox=True,
    )

    comparison = compare_receipts(first, second)

    assert comparison.identity_differences == (
        "identity.entry",
        "identity.extension_lock_sha256",
        "identity.flow_version",
        "identity.profile",
        "identity.project",
        "identity.project_lock_sha256",
        "identity.source_sha256",
    )
    assert comparison.plan_differences == (
        "identity.plan_sha256",
        "plan.capabilities",
        "plan.complete",
        "plan.side_effects",
    )
    assert comparison.policy_acknowledgement_differences == (
        "identity.policy_sha256",
        "plan.destructive_acknowledgement",
    )
    assert comparison.runtime_differences == (
        "execution.completed",
        "execution.duration_ms",
        "execution.error",
        "execution.exit_category",
        "execution.incomplete",
        "operating_system_sandbox",
    )

    first_path = tmp_path / "first.json"
    second_path = tmp_path / "second.json"
    write_receipt(first, first_path)
    write_receipt(second, second_path)
    assert compare_receipts(first_path, second_path) == comparison
    with pytest.raises(ReceiptError, match="receipt-object-required"):
        compare_receipts(first, object())  # type: ignore[arg-type]


def test_receipt_identity_from_dict_supports_minimal_context_and_rejects_untrusted_values() -> None:
    minimal = ReceiptIdentity.from_dict(
        {
            "entry": None,
            "extension_lock_sha256": None,
            "flow_version": "1.0.0",
            "plan_sha256": "a" * 64,
            "policy_sha256": None,
            "profile": None,
            "project": None,
            "project_lock_sha256": None,
            "source_sha256": None,
        }
    )

    assert minimal.project is None
    assert minimal.source_sha256 is None
    assert ReceiptIdentity.from_dict(minimal.to_dict()) == minimal

    with pytest.raises(ReceiptError, match="malformed-receipt-identity"):
        ReceiptIdentity.from_dict([])  # type: ignore[arg-type]

    for field, value, category in (
        ("flow_version", " 1.0.0", "invalid-flow-version"),
        ("project", "project/path", "invalid-project-identity"),
        ("entry", "entry name", "invalid-entry-identity"),
        ("profile", "audit profile", "invalid-profile-identity"),
        ("policy_sha256", "not-a-digest", "invalid-policy-digest"),
    ):
        payload = _receipt().identity.to_dict()
        payload[field] = value
        with pytest.raises(ReceiptError, match=category):
            ReceiptIdentity.from_dict(payload)


def test_receipt_plan_and_error_models_enforce_exact_bounded_serialization() -> None:
    plan = ReceiptPlan.from_dict(
        {
            "capabilities": ["filesystem", "archive"],
            "complete": False,
            "destructive_acknowledgement": True,
            "side_effects": ["filesystem-write", "filesystem-read"],
        }
    )
    error = ReceiptErrorInfo.from_dict(
        {
            "category": "compile-failed",
            "exception_type": None,
            "stage": "compile",
        }
    )

    assert ReceiptPlan.from_dict(plan.to_dict()) == plan
    assert error.to_dict() == {
        "category": "compile-failed",
        "exception_type": None,
        "stage": "compile",
    }

    with pytest.raises(ReceiptError, match="plan-report-required"):
        ReceiptPlan.from_plan_report(object())  # type: ignore[arg-type]
    with pytest.raises(ReceiptError, match="invalid-receipt-plan"):
        ReceiptPlan.from_dict(
            {
                "capabilities": [],
                "complete": 1,
                "destructive_acknowledgement": False,
                "side_effects": [],
            }
        )
    with pytest.raises(ReceiptError, match="malformed-receipt-plan"):
        ReceiptPlan.from_dict(
            {
                "capabilities": [],
                "complete": True,
                "destructive_acknowledgement": False,
                "side_effects": [],
                "unbounded": "TOP_SECRET_VALUE",
            }
        )
    with pytest.raises(ReceiptError, match="contradictory-receipt-error"):
        ReceiptErrorInfo(stage="policy", category="compile-failed")
    with pytest.raises(ReceiptError, match="invalid-receipt-exception-type"):
        ReceiptErrorInfo(
            stage="compile",
            category="compile-failed",
            exception_type="raw error text",
        )


def test_receipt_runtime_and_root_models_reject_inconsistent_public_shapes() -> None:
    receipt = _receipt()
    policy_error = ReceiptErrorInfo(stage="policy", category="policy-denied")

    with pytest.raises(ReceiptError, match="invalid-receipt-error"):
        ReceiptExecution(
            started=False,
            completed=False,
            exit_category="policy-denied",
            error=object(),  # type: ignore[arg-type]
        )
    with pytest.raises(ReceiptError, match="contradictory-receipt-execution"):
        ReceiptExecution(
            started=True,
            completed=True,
            exit_category="success",
            incomplete=True,
        )
    with pytest.raises(ReceiptError, match="unsupported-receipt-schema"):
        RunReceipt(
            identity=receipt.identity,
            plan=receipt.plan,
            execution=receipt.execution,
            schema_version="2.0",
        )
    with pytest.raises(ReceiptError, match="malformed-receipt"):
        RunReceipt(
            identity=object(),  # type: ignore[arg-type]
            plan=receipt.plan,
            execution=receipt.execution,
        )
    with pytest.raises(ReceiptError, match="malformed-receipt"):
        RunReceipt(
            identity=receipt.identity,
            plan=object(),  # type: ignore[arg-type]
            execution=receipt.execution,
        )
    with pytest.raises(ReceiptError, match="malformed-receipt"):
        RunReceipt(
            identity=receipt.identity,
            plan=receipt.plan,
            execution=object(),  # type: ignore[arg-type]
        )

    payload = receipt.to_dict()
    payload["identity"] = []
    with pytest.raises(ReceiptError, match="malformed-receipt"):
        RunReceipt.from_dict(payload)
    with pytest.raises(ReceiptError, match="noncanonical-receipt"):
        RunReceipt.from_json(receipt.to_json() + " ")
    assert receipt.digest == receipt.sha256
    assert policy_error.category == "policy-denied"


def test_receipt_public_result_models_and_real_persistence_failures_are_bounded(
    tmp_path: Path,
) -> None:
    receipt = _receipt()
    path = tmp_path / "receipt.json"
    write_receipt(receipt, path)

    assert verify_receipt(str(path)).valid is True
    assert compare_receipts(str(path), str(path)).equal is True
    assert ReceiptComparison().equal is True
    assert ReceiptComparison.from_dict(
        {
            "identity_differences": [],
            "plan_differences": [],
            "policy_acknowledgement_differences": [],
            "runtime_differences": [],
        }
    ).equal is True

    with pytest.raises(ReceiptError, match="contradictory-receipt-verification"):
        ReceiptVerification(
            receipt_sha256=receipt.sha256,
            valid=True,
            reasons=("identity.entry",),
        )
    with pytest.raises(ReceiptError, match="invalid-receipt-comparison"):
        ReceiptComparison(runtime_differences=("unsafe/value",))
    with pytest.raises(ReceiptError, match="receipt-write-failed") as write_error:
        write_receipt(receipt, tmp_path / "missing-parent" / "receipt.json")
    assert "missing-parent" not in str(write_error.value)
