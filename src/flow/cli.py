from __future__ import annotations

import argparse
import hashlib
import json
import logging
import sys
import time
import uuid
from collections.abc import Callable, Iterable, Mapping
from contextlib import nullcontext
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, cast

from . import __version__
from .atomic import AtomicWriteError, atomic_write_bytes, canonical_json_bytes
from .authoring import (
    AUTHORING_DIAGNOSTIC_SCHEMA_VERSION,
    AuthoringBatchReport,
    AuthoringDiagnostic,
    AuthoringPosition,
    AuthoringRange,
    AuthoringReport,
    public_identity,
    report_source,
)
from .bundle import (
    BundleCreationError,
    BundleVerificationError,
    create_bundle,
    inspect_bundle,
    verify_bundle,
)
from .cli_contract import CommandEffects, build_cli_contract
from .compiler import CompileError, compile_flow
from .contracts import CONTRACTS, get_contract, registry_json_bytes
from .devtools import scaffold_extension, scaffold_module
from .extensions.contracts import (
    MANIFEST_SCHEMA_VERSION,
    ExtensionError,
    ExtensionManifest,
    extension_operation_metadata,
)
from .extensions.loader import ExtensionManager
from .extensions.lock import (
    DEFAULT_LOCK_FILENAME,
    ExtensionLock,
    ExtensionSelection,
    create_extension_lock,
    load_extension_lock,
    write_extension_lock,
)
from .formatter import FormatError, format_source
from .inspection import InspectionReport, inspect_file
from .inspection import format_json as format_inspection_json
from .inspection import format_text as format_inspection_text
from .logging_utils import configure_logging, get_correlation_id, log_context
from .lsp import serve_stdio
from .migration import MigrationError, build_migration_report, write_migration
from .monitoring import aggregate_status, get_health_registry
from .observability import ObservabilityServer
from .operations import SIMULATED_OPERATION_NAMES
from .planning import PlanReport, PlanStep, plan_file, plan_source
from .planning import format_json as format_plan_json
from .planning import format_text as format_plan_text
from .policy import ExecutionPolicy, PolicyError, PolicyEvaluation, evaluate_policy, load_policy
from .portability import PortabilityError, read_flow_source
from .project import FlowConfigError, FlowProjectConfig
from .project_lifecycle import (
    ProjectLifecycleError,
    check_selected_project_lock,
    expected_project_lock,
    project_status,
    public_project_summary,
    validate_lock_enforcement,
)
from .project_lock import ProjectLockError, write_project_lock
from .project_manifest import (
    ProjectManifestError,
    ProjectSelection,
    discover_manifest,
    load_manifest,
    resolve_project_selection,
    scaffold_manifest,
)
from .receipt import (
    ReceiptError,
    ReceiptErrorInfo,
    ReceiptExecution,
    ReceiptIdentity,
    ReceiptPlan,
    RunReceipt,
    compare_receipts,
    plan_sha256,
    verify_receipt,
    write_receipt,
)
from .telemetry import (
    PrometheusTextExporter,
    get_global_telemetry,
    instrument_operation,
)
from .workflows import WorkflowAnalysis, WorkflowAnalysisContext, analyze_workflows
from .workflows import WorkflowDefinition as AnalyzedWorkflowDefinition

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class _ExtensionState:
    """Resolved explicit selection plus optional validated data-only metadata."""

    project: FlowProjectConfig
    selection: ExtensionSelection
    lock_path: Path
    lock: ExtensionLock | None
    context: WorkflowAnalysisContext
    warning: str | None
    lock_error: ExtensionError | None


@dataclass(frozen=True)
class _TargetState:
    """One file-or-entry target with data-only extension metadata when available."""

    project_selection: ProjectSelection
    extension_selection: ExtensionSelection
    extension_lock: ExtensionLock | None
    context: WorkflowAnalysisContext
    legacy_project: FlowProjectConfig | None
    warning: str | None
    lock_error: ExtensionError | None


def _extension_context(manifests: Iterable[ExtensionManifest]) -> WorkflowAnalysisContext:
    operations: dict[str, object] = {}
    namespaces: set[str] = set()
    for manifest in manifests:
        namespaces.add(manifest.namespace)
        for hook in manifest.hooks:
            operations[f"{manifest.namespace}.{hook.name}"] = extension_operation_metadata(
                manifest, hook
            )
    return WorkflowAnalysisContext.with_extensions(
        operations,
        namespaces=frozenset(namespaces),
    )


def _extension_lock_path(
    project: FlowProjectConfig,
    source_path: Path | None,
    explicit_path: str | None,
) -> Path:
    if explicit_path is not None:
        return Path(explicit_path).expanduser().resolve()
    if project.source is not None:
        return project.source.parent / DEFAULT_LOCK_FILENAME
    if source_path is not None:
        return source_path.resolve().parent / DEFAULT_LOCK_FILENAME
    return Path.cwd() / DEFAULT_LOCK_FILENAME


def _resolve_extension_state(  # noqa: PLR0913 - explicit static/runtime selection policy
    *,
    source_path: Path | None,
    profile: str | None,
    selectors: Iterable[str] = (),
    lockfile: str | None = None,
    ignore_legacy_config: bool = False,
    include_environment: bool = True,
) -> _ExtensionState:
    """Resolve project/CLI/environment selection and read only lock metadata."""

    project = (
        FlowProjectConfig(source=None)
        if ignore_legacy_config
        else FlowProjectConfig.load(source_path, profile=profile)
    )
    selection = ExtensionSelection.parse(
        (*project.extension_modules, *selectors),
        include_environment=include_environment,
    )
    lock_path = _extension_lock_path(project, source_path, lockfile)
    lock: ExtensionLock | None = None
    warning: str | None = None
    lock_error: ExtensionError | None = None
    if lock_path.exists() or selection.sources or lockfile is not None:
        try:
            lock = load_extension_lock(
                lock_path,
                flow_version=__version__,
                selection=selection if selection.sources else None,
            )
        except ExtensionError as error:
            lock_error = error
            warning = (
                "extension metadata unavailable "
                f"({error.stage}/{error.category}); extension code was not imported."
            )
    context = (
        _extension_context(entry.manifest for entry in lock.extensions)
        if lock is not None
        else WorkflowAnalysisContext()
    )
    return _ExtensionState(
        project,
        selection,
        lock_path,
        lock,
        context,
        warning,
        lock_error,
    )


def _resolve_target_state(  # noqa: PLR0913 - shared resolver has explicit CLI inputs
    *,
    file: str | None,
    entry: str | None,
    profile: str | None,
    selectors: Iterable[str] = (),
    lockfile: str | None = None,
    start: str | Path | None = None,
    legacy_project: bool = False,
    include_environment_extensions: bool = True,
) -> _TargetState:
    """Resolve one command target without importing extension code or resolving secrets."""

    project_selection = resolve_project_selection(
        file=file,
        entry=entry,
        profile=profile,
        start=start,
    )
    if project_selection.is_project:
        if tuple(selectors):
            raise ProjectManifestError(
                "canonical project extension selection must be declared in flow.toml"
            )
        if lockfile is not None:
            raise ProjectManifestError(
                "canonical project extension lock path must be declared in flow.toml"
            )
        selection = ExtensionSelection.parse(
            project_selection.extension_sources,
            include_environment=False,
        )
        lock: ExtensionLock | None = None
        lock_path = project_selection.extension_lock_path
        if selection.sources:
            if lock_path is None:
                raise ProjectManifestError("canonical project is missing an extension lock path")
            lock = load_extension_lock(
                lock_path,
                flow_version=__version__,
                selection=selection,
            )
        elif lock_path is not None and lock_path.exists():
            lock = load_extension_lock(lock_path, flow_version=__version__)
        context = (
            _extension_context(item.manifest for item in lock.extensions)
            if lock is not None
            else WorkflowAnalysisContext()
        )
        return _TargetState(
            project_selection=project_selection,
            extension_selection=selection,
            extension_lock=lock,
            context=context,
            legacy_project=None,
            warning=None,
            lock_error=None,
        )

    legacy = _resolve_extension_state(
        source_path=project_selection.source_path,
        profile=profile,
        selectors=selectors,
        lockfile=lockfile,
        # An unrelated direct file below a canonical project must remain a
        # direct-file workflow.  In particular, it must not inherit legacy
        # runtime/environment activation by reloading that canonical manifest
        # through the pre-schema compatibility adapter.
        ignore_legacy_config=(
            not legacy_project or discover_manifest(project_selection.source_path) is not None
        ),
        include_environment=include_environment_extensions,
    )
    return _TargetState(
        project_selection=project_selection,
        extension_selection=legacy.selection,
        extension_lock=legacy.lock,
        context=legacy.context,
        legacy_project=legacy.project,
        warning=legacy.warning,
        lock_error=legacy.lock_error,
    )


def _public_target_identity(state: _TargetState, requested_file: str | None) -> str:
    """Return one stable public identity for every file-or-entry CLI surface."""

    selection = state.project_selection
    if selection.is_project:
        assert selection.project_root is not None
        return selection.source_path.relative_to(selection.project_root).as_posix()
    return public_identity(requested_file or selection.source_path.as_posix())


def _canonical_extension_state(
    *,
    path: str | None,
    profile: str | None,
    selectors: Iterable[str],
    lockfile: str | None,
    require_lock: bool,
) -> _ExtensionState | None:
    """Resolve canonical extension metadata for extension-management commands.

    ``None`` means no canonical manifest was found, so the caller may use the
    intentionally separate legacy compatibility loader.  No extension code or
    environment reference is touched here.
    """

    try:
        project_selection = resolve_project_selection(
            start=path,
            profile=profile,
            require_project=True,
        )
    except ProjectManifestError as exc:
        if str(exc) == "no canonical flow.toml project was found":
            return None
        raise
    if tuple(selectors):
        raise ProjectManifestError(
            "canonical project extension selection must be declared in flow.toml"
        )
    if lockfile is not None:
        raise ProjectManifestError(
            "canonical project extension lock path must be declared in flow.toml"
        )
    lock_path = project_selection.extension_lock_path
    if lock_path is None:
        raise ProjectManifestError("canonical project is missing an extension lock path")
    selection = ExtensionSelection.parse(
        project_selection.extension_sources,
        include_environment=False,
    )
    lock: ExtensionLock | None = None
    warning: str | None = None
    lock_error: ExtensionError | None = None
    if lock_path.exists():
        try:
            lock = load_extension_lock(
                lock_path,
                flow_version=__version__,
                selection=selection if selection.sources else None,
            )
        except ExtensionError as error:
            lock_error = error
            warning = (
                "extension metadata unavailable "
                f"({error.stage}/{error.category}); extension code was not imported."
            )
    elif require_lock:
        lock_error = ExtensionError("lock", "missing-lock")
    if require_lock and lock is None:
        assert lock_error is not None
        raise lock_error
    context = (
        _extension_context(item.manifest for item in lock.extensions)
        if lock is not None
        else WorkflowAnalysisContext()
    )
    return _ExtensionState(
        project=FlowProjectConfig(
            source=None,
            name=project_selection.project_name or "Flow Project",
        ),
        selection=selection,
        lock_path=lock_path,
        lock=lock,
        context=context,
        warning=warning,
        lock_error=lock_error,
    )


def _extension_reserved_names() -> frozenset[str]:
    context = WorkflowAnalysisContext()
    return (
        context.runtime_names
        | context.safe_builtin_names
        | context.language_reserved_names
        | frozenset({"legacy"})
    )


def _with_extension_plan_warning(
    report: PlanReport,
    warning: str | None,
) -> PlanReport:
    if warning is None:
        return report
    warnings = tuple(sorted((*report.warnings, warning)))
    return replace(
        report,
        warnings=warnings,
        plan_complete=False,
        execution_eligible=False,
    )


def _with_extension_inspection_warning(
    report: InspectionReport,
    warning: str | None,
) -> InspectionReport:
    if warning is None:
        return report
    return replace(
        report,
        warnings=tuple(sorted((*report.warnings, warning))),
        eligible_for_dry_run=False,
    )


def _positive_int(raw_value: str) -> int:
    """Return ``raw_value`` as a strictly positive integer for CLI arguments."""

    try:
        value = int(raw_value)
    except ValueError as exc:
        message = f"{raw_value!r} is not a valid integer"
        raise argparse.ArgumentTypeError(message) from exc
    if value <= 0:
        raise argparse.ArgumentTypeError("value must be a positive integer")
    return value


def _instrument_command(
    command_name: str, handler: Callable[[argparse.Namespace], None]
) -> Callable[[argparse.Namespace], None]:
    """Wrap a CLI handler with telemetry and structured logging."""

    def wrapper(args: argparse.Namespace) -> None:
        telemetry = get_global_telemetry()
        telemetry.increment("cli_invocations_total", command=command_name)
        start = time.perf_counter()
        deterministic_output = command_name in {
            "check",
            "format",
            "inspect",
            "lsp",
            "plan",
            "extensions.describe",
            "extensions.list",
            "extensions.lock",
            "extensions.validate",
        } or (command_name == "run" and bool(getattr(args, "dry_run", False)))
        if not deterministic_output:
            logger.info("Executing command %s", command_name)
        try:
            with instrument_operation(
                f"cli.{command_name}", command=command_name, cid=get_correlation_id()
            ):
                handler(args)
        except SystemExit:
            raise
        except Exception:
            telemetry.increment("cli_invocations_error_total", command=command_name)
            logger.exception("Command %s failed", command_name)
            raise
        else:
            telemetry.increment("cli_invocations_success_total", command=command_name)
        finally:
            elapsed = time.perf_counter() - start
            telemetry.observe("cli_invocation_seconds", elapsed, command=command_name)
            if not deterministic_output:
                logger.info("Command %s completed in %.3fs", command_name, elapsed)

    return wrapper


def _resolve_command_label(args: argparse.Namespace) -> str:
    """Build a dot-delimited label that reflects the parsed sub-command."""

    parts = [
        getattr(args, "command", None),
        getattr(args, "observability_command", None),
        getattr(args, "extensions_command", None),
        getattr(args, "policy_command", None),
        getattr(args, "receipt_command", None),
        getattr(args, "project_command", None),
        getattr(args, "devtools_command", None),
    ]
    return ".".join(part for part in parts if part) or "help"


def _new_execution_namespace(
    extension_namespaces: Mapping[str, object] | None = None,
) -> dict[str, Any]:
    """Return an isolated namespace containing the safe Flow runtime surface."""

    from .runtime import create_safe_globals  # noqa: PLC0415 - keep inspect runtime-free

    return create_safe_globals(extension_namespaces=extension_namespaces)


def _runtime_error_message(error: Exception) -> str:
    if isinstance(error, NameError) and error.name in SIMULATED_OPERATION_NAMES:
        return (
            f"{error.name} is a simulated legacy integration and was removed from "
            "the default Flow runtime. Use flow inspect to identify the call; "
            f"legacy.{error.name}(...) is an explicit marker that also fails."
        )
    return str(error)


def _redact_runtime_error_message(error: Exception, secret_values: Iterable[str]) -> str:
    """Render a bounded runtime error without disclosing activated secret values."""

    message = _runtime_error_message(error)
    for value in sorted({value for value in secret_values if value}, key=len, reverse=True):
        message = message.replace(value, "<redacted>")
    return message


def _destructive_effects(step: PlanStep) -> tuple[str, ...]:
    """Return the concrete effects that explain a destructive preflight result."""

    destructive = tuple(effect for effect in step.side_effects if "delete" in effect)
    if destructive:
        return destructive
    return tuple(effect for effect in step.side_effects if effect != "none")


def _block_destructive_execution(path: str, report: PlanReport) -> None:
    """Report every destructive candidate and stop before workflow execution."""

    print("❌ Destructive execution blocked:", file=sys.stderr)
    print(f"  File: {path}", file=sys.stderr)
    for step in report.steps:
        if step.destructive_status not in {"proven", "possible"}:
            continue
        operation = step.operation or step.invoked_as or "<unknown>"
        effects = ", ".join(_destructive_effects(step)) or "metadata-marked destructive"
        if step.destructive_status == "possible":
            label = "Possible destructive operation from ambiguous binding"
        else:
            label = "Proven destructive operation"
        print(f"  {label}: {operation} at line {step.line}", file=sys.stderr)
        print(f"    destructive side effect: {effects}", file=sys.stderr)
    print(
        "  Re-run this exact command with --allow-destructive to acknowledge "
        "the detected behavior.",
        file=sys.stderr,
    )
    print("  No workflow execution occurred.", file=sys.stderr)
    raise SystemExit(1)


def _warn_incomplete_execution() -> None:
    """Explain the private-beta compatibility policy for uncertain source."""

    print(
        "Warning: static analysis is incomplete; unknown or dynamic effects may exist.",
        file=sys.stderr,
    )
    print(
        "Warning: the destructive gate covers only statically detected destructive operations.",
        file=sys.stderr,
    )
    print(
        "Warning: Flow is not a sandbox and does not provide operating-system isolation.",
        file=sys.stderr,
    )


def _print_plan_compile_error(report: PlanReport) -> None:
    """Render source-aware static-preflight diagnostics for ordinary execution."""

    print("❌ Compilation Error:", file=sys.stderr)
    for diagnostic in report.diagnostics:
        location = f" at line {diagnostic.line}" if diagnostic.line else ""
        print(f"  {diagnostic.message}{location}", file=sys.stderr)
        if diagnostic.source:
            print(f"  {diagnostic.source}", file=sys.stderr)
        if diagnostic.suggestion:
            print(f"  Hint: {diagnostic.suggestion}", file=sys.stderr)


def _repl_safety_sources(
    source: str,
    analysis: WorkflowAnalysis,
    established_sources: Mapping[str, str],
) -> tuple[str, ...]:
    """Materialize each source-order REPL workflow state for static preflight.

    A REPL redefinition replaces one retained definition rather than creating a
    file-level duplicate. Executable statements before a redefinition still use
    the established binding, while later statements use the replacement. Build
    one duplicate-free source per such epoch; future definitions with new names
    remain available for the language's workflow-body forward-reference rule.
    """

    source_lines = source.splitlines()
    current_definitions = tuple(
        definition for definition in analysis.definitions if definition.indent == 0
    )
    current_sources: dict[str, str] = {
        definition.name: "\n".join(source_lines[definition.line - 1 : definition.end_line])
        for definition in current_definitions
    }
    effective_sources = dict(established_sources)
    safety_sources: list[str] = []
    cursor = 1

    def append_epoch(executable_lines: list[str], future_index: int) -> None:
        executable_source = "\n".join(executable_lines)
        if not executable_source.strip():
            return
        visible_sources = dict(effective_sources)
        for future in current_definitions[future_index:]:
            visible_sources.setdefault(future.name, current_sources[future.name])
        chunks = (*visible_sources.values(), executable_source)
        safety_sources.append("\n\n".join(chunk for chunk in chunks if chunk.strip()))

    for index, definition in enumerate(current_definitions):
        append_epoch(source_lines[cursor - 1 : definition.line - 1], index)
        effective_sources[definition.name] = current_sources[definition.name]
        cursor = definition.end_line + 1
    append_epoch(source_lines[cursor - 1 :], len(current_definitions))

    # Validate the final effective graph independently of whether the submission
    # ends with executable lines. Avoid only an exact duplicate definition-only
    # epoch; a trailing executable epoch still needs this graph check.
    final_source = "\n\n".join(chunk for chunk in effective_sources.values() if chunk.strip())
    if final_source and (not safety_sources or safety_sources[-1] != final_source):
        safety_sources.append(final_source)
    return tuple(safety_sources)


def _compile_error_from_plan(report: PlanReport) -> CompileError:
    """Adapt a failed static plan to the REPL's normal compiler-error surface."""

    if report.diagnostics:
        diagnostic = report.diagnostics[0]
        return CompileError(
            diagnostic.message,
            line_no=diagnostic.line,
            text=diagnostic.source,
            suggestion=diagnostic.suggestion,
        )
    return CompileError(
        "REPL safety preflight failed",
        suggestion="Correct the workflow contract errors and submit again.",
    )


def _policy_for_target(state: _TargetState) -> ExecutionPolicy:
    """Load an explicitly selected project policy without evaluating runtime state."""

    policy_path = state.project_selection.policy_path
    if policy_path is None:
        return ExecutionPolicy()
    return load_policy(policy_path)


def _render_policy_block(evaluation: PolicyEvaluation) -> None:
    """Render a policy denial without choosing the surrounding control flow."""

    print("❌ Execution policy blocked this run:", file=sys.stderr)
    print(f"  Decision: {evaluation.decision}", file=sys.stderr)
    for finding in evaluation.findings:
        if finding.decision not in {"deny", "uncertain"}:
            continue
        line = f" at line {finding.line}" if finding.line is not None else ""
        print(f"  - {finding.code}{line}: {finding.message}", file=sys.stderr)
        print(f"    Remediation: {finding.remediation}", file=sys.stderr)
    print(
        "  No extension code, project environment, or workflow operation was activated.",
        file=sys.stderr,
    )


def _block_policy_execution(evaluation: PolicyEvaluation) -> None:
    """Stop execution before extension import or environment activation."""

    _render_policy_block(evaluation)
    raise SystemExit(1)


def _evaluate_execution_policy(state: _TargetState, plan: PlanReport) -> PolicyEvaluation:
    policy = _policy_for_target(state)
    selection = state.project_selection
    working_dir = (
        selection.runtime.working_dir
        if selection.is_project and selection.runtime is not None
        else "."
    )
    return evaluate_policy(
        policy,
        plan,
        project_root=selection.project_root,
        project_working_dir=working_dir,
    )


def _receipt_identity(
    state: _TargetState,
    source_bytes: bytes,
    plan: PlanReport,
    policy_evaluation: PolicyEvaluation | None,
) -> ReceiptIdentity:
    """Build public identity evidence without resolving project environment values."""

    selection = state.project_selection
    project_lock_sha256: str | None = None
    if selection.lock_path is not None and selection.lock_path.is_file():
        project_lock_sha256 = hashlib.sha256(selection.lock_path.read_bytes()).hexdigest()
    extension_lock_sha256: str | None = None
    if selection.extension_lock_path is not None and selection.extension_lock_path.is_file():
        extension_lock_sha256 = hashlib.sha256(
            selection.extension_lock_path.read_bytes()
        ).hexdigest()
    policy_sha256 = (
        policy_evaluation.policy_sha256
        if selection.policy_path is not None and policy_evaluation is not None
        else None
    )
    return ReceiptIdentity(
        flow_version=__version__,
        source_sha256=hashlib.sha256(source_bytes).hexdigest(),
        plan_sha256=plan_sha256(plan),
        project=selection.project_name if selection.is_project else None,
        entry=selection.entry_name if selection.is_project else None,
        project_lock_sha256=project_lock_sha256,
        extension_lock_sha256=extension_lock_sha256,
        policy_sha256=policy_sha256,
        profile=selection.profile if selection.is_project else None,
    )


def _write_requested_receipt(  # noqa: PLR0913
    path: str | None,
    *,
    identity: ReceiptIdentity | None,
    plan: ReceiptPlan | None,
    started: bool,
    completed: bool,
    exit_category: str,
    error_stage: str | None = None,
    exception: Exception | None = None,
    duration_ms: int | None = None,
) -> None:
    """Best-effort receipt persistence that cannot mask the original failure."""

    if path is None or identity is None or plan is None:
        return
    error = (
        None
        if exit_category == "success"
        else ReceiptErrorInfo(
            stage=cast(Any, error_stage),
            category=cast(Any, exit_category),
            exception_type=None if exception is None else type(exception).__name__,
        )
    )
    try:
        receipt = RunReceipt(
            identity=identity,
            plan=plan,
            execution=ReceiptExecution(
                started=started,
                completed=completed,
                exit_category=cast(Any, exit_category),
                duration_ms=duration_ms,
                error=error,
                incomplete=not completed,
            ),
        )
        write_receipt(receipt, path)
    except ReceiptError as receipt_error:
        print(
            f"Warning: requested receipt could not be written ({receipt_error.category}).",
            file=sys.stderr,
        )


def _write_early_failure_receipt(  # noqa: PLR0913
    path: str | None,
    *,
    file: str | None,
    allow_destructive: bool,
    exit_category: str,
    error_stage: str,
    exception: Exception,
) -> None:
    """Record a safe failure when project resolution did not yield a source.

    A malformed manifest can prevent normal source and plan identity from being
    constructed.  The receipt therefore marks the source digest unavailable
    instead of inventing one, while retaining a deterministic empty-preflight
    plan digest and bounded failure identity.
    """

    if path is None:
        return
    source_sha256: str | None = None
    if file is not None:
        try:
            source_sha256 = hashlib.sha256(Path(file).read_bytes()).hexdigest()
        except OSError:
            pass
    empty_plan = plan_source("", file="<unresolved-project>")
    _write_requested_receipt(
        path,
        identity=ReceiptIdentity(
            flow_version=__version__,
            source_sha256=source_sha256,
            plan_sha256=plan_sha256(empty_plan),
        ),
        plan=ReceiptPlan.from_plan_report(
            empty_plan,
            destructive_acknowledgement=allow_destructive,
        ),
        started=False,
        completed=False,
        exit_category=cast(Any, exit_category),
        error_stage=cast(Any, error_stage),
        exception=exception,
    )


def run_file(  # noqa: PLR0913
    path: str,
    *,
    profile: str | None = None,
    allow_destructive: bool = False,
    extensions: Iterable[str] = (),
    lockfile: str | None = None,
    receipt: str | None = None,
    legacy_project: bool = False,
) -> None:
    """Run a direct file while enforcing a parent canonical entry when declared."""

    run_target(
        file=path,
        entry=None,
        profile=profile,
        allow_destructive=allow_destructive,
        extensions=extensions,
        lockfile=lockfile,
        receipt=receipt,
        legacy_project=legacy_project,
    )


def run_target(  # noqa: PLR0912, PLR0913, PLR0915
    *,
    file: str | None,
    entry: str | None,
    profile: str | None = None,
    allow_destructive: bool = False,
    extensions: Iterable[str] = (),
    lockfile: str | None = None,
    receipt: str | None = None,
    legacy_project: bool = False,
) -> None:
    """Run a direct file or named entry after ordered, non-executing preflight."""

    receipt_identity: ReceiptIdentity | None = None
    receipt_plan: ReceiptPlan | None = None
    execution_started_at: float | None = None
    execution_started = False
    activated_secret_values: tuple[str, ...] = ()
    source_path: Path | None = None
    try:
        state = _resolve_target_state(
            file=file,
            entry=entry,
            profile=profile,
            selectors=extensions,
            lockfile=lockfile,
            legacy_project=legacy_project,
        )
        if state.lock_error is not None:
            raise state.lock_error
        file_path = state.project_selection.source_path
        file_identity = _public_target_identity(state, file)
        source_path = file_path
        source = read_flow_source(file_path)
        source_bytes = source.original_bytes
        src = source.text
        # A canonical entry's current lock is checked before static planning,
        # policy evaluation, acknowledgement, imports, or environment access.
        if state.project_selection.is_project:
            validate_lock_enforcement(state.project_selection, flow_version=__version__)
        with instrument_operation("execution.preflight"):
            plan = _with_extension_plan_warning(
                plan_source(src, file=file_identity, context=state.context),
                state.warning,
            )
        receipt_plan = ReceiptPlan.from_plan_report(
            plan,
            destructive_acknowledgement=allow_destructive,
        )
        receipt_identity = _receipt_identity(state, source_bytes, plan, None)
        telemetry = get_global_telemetry()
        if plan.compile_status == "error":
            telemetry.increment("execution_preflight_total", outcome="compile-error")
            _write_requested_receipt(
                receipt,
                identity=receipt_identity,
                plan=receipt_plan,
                started=False,
                completed=False,
                exit_category="compile-failed",
                error_stage="compile",
            )
            _print_plan_compile_error(plan)
            raise SystemExit(1)

        if state.project_selection.is_project:
            evaluation = _evaluate_execution_policy(state, plan)
            receipt_identity = _receipt_identity(state, source_bytes, plan, evaluation)
            if evaluation.decision != "allow":
                telemetry.increment("execution_preflight_total", outcome="policy-blocked")
                _write_requested_receipt(
                    receipt,
                    identity=receipt_identity,
                    plan=receipt_plan,
                    started=False,
                    completed=False,
                    exit_category="policy-denied",
                    error_stage="policy",
                )
                _block_policy_execution(evaluation)
        if plan.destructive_acknowledgement_required and not allow_destructive:
            telemetry.increment("execution_preflight_total", outcome="blocked")
            _write_requested_receipt(
                receipt,
                identity=receipt_identity,
                plan=receipt_plan,
                started=False,
                completed=False,
                exit_category="destructive-acknowledgement-denied",
                error_stage="destructive-acknowledgement",
            )
            _block_destructive_execution(file_identity, plan)
        if not plan.plan_complete:
            telemetry.increment("execution_preflight_total", outcome="incomplete")
            _warn_incomplete_execution()
        else:
            telemetry.increment("execution_preflight_total", outcome="complete")

        # Lock metadata is sufficient for static analysis, but it is not an
        # instruction to import code. Execution still needs a selected source.
        if state.extension_lock is not None and not state.extension_selection.sources:
            static_analysis = analyze_workflows(src, context=state.context)
            locked_call = next(
                (call for call in static_analysis.calls if call.binding == "extension"),
                None,
            )
            if locked_call is not None:
                namespace_name, _, hook_name = locked_call.name.partition(".")
                raise ExtensionError(
                    "discovery",
                    "selection-required",
                    namespace=namespace_name,
                    hook=hook_name or None,
                )

        manager = ExtensionManager(flow_version=__version__)
        manifests: tuple[ExtensionManifest, ...] = ()
        if state.extension_selection.sources:
            manifests = manager.discover_selected(
                state.extension_selection,
                flow_version=__version__,
            )
            actual_lock = create_extension_lock(
                zip(manager.sources, manifests, strict=True),
                flow_version=__version__,
            )
            if (
                state.extension_lock is not None
                and actual_lock.to_dict() != state.extension_lock.to_dict()
            ):
                raise ExtensionError("lock", "stale-lock")

        execution_context = _extension_context(manifests)
        execution_plan = plan_source(src, file=file_identity, context=execution_context)
        if state.project_selection.is_project and plan_sha256(execution_plan) != plan_sha256(plan):
            # Execution extensions are only admitted after their source and
            # manifest data reproduce the locked metadata.  Preserve the
            # stronger receipt/policy invariant as well: the plan about to
            # execute must be byte-for-byte the plan that passed preflight.
            raise ExtensionError("lock", "preflight-plan-mismatch")
        if execution_plan.compile_status == "error":
            _write_requested_receipt(
                receipt,
                identity=receipt_identity,
                plan=receipt_plan,
                started=False,
                completed=False,
                exit_category="compile-failed",
                error_stage="compile",
            )
            _print_plan_compile_error(execution_plan)
            raise SystemExit(1)
        if execution_plan.destructive_acknowledgement_required and not allow_destructive:
            _write_requested_receipt(
                receipt,
                identity=receipt_identity,
                plan=receipt_plan,
                started=False,
                completed=False,
                exit_category="destructive-acknowledgement-denied",
                error_stage="destructive-acknowledgement",
            )
            _block_destructive_execution(file_identity, execution_plan)

        analysis = analyze_workflows(src, context=execution_context)
        code = compile_flow(src, analysis=analysis, context=execution_context)
        extension_namespaces = manager.register_selected(
            None,
            reserved_names=_extension_reserved_names(),
            workflow_names=analysis.workflow_names,
            flow_version=__version__,
        )
        namespace = _new_execution_namespace(extension_namespaces)
        if state.project_selection.is_project:
            with state.project_selection.activation() as activated_values:
                activated_secret_values = tuple(
                    activated_values.get(definition.name, "")
                    for definition in state.project_selection.environment
                    if definition.secret
                )
                execution_started_at = time.perf_counter()
                execution_started = True
                exec(compile(code, file_identity, "exec"), namespace, namespace)  # noqa: S102
        else:
            assert state.legacy_project is not None
            with state.legacy_project.activation():
                execution_started_at = time.perf_counter()
                execution_started = True
                exec(compile(code, file_identity, "exec"), namespace, namespace)  # noqa: S102
        assert execution_started_at is not None
        _write_requested_receipt(
            receipt,
            identity=receipt_identity,
            plan=receipt_plan,
            started=True,
            completed=True,
            exit_category="success",
            duration_ms=int((time.perf_counter() - execution_started_at) * 1000),
        )
    except (FlowConfigError, ProjectManifestError) as exc:
        if receipt_identity is None:
            _write_early_failure_receipt(
                receipt,
                file=file,
                allow_destructive=allow_destructive,
                exit_category="project-validation-failed",
                error_stage="project-validation",
                exception=exc,
            )
        else:
            _write_requested_receipt(
                receipt,
                identity=receipt_identity,
                plan=receipt_plan,
                started=False,
                completed=False,
                exit_category="project-validation-failed",
                error_stage="project-validation",
                exception=exc,
            )
        print("❌ Configuration Error:", file=sys.stderr)
        print(f"  {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
    except PortabilityError as exc:
        _write_requested_receipt(
            receipt,
            identity=receipt_identity,
            plan=receipt_plan,
            started=False,
            completed=False,
            exit_category="project-validation-failed",
            error_stage="project-validation",
            exception=exc,
        )
        print("❌ Source Error:", file=sys.stderr)
        print(f"  {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
    except ProjectLifecycleError as exc:
        if receipt_identity is None:
            stale_lock = exc.category.startswith("project-lock-")
            _write_early_failure_receipt(
                receipt,
                file=str(source_path) if source_path is not None else file,
                allow_destructive=allow_destructive,
                exit_category="stale-lock" if stale_lock else "project-validation-failed",
                error_stage="project-lock" if stale_lock else "project-validation",
                exception=exc,
            )
        print("❌ Configuration Error:", file=sys.stderr)
        print(f"  {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
    except PolicyError as exc:
        _write_requested_receipt(
            receipt,
            identity=receipt_identity,
            plan=receipt_plan,
            started=False,
            completed=False,
            exit_category="project-validation-failed",
            error_stage="project-validation",
            exception=exc,
        )
        print("❌ Policy Error:", file=sys.stderr)
        print(f"  {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
    except ExtensionError as exc:
        if receipt_identity is None:
            _write_early_failure_receipt(
                receipt,
                file=file,
                allow_destructive=allow_destructive,
                exit_category="extension-failed",
                error_stage="extension",
                exception=exc,
            )
        else:
            _write_requested_receipt(
                receipt,
                identity=receipt_identity,
                plan=receipt_plan,
                started=False,
                completed=False,
                exit_category="extension-failed",
                error_stage="extension",
                exception=exc,
            )
        print("❌ Extension Error:", file=sys.stderr)
        print(f"  {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
    except CompileError as exc:
        _write_requested_receipt(
            receipt,
            identity=receipt_identity,
            plan=receipt_plan,
            started=False,
            completed=False,
            exit_category="compile-failed",
            error_stage="compile",
            exception=exc,
        )
        print("❌ Compilation Error:", file=sys.stderr)
        print(str(exc), file=sys.stderr)
        raise SystemExit(1) from exc
    except SyntaxError as exc:
        _write_requested_receipt(
            receipt,
            identity=receipt_identity,
            plan=receipt_plan,
            started=execution_started,
            completed=False,
            exit_category="runtime-failed" if execution_started else "compile-failed",
            error_stage="runtime" if execution_started else "compile",
            exception=exc,
            duration_ms=(
                int((time.perf_counter() - execution_started_at) * 1000)
                if execution_started_at is not None
                else None
            ),
        )
        print("❌ Syntax Error in compiled code:", file=sys.stderr)
        print(f"  {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
    except KeyboardInterrupt:
        _write_requested_receipt(
            receipt,
            identity=receipt_identity,
            plan=receipt_plan,
            started=execution_started,
            completed=False,
            exit_category="interrupted",
            error_stage="interruption",
            duration_ms=(
                int((time.perf_counter() - execution_started_at) * 1000)
                if execution_started_at is not None
                else None
            ),
        )
        raise
    except Exception as exc:
        _write_requested_receipt(
            receipt,
            identity=receipt_identity,
            plan=receipt_plan,
            started=execution_started,
            completed=False,
            exit_category="runtime-failed" if execution_started else "project-validation-failed",
            error_stage="runtime" if execution_started else "project-validation",
            exception=exc,
            duration_ms=(
                int((time.perf_counter() - execution_started_at) * 1000)
                if execution_started_at is not None
                else None
            ),
        )
        print("❌ Runtime Error:", file=sys.stderr)
        print(
            f"  {_redact_runtime_error_message(exc, activated_secret_values)}",
            file=sys.stderr,
        )
        raise SystemExit(1) from exc


def repl(  # noqa: PLR0912, PLR0915
    *,
    profile: str | None = None,
    allow_destructive: bool = False,
    extensions: Iterable[str] = (),
    lockfile: str | None = None,
) -> None:
    """Start an interactive Flow REPL applying the optional config *profile*."""
    selected_extensions = tuple(extensions)
    canonical_state: _TargetState | None = None
    legacy_state: _ExtensionState | None = None
    try:
        try:
            canonical_state = _resolve_target_state(
                file=None,
                entry=None,
                profile=profile,
                selectors=selected_extensions,
                lockfile=lockfile,
            )
        except ProjectManifestError as exc:
            if str(exc) != "no canonical flow.toml project was found":
                raise
            legacy_state = _resolve_extension_state(
                source_path=None,
                profile=profile,
                selectors=selected_extensions,
                lockfile=lockfile,
            )
        manager = ExtensionManager(flow_version=__version__)
        manifests: tuple[ExtensionManifest, ...] = ()
        if canonical_state is not None:
            # REPL launch validates only public project evidence.  Extension
            # imports and secret activation are deferred until a submitted
            # workflow has passed its policy and acknowledgement gates.
            validate_lock_enforcement(
                canonical_state.project_selection,
                flow_version=__version__,
            )
            if canonical_state.lock_error is not None:
                raise canonical_state.lock_error
            selection = canonical_state.extension_selection
            metadata_lock = canonical_state.extension_lock
            context = canonical_state.context
            warning = canonical_state.warning
            extension_namespaces: Mapping[str, object] = {}
        else:
            assert legacy_state is not None
            if legacy_state.lock_error is not None:
                raise legacy_state.lock_error
            selection = legacy_state.selection
            metadata_lock = legacy_state.lock
            if selection.sources:
                manifests = manager.discover_selected(
                    selection,
                    flow_version=__version__,
                )
                actual_lock = create_extension_lock(
                    zip(manager.sources, manifests, strict=True),
                    flow_version=__version__,
                )
                if metadata_lock is not None and actual_lock.to_dict() != metadata_lock.to_dict():
                    raise ExtensionError("lock", "stale-lock")
            context = _extension_context(manifests) if manifests else legacy_state.context
            warning = legacy_state.warning
            extension_namespaces = manager.register_selected(
                None,
                reserved_names=_extension_reserved_names(),
                flow_version=__version__,
            )
    except (FlowConfigError, ProjectLifecycleError, ProjectManifestError, ExtensionError) as exc:
        label = "Extension" if isinstance(exc, ExtensionError) else "Configuration"
        print(f"❌ {label} Error:", file=sys.stderr)
        print(f"  {exc}", file=sys.stderr)
        sys.exit(1)

    if warning is not None:
        print(f"Warning: {warning}", file=sys.stderr)

    print(f"Flow REPL {__version__} — The unified automation language")
    print("Supports both declarative commands and pipeline operations")
    print("Blank line to execute, Ctrl+C to exit")
    print()

    buf: list[str] = []
    established_workflows: dict[str, AnalyzedWorkflowDefinition] = {}
    established_workflow_sources: dict[str, str] = {}
    # Canonical projects must not create an execution namespace until an
    # actual submission has passed lock, policy, and acknowledgement checks.
    # Legacy REPL compatibility keeps its existing eager session namespace.
    namespace: dict[str, Any] | None = (
        None if canonical_state is not None else _new_execution_namespace(extension_namespaces)
    )
    session_activation = (
        legacy_state.project.activation() if legacy_state is not None else nullcontext()
    )
    with session_activation:
        while True:
            try:
                prompt = "… " if buf else ">>> "
                line = input(prompt)
            except (EOFError, KeyboardInterrupt):
                print("\nGoodbye!")
                break

            if line.strip() == "":
                if buf:
                    try:
                        src = "\n".join(buf)
                        if canonical_state is not None:
                            # A session can outlive a lock refresh or source
                            # edit, so verify current public lock evidence
                            # before analyzing each submitted workflow.
                            validate_lock_enforcement(
                                canonical_state.project_selection,
                                flow_version=__version__,
                            )
                        analysis = analyze_workflows(
                            src,
                            context=context,
                            mode="repl-submission",
                            established_definitions=established_workflows,
                        )
                        if analysis.diagnostics:
                            diagnostic = analysis.diagnostics[0]
                            raise CompileError(
                                diagnostic.message,
                                line_no=diagnostic.line,
                                text=diagnostic.source,
                                suggestion=diagnostic.suggestion,
                            )
                        if not selection.sources:
                            locked_call = next(
                                (call for call in analysis.calls if call.binding == "extension"),
                                None,
                            )
                            if locked_call is not None:
                                namespace_name, _, hook_name = locked_call.name.partition(".")
                                raise ExtensionError(
                                    "discovery",
                                    "selection-required",
                                    namespace=namespace_name,
                                    hook=hook_name or None,
                                )
                        safety_sources = _repl_safety_sources(
                            src,
                            analysis,
                            established_workflow_sources,
                        )
                        submission_plans = tuple(
                            plan_source(
                                safety_source,
                                file="<repl>",
                                context=context,
                            )
                            for safety_source in safety_sources
                        )
                        failed_plan = next(
                            (plan for plan in submission_plans if plan.compile_status == "error"),
                            None,
                        )
                        if failed_plan is not None:
                            raise _compile_error_from_plan(failed_plan)
                        if canonical_state is not None:
                            blocked_evaluation = next(
                                (
                                    evaluation
                                    for plan in submission_plans
                                    if (
                                        evaluation := _evaluate_execution_policy(
                                            canonical_state,
                                            plan,
                                        )
                                    ).decision
                                    != "allow"
                                ),
                                None,
                            )
                            if blocked_evaluation is not None:
                                _render_policy_block(blocked_evaluation)
                                buf = []
                                continue
                        if (
                            any(
                                plan.destructive_acknowledgement_required
                                for plan in submission_plans
                            )
                            and not allow_destructive
                        ):
                            print("❌ Destructive execution blocked:")
                            print(
                                "  Restart with 'flow repl --allow-destructive' "
                                "to acknowledge this submission."
                            )
                            buf = []
                            continue
                        execution_context = context
                        if canonical_state is not None:
                            # The metadata lock guided static analysis only.
                            # Import and registration happen now, after all
                            # policy/acknowledgement gates have passed.
                            if selection.sources:
                                manifests = manager.discover_selected(
                                    selection,
                                    flow_version=__version__,
                                )
                                actual_lock = create_extension_lock(
                                    zip(manager.sources, manifests, strict=True),
                                    flow_version=__version__,
                                )
                                if (
                                    metadata_lock is not None
                                    and actual_lock.to_dict() != metadata_lock.to_dict()
                                ):
                                    raise ExtensionError("lock", "stale-lock")
                            execution_context = (
                                _extension_context(manifests) if manifests else context
                            )
                            extension_namespaces = manager.register_selected(
                                None,
                                reserved_names=_extension_reserved_names(),
                                workflow_names=analysis.workflow_names,
                                flow_version=__version__,
                            )
                            if namespace is None:
                                namespace = _new_execution_namespace(extension_namespaces)
                            else:
                                namespace.update(extension_namespaces)
                        execution_analysis = analyze_workflows(
                            src,
                            context=execution_context,
                            mode="repl-submission",
                            established_definitions=established_workflows,
                        )
                        code = compile_flow(
                            src,
                            analysis=execution_analysis,
                            context=execution_context,
                            mode="repl-submission",
                            established_definitions=established_workflows,
                        )
                        if canonical_state is not None:
                            assert namespace is not None
                            with canonical_state.project_selection.activation():
                                exec(  # noqa: S102
                                    compile(code, "<repl>", "exec"),
                                    namespace,
                                    namespace,
                                )
                        else:
                            assert namespace is not None
                            exec(  # noqa: S102
                                compile(code, "<repl>", "exec"),
                                namespace,
                                namespace,
                            )
                        established_workflows.update(
                            {
                                definition.name: definition
                                for definition in execution_analysis.definitions
                            }
                        )
                        source_lines = src.splitlines()
                        for definition in execution_analysis.definitions:
                            established_workflow_sources.pop(definition.name, None)
                            established_workflow_sources[definition.name] = "\n".join(
                                source_lines[definition.line - 1 : definition.end_line]
                            )
                    except CompileError as e:
                        print("❌ Compilation Error:")
                        print(str(e))
                    except ExtensionError as e:
                        print("❌ Extension Error:")
                        print(str(e))
                    except SyntaxError as e:
                        print(f"❌ Syntax Error: {e}")
                    except Exception as e:
                        print(f"❌ Error: {_runtime_error_message(e)}")
                    buf = []
                continue

            buf.append(line)


def show_examples() -> None:
    """Print curated Flow language examples covering core language styles."""
    examples = [
        (
            "Basic Usage",
            """# Declarative style
read "data.txt" -> content
print "File has " + str(len(content)) + " characters"

# Pipeline style
content | grep("error") | write("errors.txt")""",
        ),
        (
            "File Processing",
            """# Mixed style - process log files
for logfile in files("*.log"):
  read logfile -> logs
  logs | grep("ERROR|WARNING") | count() -> issues
  if issues > 0:
    print logfile + " has " + str(issues) + " issues"
    logs | grep("CRITICAL") | append("critical.txt")""",
        ),
        (
            "Data Pipeline",
            """# ETL-style data processing
csv_read("data.csv") -> records
for record in records:
  if record["status"] == "active":
    record["processed"] = "yes"

json_dump(records) | write("processed.json")""",
        ),
    ]

    print("Flow Language Examples:")
    print("=" * 50)
    for title, code in examples:
        print(f"\n{title}:")
        print("-" * len(title))
        print(code)
        print()


def start_observability(host: str, port: int) -> None:
    """Start the observability HTTP server."""

    server = ObservabilityServer(host=host, port=port)
    server.start()
    print(f"Observability server running on http://{host}:{port}")
    print("Press Ctrl+C to stop.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("Stopping observability server…")
        server.stop()


def print_telemetry_snapshot(format: str) -> None:
    """Emit the current telemetry snapshot as JSON or Prometheus text."""

    telemetry = get_global_telemetry()
    snapshot = telemetry.snapshot()
    if format == "json":
        print(json.dumps(snapshot, indent=2, sort_keys=True))
    else:
        exporter = PrometheusTextExporter()
        print(exporter.export_metrics(snapshot), end="")


def print_traces(limit: int, format: str) -> None:
    """Print the most recent telemetry spans with optional JSON formatting."""

    telemetry = get_global_telemetry()
    spans = telemetry.spans_snapshot(limit=limit)
    if format == "json":
        print(json.dumps({"spans": spans}, indent=2, sort_keys=True))
        return

    if not spans:
        print("No spans recorded yet.")
        return

    print("Recent telemetry spans (newest last):")
    for span in spans:
        duration = span["duration"]
        name = span["name"]
        status = span["status"]
        attributes = ", ".join(f"{key}={value}" for key, value in span["attributes"].items())
        line = f"- {name} [{status}] {duration:.6f}s"
        if attributes:
            line += f" ({attributes})"
        if "error" in span:
            line += f" error={span['error']}"
        print(line)


def print_health_checks(format: str) -> None:
    """Render health check results in JSON or human-readable text."""

    registry = get_health_registry()
    results = registry.run_checks()
    checks: dict[str, dict[str, object]] = {
        name: {
            "status": result.status,
            "detail": result.detail,
            "duration_seconds": result.duration_seconds,
        }
        for name, result in sorted(results.items())
    }
    summary = {
        "status": aggregate_status(results.values()),
        "checks": checks,
    }
    if format == "json":
        print(json.dumps(summary, indent=2, sort_keys=True))
        return

    print("Flow Health Checks")
    print("==================")
    print(f"Overall status: {summary['status']}")
    for name, payload in checks.items():
        detail = payload["detail"]
        duration = payload["duration_seconds"]
        status = payload["status"]
        print(f"- {name}: {status} ({detail}) [{duration:.4f}s]")


def _selected_extension_manager(
    *,
    path: str | None,
    profile: str | None,
    selectors: Iterable[str],
    lockfile: str | None,
) -> tuple[ExtensionManager, ExtensionSelection, Path]:
    source_path = None if path is None else Path(path)
    canonical = _canonical_extension_state(
        path=path,
        profile=profile,
        selectors=selectors,
        lockfile=lockfile,
        require_lock=False,
    )
    if canonical is None:
        project = FlowProjectConfig.load(source_path, profile=profile)
        selection = ExtensionSelection.parse(
            (*project.extension_modules, *selectors),
            include_environment=True,
        )
        resolved_lock_path = _extension_lock_path(project, source_path, lockfile)
    else:
        selection = canonical.selection
        resolved_lock_path = canonical.lock_path
    manager = ExtensionManager(flow_version=__version__)
    manager.discover_selected(selection, flow_version=__version__)
    manager.register_selected(
        None,
        reserved_names=_extension_reserved_names(),
        flow_version=__version__,
    )
    return manager, selection, resolved_lock_path


def validate_extensions(
    *,
    path: str | None = None,
    profile: str | None = None,
    selectors: Iterable[str] = (),
    lockfile: str | None = None,
    format: str = "text",
) -> None:
    """Import and fully validate one explicit extension selection."""

    manager, selection, _lock_path = _selected_extension_manager(
        path=path,
        profile=profile,
        selectors=selectors,
        lockfile=lockfile,
    )
    payload = {
        "extension_code_imported": bool(selection.sources),
        "extensions": [manifest.to_dict() for manifest in manager.describe()],
        "result": "valid",
    }
    if format == "json":
        print(json.dumps(payload, indent=2, sort_keys=True))
        return
    print(f"Extension code imported: {'yes' if selection.sources else 'no'}")
    print(f"Validated extensions: {len(manager.manifests)}")
    for manifest in manager.manifests:
        print(f"- {manifest.name} ({manifest.namespace}, {manifest.version})")


def lock_extensions(
    *,
    path: str | None = None,
    profile: str | None = None,
    selectors: Iterable[str] = (),
    lockfile: str | None = None,
    format: str = "text",
) -> None:
    """Import a selection and write its deterministic public metadata lock."""

    manager, selection, lock_path = _selected_extension_manager(
        path=path,
        profile=profile,
        selectors=selectors,
        lockfile=lockfile,
    )
    lock = create_extension_lock(
        zip(manager.sources, manager.manifests, strict=True),
        flow_version=__version__,
    )
    write_extension_lock(lock, lock_path, flow_version=__version__)
    lock_identity = public_identity(lockfile or lock_path.as_posix())
    payload = {
        "extension_code_imported": bool(selection.sources),
        "extension_count": len(lock.extensions),
        "lockfile": lock_identity,
        "result": "written",
    }
    if format == "json":
        print(json.dumps(payload, indent=2, sort_keys=True))
        return
    print(f"Extension code imported: {'yes' if selection.sources else 'no'}")
    print(f"Wrote {len(lock.extensions)} extension(s) to {lock_identity}")


def _locked_extension_state(
    *,
    path: str | None,
    profile: str | None,
    selectors: Iterable[str],
    lockfile: str | None,
) -> _ExtensionState:
    source_path = None if path is None else Path(path)
    state = _canonical_extension_state(
        path=path,
        profile=profile,
        selectors=selectors,
        lockfile=lockfile,
        require_lock=True,
    )
    if state is None:
        state = _resolve_extension_state(
            source_path=source_path,
            profile=profile,
            selectors=selectors,
            lockfile=lockfile,
        )
    if state.lock is None:
        if state.lock_error is not None:
            raise state.lock_error
        raise ExtensionError("lock", "missing-lock")
    return state


def list_extensions(
    *,
    path: str | None = None,
    profile: str | None = None,
    selectors: Iterable[str] = (),
    lockfile: str | None = None,
    format: str = "text",
) -> None:
    """List validated lock metadata without importing extension code."""

    state = _locked_extension_state(
        path=path,
        profile=profile,
        selectors=selectors,
        lockfile=lockfile,
    )
    assert state.lock is not None
    extensions = [
        {
            "name": entry.manifest.name,
            "namespace": entry.manifest.namespace,
            "source": entry.source.to_dict(),
            "version": entry.manifest.version,
        }
        for entry in state.lock.extensions
    ]
    payload = {"extension_code_imported": False, "extensions": extensions}
    if format == "json":
        print(json.dumps(payload, indent=2, sort_keys=True))
        return
    print("Extension code imported: no")
    print(f"Locked extensions: {len(extensions)}")
    for extension in extensions:
        print(f"- {extension['name']} ({extension['namespace']}, {extension['version']})")


def describe_extensions(  # noqa: PLR0913
    name: str,
    *,
    path: str | None = None,
    profile: str | None = None,
    selectors: Iterable[str] = (),
    lockfile: str | None = None,
    format: str = "text",
) -> None:
    """Describe one locked extension without importing its module."""

    state = _locked_extension_state(
        path=path,
        profile=profile,
        selectors=selectors,
        lockfile=lockfile,
    )
    assert state.lock is not None
    entry = next(
        (
            item
            for item in state.lock.extensions
            if name in {item.manifest.name, item.manifest.namespace}
        ),
        None,
    )
    if entry is None:
        raise ExtensionError("lock", "extension-not-found", extension=name)
    payload = {
        "extension_code_imported": False,
        "manifest": entry.manifest.to_dict(),
        "source": entry.source.to_dict(),
    }
    if format == "json":
        print(json.dumps(payload, indent=2, sort_keys=True))
        return
    manifest = entry.manifest
    print("Extension code imported: no")
    print(f"Name: {manifest.name}")
    print(f"Namespace: {manifest.namespace}")
    print(f"Version: {manifest.version}")
    print(f"Description: {manifest.description}")
    print("Hooks:")
    for hook in sorted(manifest.hooks, key=lambda item: item.name):
        print(
            f"- {manifest.namespace}.{hook.name}: {hook.description} "
            f"effects={','.join(sorted(hook.side_effects))} "
            f"destructive={'yes' if hook.destructive else 'no'}"
        )
        if manifest.schema_version != MANIFEST_SCHEMA_VERSION:
            print("  arguments: legacy metadata unavailable; regenerate the lock")
            continue
        for argument in hook.arguments:
            print(
                f"  argument {argument.position} {argument.name}: "
                f"{'required' if argument.required else 'optional'} "
                f"roles={','.join(argument.roles)} "
                f"sensitive={'yes' if argument.sensitive else 'no'}"
            )


def project_inspect(
    path: str | None,
    apply_config: bool,
    profile: str | None,
    legacy_project: bool = False,
) -> None:
    """Show project configuration details for *path* and optionally apply them."""
    try:
        selection = resolve_project_selection(start=path, profile=profile, require_project=True)
        if apply_config:
            raise ProjectManifestError(
                "canonical project inspection never activates environment values; use flow run"
            )
        status = project_status(selection, flow_version=__version__)
    except ProjectManifestError as exc:
        if str(exc) != "no canonical flow.toml project was found":
            print("❌ Configuration Error:", file=sys.stderr)
            print(f"  {exc}", file=sys.stderr)
            raise SystemExit(1) from exc
        if not legacy_project:
            print("❌ Configuration Error:", file=sys.stderr)
            print(
                "  no canonical flow.toml project was found; use project migrate "
                "or pass --legacy-project for temporary compatibility",
                file=sys.stderr,
            )
            raise SystemExit(1) from None
        # Legacy inspection is an explicit temporary compatibility path.
        try:
            config = FlowProjectConfig.load(path, profile=profile)
        except FlowConfigError as legacy_error:
            print("❌ Configuration Error:", file=sys.stderr)
            print(f"  {legacy_error}", file=sys.stderr)
            raise SystemExit(1) from legacy_error
        print(config.summary())
        if apply_config:
            applied = config.apply()
            if applied:
                print("\nApplied environment overrides:")
                for key, value in applied.items():
                    label = "<cleared>" if value is None else "<set>"
                    print(f"  - {key}={label}")
        return
    except ProjectLifecycleError as exc:
        print("❌ Configuration Error:", file=sys.stderr)
        print(f"  {exc}", file=sys.stderr)
        sys.exit(1)

    summary = public_project_summary(status)
    lock_summary = cast(Mapping[str, object], summary["lock"])
    print(f"Project: {summary['project']}")
    print(f"Active profile: {summary['profile'] or '<none>'}")
    print(f"Default selected entry: {summary['entry']}")
    print(f"Project lock: {lock_summary['status']}")
    if summary["project_lock_sha256"] is not None:
        print(f"Project lock SHA-256: {summary['project_lock_sha256']}")
    print("Project environment: declared references only; values were not resolved.")


def project_init(path: str, name: str, force: bool) -> None:
    """Create a canonical schema-1.0 manifest and one safe starter entry."""
    target = Path(path)
    try:
        if target.name != "flow.toml":
            raise ProjectManifestError(
                "schema-1.0 project initialization requires a manifest named flow.toml"
            )
        if target.exists() and not force:
            raise ProjectManifestError(f"refusing to overwrite existing configuration: {target}")
        target.parent.mkdir(parents=True, exist_ok=True)
        manifest = scaffold_manifest(name)
        entry = target.parent / "flows" / "main.flow"
        entry.parent.mkdir(parents=True, exist_ok=True)
        if not entry.exists():
            atomic_write_bytes(entry, b'print "Hello from Flow"\n', mode=0o600)
        created = atomic_write_bytes(target, manifest.to_toml().encode("utf-8"), mode=0o600)
    except (AtomicWriteError, OSError, ProjectManifestError) as exc:
        print("❌ Configuration Error:", file=sys.stderr)
        print(f"  {exc}", file=sys.stderr)
        sys.exit(1)
    else:
        print(f"Created Flow configuration at {created}")


def _resolve_project_from_path(path: str | None, profile: str | None) -> ProjectSelection:
    return resolve_project_selection(start=path, profile=profile, require_project=True)


def project_lock(path: str | None, profile: str | None, check: bool, output_format: str) -> None:
    """Create or check a deterministic project lock without importing project code."""

    try:
        selection = _resolve_project_from_path(path, profile)
        if check:
            result = check_selected_project_lock(selection, flow_version=__version__)
            payload = {"lock": result.to_dict(), "selection": selection.to_dict()}
            if output_format == "json":
                print(json.dumps(payload, indent=2, sort_keys=True))
            else:
                print(f"Project lock: {result.status}")
                for reason in result.reasons:
                    print(f"- {reason}")
            if not result.is_fresh:
                raise SystemExit(1)
            return
        if selection.lock_path is None:
            raise ProjectLifecycleError("lock-path-unavailable")
        lock = expected_project_lock(selection, flow_version=__version__)
        write_project_lock(lock, selection.lock_path, flow_version=__version__)
    except (ProjectLifecycleError, ProjectLockError, ProjectManifestError) as exc:
        print("❌ Project Lock Error:", file=sys.stderr)
        print(f"  {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
    if output_format == "json":
        print(
            json.dumps(
                {"path": selection.to_dict()["lock_path"], "result": "written"},
                indent=2,
                sort_keys=True,
            )
        )
    else:
        print(f"Wrote project lock: {selection.to_dict()['lock_path']}")


def project_status_command(path: str | None, profile: str | None, output_format: str) -> None:
    """Report public project and lock identity without activating environment values."""

    try:
        status = project_status(_resolve_project_from_path(path, profile), flow_version=__version__)
    except (ProjectLifecycleError, ProjectManifestError) as exc:
        print("❌ Project Status Error:", file=sys.stderr)
        print(f"  {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
    payload = status.to_dict()
    if output_format == "json":
        print(json.dumps(payload, indent=2, sort_keys=True))
        return
    summary = public_project_summary(status)
    lock_summary = cast(Mapping[str, object], summary["lock"])
    print(f"Project: {summary['project']}")
    print(f"Profile: {summary['profile'] or '<none>'}")
    print(f"Entry: {summary['entry']}")
    print(f"Lock: {lock_summary['status']}")


def project_validate(path: str | None, profile: str | None, output_format: str) -> None:
    """Validate every declared entry statically without resolving secrets or imports."""

    try:
        selection = _resolve_project_from_path(path, profile)
        assert selection.manifest_path is not None
        manifest = load_manifest(selection.manifest_path)
        reports: list[dict[str, object]] = []
        for name, _relative_path in manifest.entries:
            state = _resolve_target_state(
                file=None,
                entry=name,
                profile=profile,
                start=selection.manifest_path.parent,
            )
            report = replace(
                plan_file(str(state.project_selection.source_path), context=state.context),
                file=_public_target_identity(state, None),
            )
            evaluation = _evaluate_execution_policy(state, report)
            reports.append(
                {
                    "entry": name,
                    "plan_complete": report.plan_complete,
                    "plan_status": report.compile_status,
                    "policy": evaluation.to_dict(),
                }
            )
        valid = all(
            item["plan_status"] == "ok"
            and cast(Mapping[str, object], item["policy"])["decision"] == "allow"
            for item in reports
        )
    except (ExtensionError, OSError, PolicyError, PortabilityError, ProjectManifestError) as exc:
        print("❌ Project Validation Error:", file=sys.stderr)
        print(f"  {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
    payload = {"entries": reports, "result": "valid" if valid else "invalid"}
    if output_format == "json":
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        for report_row in reports:
            decision = cast(Mapping[str, object], report_row["policy"])["decision"]
            print(f"{report_row['entry']}: plan={report_row['plan_status']} policy={decision}")
    if not valid:
        raise SystemExit(1)


def project_bundle(
    path: str | None,
    profile: str | None,
    output: str | None,
    replace_output: bool,
    output_format: str,
) -> None:
    """Create a reproducible project bundle from a fresh lock without execution."""

    try:
        selection = _resolve_project_from_path(path, profile)
        if (
            selection.project_root is None
            or selection.manifest_path is None
            or selection.lock_path is None
        ):
            raise ProjectLifecycleError("bundle-project-selection-required")
        manifest = load_manifest(selection.manifest_path)
        resolved = manifest.resolve_profile(selection.profile)
        target = (
            Path(output) if output is not None else selection.project_root / "project.flowbundle"
        )
        entry_paths = {
            name: selection.project_root / relative_path for name, relative_path in manifest.entries
        }
        extension_lock = (
            selection.extension_lock_path
            if selection.extension_lock_path is not None and selection.extension_lock_path.exists()
            else None
        )
        policy = selection.policy_path if selection.policy_path is not None else None
        bundle_manifest = create_bundle(
            selection.project_root,
            selection.manifest_path,
            selection.lock_path,
            entry_paths,
            target,
            extension_lock_path=extension_lock,
            policy_path=policy,
            profile=resolved.profile,
            flow_version=__version__,
            replace=replace_output,
        )
    except (
        BundleCreationError,
        ProjectLifecycleError,
        ProjectManifestError,
        ProjectLockError,
    ) as exc:
        print("❌ Project Bundle Error:", file=sys.stderr)
        print(f"  {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
    payload = bundle_manifest.to_dict()
    if output_format == "json":
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(f"Created project bundle: {target.as_posix()}")
        print(f"Bundle project: {bundle_manifest.project_name}")
        print(f"Entries: {len(bundle_manifest.entries)}")


def project_verify_bundle(bundle_path: str, output_format: str, *, inspect: bool) -> None:
    """Verify or inspect an untrusted bundle without extraction or execution."""

    try:
        inspection = inspect_bundle(bundle_path) if inspect else verify_bundle(bundle_path)
    except BundleVerificationError as exc:
        print("❌ Bundle Verification Error:", file=sys.stderr)
        print(f"  {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
    payload = inspection.to_dict()
    if output_format == "json":
        print(json.dumps(payload, indent=2, sort_keys=True))
        return
    action = "Bundle inspection" if inspect else "Bundle verification"
    print(f"{action}: valid")
    print(f"Project: {inspection.manifest.project_name}")
    print(f"Entries: {len(inspection.manifest.entries)}")
    print(f"Archive members: {inspection.member_count}")


def project_migrate(
    path: str | None,
    *,
    check: bool,
    write: bool,
    replace: bool,
    output_format: str,
) -> None:
    """Report or explicitly write one strict legacy-to-canonical migration."""

    try:
        if check == write:
            raise MigrationError("select-exactly-one-migration-mode")
        if replace and not write:
            raise MigrationError("replace-requires-write")
        report = build_migration_report(path)
        if write:
            result = write_migration(report, replace=replace)
            payload: dict[str, object] = {
                "report": report.to_dict(),
                "result": result.to_dict(),
            }
            if output_format == "json":
                print(json.dumps(payload, indent=2, sort_keys=True))
            else:
                print(f"Migrated {result.source_path.name} to {result.target_path.name}")
                if result.backup_path is not None:
                    print(f"Created backup: {result.backup_path.name}")
            return
    except MigrationError as exc:
        print("❌ Project Migration Error:", file=sys.stderr)
        print(f"  {exc}", file=sys.stderr)
        raise SystemExit(1) from exc

    payload = report.to_dict()
    if output_format == "json":
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(f"Migration source: {report.source_path.name}")
        print(f"Canonical target: {report.target_path.name}")
        print(f"Can write: {'yes' if report.can_write else 'no'}")
        for diagnostic in report.diagnostics:
            suffix = f" ({diagnostic.field})" if diagnostic.field is not None else ""
            print(f"- {diagnostic.severity}: {diagnostic.code}{suffix}")
        if report.canonical_toml is not None:
            print("\nProposed flow.toml:")
            print(report.canonical_toml, end="")
    if not report.can_write:
        raise SystemExit(1)


def run_doctor(profile: str | None, format: str) -> None:
    """Aggregate telemetry, extensions, and health info into a doctor report."""
    telemetry = get_global_telemetry()
    state = _resolve_extension_state(
        source_path=None,
        profile=profile,
    )
    project = state.project
    registry = get_health_registry()
    results = registry.run_checks()

    manifests_payload = (
        [entry.manifest.to_dict() for entry in state.lock.extensions]
        if state.lock is not None
        else []
    )
    health_payload: dict[str, dict[str, object]] = {
        name: {
            "status": result.status,
            "detail": result.detail,
            "duration_seconds": result.duration_seconds,
        }
        for name, result in results.items()
    }
    summary: dict[str, object] = {
        "project": project.name,
        "profile": project.active_profile,
        "extensions": manifests_payload,
        "extension_code_imported": False,
        "extension_lock_warning": state.warning,
        "health": health_payload,
    }
    telemetry.record_event(
        "devtools_doctor_run",
        {
            "profile": project.active_profile or "<none>",
            "extensions": len(manifests_payload),
            "health_status": aggregate_status(results.values()),
        },
    )

    if format == "json":
        print(json.dumps(summary, indent=2, sort_keys=True))
        return

    print("Flow Doctor Report")
    print("==================")
    print(f"Project: {summary['project']}")
    active = summary["profile"] or "<none>"
    print(f"Active profile: {active}")
    print(f"Extensions discovered: {len(manifests_payload)}")
    print("Extension code imported: no")
    for manifest in manifests_payload:
        name = str(manifest.get("name", ""))
        description = str(manifest.get("description", ""))
        print(f"  - {name}: {description}")
    print("Health checks:")
    for name, payload in health_payload.items():
        status = str(payload.get("status", ""))
        detail = str(payload.get("detail", ""))
        raw_duration = payload.get("duration_seconds", 0.0)
        if isinstance(raw_duration, (int, float)):
            duration = float(raw_duration)
        else:
            duration = 0.0
        print(f"  - {name}: {status} ({duration:.4f}s) — {detail}")


def _emit_plan(  # noqa: PLR0913
    path: str | None,
    output_format: str,
    *,
    entry: str | None = None,
    profile: str | None = None,
    extensions: Iterable[str] = (),
    lockfile: str | None = None,
    legacy_project: bool = False,
) -> None:
    """Render the one shared planning implementation used by both CLI surfaces."""

    try:
        state = _resolve_target_state(
            file=path,
            entry=entry,
            profile=profile,
            selectors=extensions,
            lockfile=lockfile,
            legacy_project=legacy_project,
        )
        report = _with_extension_plan_warning(
            replace(
                plan_file(str(state.project_selection.source_path), context=state.context),
                file=_public_target_identity(state, path),
            ),
            state.warning,
        )
    except (FlowConfigError, ProjectManifestError) as error:
        print(f"Error: cannot resolve project configuration: {error}", file=sys.stderr)
        raise SystemExit(1) from error
    except ExtensionError as error:
        print(f"Error: cannot resolve extension selection: {error}", file=sys.stderr)
        raise SystemExit(1) from error
    except PortabilityError as error:
        print(f"Error: invalid Flow source: {error}", file=sys.stderr)
        raise SystemExit(1) from error
    except OSError as error:
        print(f"Error: cannot plan {path!r}: {error}", file=sys.stderr)
        raise SystemExit(1) from error

    formatter = format_plan_json if output_format == "json" else format_plan_text
    print(formatter(report), end="")
    if report.compile_status == "error":
        raise SystemExit(1)


def _command_run(args: argparse.Namespace) -> None:
    if args.dry_run:
        _emit_plan(
            args.file,
            args.format,
            entry=args.entry,
            profile=args.profile,
            extensions=args.extension,
            lockfile=args.lockfile,
            legacy_project=args.legacy_project,
        )
        return
    run_target(
        file=args.file,
        entry=args.entry,
        profile=args.profile,
        allow_destructive=args.allow_destructive,
        extensions=args.extension,
        lockfile=args.lockfile,
        receipt=args.receipt,
        legacy_project=args.legacy_project,
    )


def _command_plan(args: argparse.Namespace) -> None:
    _emit_plan(
        args.file,
        args.format,
        entry=args.entry,
        profile=args.profile,
        extensions=args.extension,
        lockfile=args.lockfile,
        legacy_project=args.legacy_project,
    )


def _command_inspect(args: argparse.Namespace) -> None:
    try:
        state = _resolve_target_state(
            file=args.file,
            entry=args.entry,
            profile=args.profile,
            selectors=args.extension,
            lockfile=args.lockfile,
            legacy_project=args.legacy_project,
        )
        report = _with_extension_inspection_warning(
            replace(
                inspect_file(str(state.project_selection.source_path), context=state.context),
                file=_public_target_identity(state, args.file),
            ),
            state.warning,
        )
    except (FlowConfigError, ProjectManifestError) as error:
        print(f"Error: cannot resolve project configuration: {error}", file=sys.stderr)
        raise SystemExit(1) from error
    except ExtensionError as error:
        print(f"Error: cannot resolve extension selection: {error}", file=sys.stderr)
        raise SystemExit(1) from error
    except PortabilityError as error:
        print(f"Error: invalid Flow source: {error}", file=sys.stderr)
        raise SystemExit(1) from error
    except OSError as error:
        print(f"Error: cannot inspect {args.file!r}: {error}", file=sys.stderr)
        raise SystemExit(1) from error

    formatter = format_inspection_json if args.format == "json" else format_inspection_text
    print(formatter(report), end="")
    if report.compile_status == "error":
        raise SystemExit(1)


def _authoring_failure(file: str, error: Exception, subsystem: str) -> AuthoringReport:
    """Convert bounded static setup failures to the public diagnostic schema."""

    code = "authoring-resource-failure"
    message = "Authoring target could not be processed within the supported limits."
    if isinstance(error, ProjectLifecycleError):
        code = "project-lock-invalid"
        message = "Project lock metadata is missing, stale, or malformed."
    elif isinstance(error, ExtensionError):
        code = "extension-lock-invalid"
        message = "Extension lock metadata is missing, stale, or malformed."
    elif isinstance(error, ProjectManifestError):
        code = "project-selection-invalid"
        message = "Canonical project metadata or target selection is invalid."
    elif isinstance(error, FlowConfigError):
        code = "project-configuration-invalid"
        message = "Project configuration could not be processed safely."
    elif isinstance(error, PortabilityError):
        code = "source-encoding-invalid"
        message = "Flow source is not valid portable UTF-8 input."

    return AuthoringReport(
        public_identity(file),
        (
            AuthoringDiagnostic(
                code=code,
                severity="error",
                message=message,
                subsystem=subsystem,
                range=AuthoringRange(AuthoringPosition(1)),
                suggestion="Correct the project metadata or source and run flow check again.",
            ),
        ),
    )


def _check_one(*, file: str | None, entry: str | None, profile: str | None) -> AuthoringReport:
    try:
        state = _resolve_target_state(
            file=file,
            entry=entry,
            profile=profile,
            include_environment_extensions=False,
        )
        source_path = state.project_selection.source_path
        if state.project_selection.is_project:
            validate_lock_enforcement(state.project_selection, flow_version=__version__)
        source = read_flow_source(source_path)
        identity = (
            source_path.relative_to(state.project_selection.project_root).as_posix()
            if state.project_selection.project_root is not None
            else public_identity(str(file or source_path))
        )
        report = report_source(source.text, file=identity, context=state.context)
        if state.warning:
            warning = AuthoringDiagnostic(
                code="extension-lock-warning",
                severity="warning",
                message=state.warning[:500],
                subsystem="extension-lock",
                range=AuthoringRange(AuthoringPosition(1)),
            )
            return AuthoringReport(report.file, (*report.diagnostics, warning))
        return report
    except (
        FlowConfigError,
        ProjectManifestError,
        ProjectLifecycleError,
        ExtensionError,
        PortabilityError,
        OSError,
    ) as error:
        return _authoring_failure(file or entry or "<project>", error, "project")


def _emit_authoring_report(report: AuthoringReport, output_format: str) -> None:
    if output_format == "json":
        sys.stdout.write(report.to_json())
        return
    print(f"File: {report.file}")
    print(f"Result: {report.result}")
    for item in report.diagnostics:
        print(f"{item.severity} {item.code} line {item.range.start.line}: {item.message}")
        if item.suggestion:
            print(f"  Hint: {item.suggestion}")


def _command_check(args: argparse.Namespace) -> None:
    reports: list[AuthoringReport] = []
    selection: ProjectSelection | None = None
    if args.file is not None and args.entry is not None:
        print("check-target-conflict", file=sys.stderr)
        raise SystemExit(2)
    if args.project and (args.file is not None or args.entry is not None):
        print("check-target-conflict", file=sys.stderr)
        raise SystemExit(2)
    if args.project:
        try:
            selection = resolve_project_selection(profile=args.profile, require_project=True)
            assert selection.manifest_path is not None
            manifest = load_manifest(selection.manifest_path)
            reports = [
                _check_one(file=None, entry=name, profile=args.profile)
                for name in sorted(manifest.entry_map)
            ]
        except (ProjectManifestError, PortabilityError) as error:
            reports = [_authoring_failure("<project>", error, "project")]
    else:
        reports = [_check_one(file=args.file, entry=args.entry, profile=args.profile)]
    batch = AuthoringBatchReport(
        tuple(reports),
        project=(selection.project_name if selection is not None else None),
        profile=(selection.profile if selection is not None else args.profile),
    )
    counts = cast(dict[str, int], batch.to_dict()["severity_counts"])
    telemetry = get_global_telemetry()
    telemetry.increment(
        "authoring_check_total",
        mode="project" if args.project else "document",
        result=batch.result,
        schema=AUTHORING_DIAGNOSTIC_SCHEMA_VERSION,
    )
    telemetry.gauge("authoring_check_files", len(batch.reports))
    for severity, count in counts.items():
        telemetry.gauge("authoring_check_diagnostics", count, severity=severity)
    if args.format == "json":
        _write_json_stdout(batch.to_dict() if args.project else reports[0].to_dict())
    else:
        for index, report in enumerate(reports):
            if index:
                print()
            _emit_authoring_report(report, "text")
    if batch.result == "error":
        raise SystemExit(1)


def _command_format(args: argparse.Namespace) -> None:  # noqa: PLR0912, PLR0915
    targets: list[tuple[Path, WorkflowAnalysisContext | None, bool]]
    if args.file is not None and args.entry is not None:
        print("format-target-conflict", file=sys.stderr)
        raise SystemExit(2)
    if args.project and (args.file is not None or args.entry is not None):
        print("format-target-conflict", file=sys.stderr)
        raise SystemExit(2)
    if args.project:
        if args.write or not args.check:
            print("format-project-check-required", file=sys.stderr)
            raise SystemExit(1)
        try:
            selection = resolve_project_selection(profile=args.profile, require_project=True)
            if selection.manifest_path is None:
                raise ProjectManifestError("canonical manifest path is unavailable")
            manifest = load_manifest(selection.manifest_path)
        except (ProjectManifestError, PortabilityError, OSError) as error:
            print("format-project-invalid", file=sys.stderr)
            raise SystemExit(1) from error
        targets = []
    else:
        try:
            state = _resolve_target_state(
                file=args.file,
                entry=args.entry,
                profile=args.profile,
                include_environment_extensions=False,
            )
        except (
            ExtensionError,
            FlowConfigError,
            PortabilityError,
            ProjectManifestError,
        ) as error:
            print("format-target-invalid", file=sys.stderr)
            raise SystemExit(1) from error
        targets = [
            (
                state.project_selection.source_path,
                state.context,
                state.project_selection.is_project,
            )
        ]
    changed = False
    if args.project:
        targets = []
        for name in sorted(manifest.entry_map):
            try:
                state = _resolve_target_state(
                    file=None,
                    entry=name,
                    profile=args.profile,
                    include_environment_extensions=False,
                )
            except (ExtensionError, PortabilityError, ProjectManifestError) as error:
                print("format-project-invalid", file=sys.stderr)
                raise SystemExit(1) from error
            targets.append((state.project_selection.source_path, state.context, True))
    project_target = False
    for path, context, is_project in targets:
        project_target = project_target or is_project
        try:
            source = read_flow_source(path)
        except (OSError, PortabilityError) as error:
            print(f"format-read-error {path.name}", file=sys.stderr)
            raise SystemExit(1) from error
        try:
            formatted = format_source(source.text, context=context)
        except FormatError as error:
            print(f"format-error {path.name}: {error}", file=sys.stderr)
            raise SystemExit(1) from error
        candidate = formatted.encode("utf-8")
        file_changed = candidate != source.original_bytes
        if file_changed:
            changed = True
            if args.write:
                try:
                    mode = path.stat().st_mode & 0o7777
                    atomic_write_bytes(path, candidate, mode=mode)
                except (AtomicWriteError, OSError) as error:
                    stage = error.stage if isinstance(error, AtomicWriteError) else "source"
                    print(f"format-write-error: {stage}", file=sys.stderr)
                    raise SystemExit(1) from error
        if not args.check and not args.write:
            sys.stdout.buffer.write(candidate)
    get_global_telemetry().increment(
        "authoring_format_total",
        mode="project" if args.project else "document",
        result="changed" if changed else "unchanged",
    )
    if args.write:
        message = f"Format: {'changed' if changed else 'unchanged'}\n"
        if changed and project_target:
            message += "Project lock: stale (not regenerated)\n"
        sys.stdout.buffer.write(message.encode("utf-8"))
    if args.check and changed:
        raise SystemExit(1)


def _command_repl(args: argparse.Namespace) -> None:
    repl(
        profile=args.profile,
        allow_destructive=args.allow_destructive,
        extensions=args.extension,
        lockfile=args.lockfile,
    )


def _command_lsp(args: argparse.Namespace) -> None:
    if not args.stdio:
        print("lsp-stdio-required", file=sys.stderr)
        raise SystemExit(2)
    raise SystemExit(serve_stdio())


def _command_examples(_args: argparse.Namespace) -> None:
    show_examples()


def _command_observability_start(args: argparse.Namespace) -> None:
    start_observability(args.host, args.port)


def _command_observability_snapshot(args: argparse.Namespace) -> None:
    print_telemetry_snapshot(args.format)


def _command_observability_traces(args: argparse.Namespace) -> None:
    print_traces(args.limit, args.format)


def _command_observability_check(args: argparse.Namespace) -> None:
    print_health_checks(args.format)


def _extension_command_error(error: Exception) -> None:
    print("❌ Extension Error:", file=sys.stderr)
    print(f"  {error}", file=sys.stderr)
    raise SystemExit(1) from error


def _command_extensions_validate(args: argparse.Namespace) -> None:
    try:
        validate_extensions(
            path=args.path,
            profile=args.profile,
            selectors=args.extension,
            lockfile=args.lockfile,
            format=args.format,
        )
    except (ExtensionError, FlowConfigError, ProjectManifestError, OSError) as error:
        _extension_command_error(error)


def _command_extensions_lock(args: argparse.Namespace) -> None:
    try:
        lock_extensions(
            path=args.path,
            profile=args.profile,
            selectors=args.extension,
            lockfile=args.lockfile,
            format=args.format,
        )
    except (ExtensionError, FlowConfigError, ProjectManifestError, OSError) as error:
        _extension_command_error(error)


def _command_extensions_list(args: argparse.Namespace) -> None:
    try:
        list_extensions(
            path=args.path,
            profile=args.profile,
            selectors=args.extension,
            lockfile=args.lockfile,
            format=args.format,
        )
    except (ExtensionError, FlowConfigError, ProjectManifestError, OSError) as error:
        _extension_command_error(error)


def _command_extensions_describe(args: argparse.Namespace) -> None:
    try:
        describe_extensions(
            args.name,
            path=args.path,
            profile=args.profile,
            selectors=args.extension,
            lockfile=args.lockfile,
            format=args.format,
        )
    except (ExtensionError, FlowConfigError, ProjectManifestError, OSError) as error:
        _extension_command_error(error)


def _command_extensions_scaffold(args: argparse.Namespace) -> None:
    output_dir = Path(args.output)
    output_dir.mkdir(parents=True, exist_ok=True)
    target = output_dir / (args.name.replace(".", "_") + ".py")
    scaffold_extension(target, args.name)
    print(f"Created extension scaffold at {target}")


def _command_devtools_module(args: argparse.Namespace) -> None:
    output_root = Path(args.output)
    output_root.mkdir(parents=True, exist_ok=True)
    tests_root = Path(args.tests_output) if args.tests_output else None
    module_path, test_path = scaffold_module(
        output_root, args.name, create_tests=args.create_tests, tests_root=tests_root
    )
    print(f"Created module scaffold at {module_path}")
    if test_path is not None:
        print(f"Created test scaffold at {test_path}")


def _command_devtools_doctor(args: argparse.Namespace) -> None:
    run_doctor(args.profile, args.format)


def _command_project_inspect(args: argparse.Namespace) -> None:
    project_inspect(args.path, args.apply, args.profile, args.legacy_project)


def _command_project_init(args: argparse.Namespace) -> None:
    project_init(args.path, args.name, args.force)


def _command_project_lock(args: argparse.Namespace) -> None:
    project_lock(args.path, args.profile, args.check, args.format)


def _command_project_status(args: argparse.Namespace) -> None:
    project_status_command(args.path, args.profile, args.format)


def _command_project_validate(args: argparse.Namespace) -> None:
    project_validate(args.path, args.profile, args.format)


def _command_project_bundle(args: argparse.Namespace) -> None:
    project_bundle(args.path, args.profile, args.output, args.replace, args.format)


def _command_project_verify(args: argparse.Namespace) -> None:
    project_verify_bundle(args.bundle, args.format, inspect=False)


def _command_project_inspect_bundle(args: argparse.Namespace) -> None:
    project_verify_bundle(args.bundle, args.format, inspect=True)


def _command_project_migrate(args: argparse.Namespace) -> None:
    project_migrate(
        args.path,
        check=args.check,
        write=args.write,
        replace=args.replace,
        output_format=args.format,
    )


def _policy_command(args: argparse.Namespace, *, explain: bool) -> None:
    """Evaluate the shared static plan with no environment activation or imports."""

    try:
        state = _resolve_target_state(
            file=args.file,
            entry=args.entry,
            profile=args.profile,
            selectors=args.extension,
            lockfile=args.lockfile,
            legacy_project=args.legacy_project,
        )
        plan = _with_extension_plan_warning(
            replace(
                plan_file(str(state.project_selection.source_path), context=state.context),
                file=_public_target_identity(state, args.file),
            ),
            state.warning,
        )
        evaluation = _evaluate_execution_policy(state, plan)
    except (ExtensionError, OSError, PolicyError, ProjectManifestError) as exc:
        print("❌ Policy Error:", file=sys.stderr)
        print(f"  {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
    if args.format == "json":
        print(json.dumps(evaluation.to_dict(), indent=2, sort_keys=True))
    elif not explain:
        print(f"decision={evaluation.decision}")
    else:
        print(f"Decision: {evaluation.decision}")
        print(f"Policy SHA-256: {evaluation.policy_sha256}")
        print(f"Plan file: {evaluation.plan_file}")
        for finding in evaluation.findings:
            line = f" line {finding.line}" if finding.line is not None else ""
            print(f"- {finding.decision}: {finding.code}{line}")
            print(f"  Rule: {finding.rule}")
            print(f"  Evidence: {', '.join(finding.evidence) or '<none>'}")
            print(f"  Remediation: {finding.remediation}")
    if evaluation.decision != "allow":
        raise SystemExit(1)


def _command_policy_check(args: argparse.Namespace) -> None:
    _policy_command(args, explain=False)


def _command_policy_explain(args: argparse.Namespace) -> None:
    _policy_command(args, explain=True)


def _command_receipt_verify(args: argparse.Namespace) -> None:
    try:
        verification = verify_receipt(args.receipt)
    except ReceiptError as exc:
        print("❌ Receipt Verification Error:", file=sys.stderr)
        print(f"  {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
    if args.format == "json":
        print(json.dumps(verification.to_dict(), indent=2, sort_keys=True))
    else:
        print(f"Receipt: {'valid' if verification.valid else 'invalid'}")
        print(f"SHA-256: {verification.receipt_sha256}")
        for reason in verification.reasons:
            print(f"- {reason}")
    if not verification.valid:
        raise SystemExit(1)


def _command_receipt_compare(args: argparse.Namespace) -> None:
    try:
        comparison = compare_receipts(args.first, args.second)
    except ReceiptError as exc:
        print("❌ Receipt Comparison Error:", file=sys.stderr)
        print(f"  {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
    if args.format == "json":
        print(json.dumps(comparison.to_dict(), indent=2, sort_keys=True))
        return
    print("Receipt comparison")
    for label, values in (
        ("Identity", comparison.identity_differences),
        ("Static plan", comparison.plan_differences),
        ("Policy/acknowledgement", comparison.policy_acknowledgement_differences),
        ("Runtime", comparison.runtime_differences),
    ):
        print(f"{label}: {', '.join(values) if values else 'same'}")


def _write_json_stdout(value: object) -> None:
    sys.stdout.buffer.write(canonical_json_bytes(value))


def _command_contracts_list(args: argparse.Namespace) -> None:
    if args.format == "json":
        _write_json_stdout(
            {
                "contracts": [
                    {"maturity": item.maturity, "name": item.name, "version": item.current_version}
                    for item in CONTRACTS
                ]
            }
        )
        return
    for item in CONTRACTS:
        print(f"{item.name}\t{item.current_version}\t{item.maturity}")


def _command_contracts_describe(args: argparse.Namespace) -> None:
    try:
        record = get_contract(args.name)
    except KeyError:
        print("Unknown contract name.", file=sys.stderr)
        raise SystemExit(1) from None
    if args.format == "json":
        _write_json_stdout(record.to_dict())
        return
    for key, value in record.to_dict().items():
        if isinstance(value, (list, tuple)):
            rendered = ", ".join(str(item) for item in value) or "<none>"
        else:
            rendered = str(value).lower() if isinstance(value, bool) else str(value)
        print(f"{key}: {rendered}")


def _command_contracts_export(args: argparse.Namespace) -> None:
    data = registry_json_bytes()
    if args.output is None:
        sys.stdout.buffer.write(data)
        return
    try:
        atomic_write_bytes(args.output, data, replace=args.replace)
    except AtomicWriteError as exc:
        print(f"Contract export failed ({exc.stage}).", file=sys.stderr)
        raise SystemExit(1) from None


def _command_contracts_cli(args: argparse.Namespace) -> None:
    contract = build_cli_contract(build_parser())
    if args.format == "json":
        _write_json_stdout(contract)
        return
    commands = cast(list[dict[str, object]], contract["commands"])
    for command in commands:
        print(command["command"])


_NO_EFFECTS = CommandEffects()
_READ_EFFECTS = CommandEffects(filesystem_read=True)
_LSP_EFFECTS = CommandEffects(filesystem_read=True, process=True)
_WRITE_EFFECTS = CommandEffects(filesystem_write=True)
_READ_WRITE_EFFECTS = CommandEffects(filesystem_read=True, filesystem_write=True)
_NETWORK_EFFECTS = CommandEffects(network=True)
_PROJECT_INSPECT_EFFECTS = CommandEffects(filesystem_read=True, resolves_secrets=True)
_DYNAMIC_EXTENSION_EFFECTS = CommandEffects(
    imports_extensions=True,
    resolves_secrets=True,
    filesystem_read=True,
    filesystem_write=True,
    network=True,
    process=True,
)
_EXECUTION_EFFECTS = CommandEffects(
    executes_workflow=True,
    imports_extensions=True,
    resolves_secrets=True,
    filesystem_read=True,
    filesystem_write=True,
    network=True,
    process=True,
)


def _register_subcommand(
    subparser: argparse.ArgumentParser,
    *,
    handler: Callable[[argparse.Namespace], None],
    command: str,
    effects: CommandEffects,
) -> None:
    """Attach an instrumented handler to *subparser* for dispatch."""

    subparser._flow_effects = effects  # type: ignore[attr-defined]
    subparser.set_defaults(func=_instrument_command(command, handler))


def _add_contract_commands(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    contracts_parser = subparsers.add_parser(
        "contracts", help="Inspect Flow's public contracts without executing workflows"
    )
    contracts_sub = contracts_parser.add_subparsers(
        dest="contracts_command", required=True, help="Contract registry actions"
    )
    list_parser = contracts_sub.add_parser("list", help="List registered public contracts")
    list_parser.add_argument("--format", choices=["json", "text"], default="text")
    _register_subcommand(
        list_parser,
        handler=_command_contracts_list,
        command="contracts.list",
        effects=_NO_EFFECTS,
    )
    describe_parser = contracts_sub.add_parser("describe", help="Describe one public contract")
    describe_parser.add_argument("name", help="Canonical contract name")
    describe_parser.add_argument("--format", choices=["json", "text"], default="text")
    _register_subcommand(
        describe_parser,
        handler=_command_contracts_describe,
        command="contracts.describe",
        effects=_NO_EFFECTS,
    )
    export_parser = contracts_sub.add_parser("export", help="Export the complete registry")
    export_parser.add_argument("--format", choices=["json"], default="json")
    export_parser.add_argument("--output", help="Explicit export destination (default: stdout)")
    export_parser.add_argument(
        "--replace", action="store_true", help="Explicitly replace an existing destination"
    )
    _register_subcommand(
        export_parser,
        handler=_command_contracts_export,
        command="contracts.export",
        effects=_WRITE_EFFECTS,
    )
    cli_parser = contracts_sub.add_parser("cli", help="Export the parser-derived CLI contract")
    cli_parser.add_argument("--format", choices=["json", "text"], default="text")
    _register_subcommand(
        cli_parser,
        handler=_command_contracts_cli,
        command="contracts.cli",
        effects=_NO_EFFECTS,
    )


def _add_run_command(subparsers: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    run_parser = subparsers.add_parser("run", help="Run a Flow file or named project entry")
    run_parser.add_argument("file", nargs="?", help="Flow file to run")
    run_parser.add_argument("--entry", help="Named entry from the discovered canonical project")
    run_parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Produce a static execution plan without running the workflow",
    )
    run_parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Dry-run plan format (default: text)",
    )
    run_parser.add_argument(
        "--allow-destructive",
        action="store_true",
        help="Acknowledge statically detected destructive operations for this run",
    )
    run_parser.add_argument(
        "--profile",
        help=(
            "Profile to apply from the project configuration (defaults to FLOW_PROFILE when unset)"
        ),
    )
    run_parser.add_argument(
        "--extension",
        action="append",
        default=[],
        help="Explicit module or entrypoint=<name> selector (repeatable)",
    )
    run_parser.add_argument(
        "--lockfile",
        help=f"Extension metadata lock path (default: project {DEFAULT_LOCK_FILENAME})",
    )
    run_parser.add_argument(
        "--receipt",
        help="Write a canonical privacy-safe run receipt to this path",
    )
    run_parser.add_argument(
        "--legacy-project",
        action="store_true",
        help="Explicitly activate a discovered legacy JSON/YAML project for compatibility",
    )
    _register_subcommand(
        run_parser, handler=_command_run, command="run", effects=_EXECUTION_EFFECTS
    )


def _add_plan_command(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    plan_parser = subparsers.add_parser(
        "plan",
        help="Build a deterministic static execution plan without running it",
    )
    plan_parser.add_argument("file", nargs="?", help="Flow file to plan")
    plan_parser.add_argument("--entry", help="Named entry from the discovered canonical project")
    plan_parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Output format (default: text)",
    )
    plan_parser.add_argument("--profile", help="Project profile used for extension selection")
    plan_parser.add_argument(
        "--extension",
        action="append",
        default=[],
        help="Explicit extension selector used to validate lock freshness (repeatable)",
    )
    plan_parser.add_argument(
        "--lockfile",
        help=f"Extension metadata lock path (default: project {DEFAULT_LOCK_FILENAME})",
    )
    plan_parser.add_argument(
        "--legacy-project",
        action="store_true",
        help="Explicitly read legacy project metadata for compatibility",
    )
    _register_subcommand(plan_parser, handler=_command_plan, command="plan", effects=_READ_EFFECTS)


def _add_inspect_command(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    inspect_parser = subparsers.add_parser(
        "inspect",
        help="Statically inspect a Flow file without executing it",
    )

    inspect_parser.add_argument("file", nargs="?", help="Flow file to inspect")
    inspect_parser.add_argument("--entry", help="Named entry from the discovered canonical project")
    inspect_parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Output format (default: text)",
    )
    inspect_parser.add_argument("--profile", help="Project profile used for extension selection")
    inspect_parser.add_argument(
        "--extension",
        action="append",
        default=[],
        help="Explicit extension selector used to validate lock freshness (repeatable)",
    )
    inspect_parser.add_argument(
        "--lockfile",
        help=f"Extension metadata lock path (default: project {DEFAULT_LOCK_FILENAME})",
    )
    inspect_parser.add_argument(
        "--legacy-project",
        action="store_true",
        help="Explicitly read legacy project metadata for compatibility",
    )
    _register_subcommand(
        inspect_parser, handler=_command_inspect, command="inspect", effects=_READ_EFFECTS
    )


def _add_lsp_command(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    parser = subparsers.add_parser("lsp", help="Run the Flow stdio language server")
    parser.add_argument("--stdio", action="store_true", help="Use standard input and output only")
    _register_subcommand(parser, handler=_command_lsp, command="lsp", effects=_LSP_EFFECTS)


def _add_authoring_commands(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    check_parser = subparsers.add_parser("check", help="Report static authoring diagnostics")
    check_parser.add_argument("file", nargs="?", help="Flow file to check")
    check_parser.add_argument("--entry", help="Named entry from the canonical project")
    check_parser.add_argument(
        "--project", action="store_true", help="Check every canonical project entry"
    )
    check_parser.add_argument("--profile", help="Canonical project profile")
    check_parser.add_argument("--format", choices=["text", "json"], default="text")
    _register_subcommand(
        check_parser, handler=_command_check, command="check", effects=_READ_EFFECTS
    )

    format_parser = subparsers.add_parser("format", help="Format Flow source without executing it")
    format_parser.add_argument("file", nargs="?", help="Flow file to format")
    format_parser.add_argument("--entry", help="Named entry from the canonical project")
    format_parser.add_argument(
        "--project",
        action="store_true",
        help="Check formatting for every canonical project entry",
    )
    format_parser.add_argument("--profile", help="Canonical project profile")
    output = format_parser.add_mutually_exclusive_group()
    output.add_argument(
        "--check", action="store_true", help="Exit 1 when formatting would change source"
    )
    output.add_argument(
        "--write", action="store_true", help="Atomically replace one formatted source file"
    )
    _register_subcommand(
        format_parser, handler=_command_format, command="format", effects=_READ_WRITE_EFFECTS
    )


def _add_policy_commands(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    policy_parser = subparsers.add_parser(
        "policy",
        help="Evaluate static execution policy without executing a workflow",
    )
    policy_sub = policy_parser.add_subparsers(
        dest="policy_command", required=True, help="Policy actions"
    )

    def add_target_options(parser: argparse.ArgumentParser) -> None:
        parser.add_argument("file", nargs="?", help="Flow file to evaluate")
        parser.add_argument("--entry", help="Named entry from the discovered canonical project")
        parser.add_argument("--profile", help="Project profile used for policy selection")
        parser.add_argument(
            "--extension",
            action="append",
            default=[],
            help="Explicit extension selector for direct-file compatibility (repeatable)",
        )
        parser.add_argument(
            "--lockfile",
            help=f"Extension metadata lock path (default: project {DEFAULT_LOCK_FILENAME})",
        )
        parser.add_argument("--format", choices=["json", "text"], default="text")
        parser.add_argument(
            "--legacy-project",
            action="store_true",
            help="Explicitly read legacy project metadata for compatibility",
        )

    check_parser = policy_sub.add_parser("check", help="Return the policy decision")
    add_target_options(check_parser)
    _register_subcommand(
        check_parser,
        handler=_command_policy_check,
        command="policy.check",
        effects=_READ_EFFECTS,
    )

    explain_parser = policy_sub.add_parser(
        "explain", help="Explain policy findings and remediation"
    )
    add_target_options(explain_parser)
    _register_subcommand(
        explain_parser,
        handler=_command_policy_explain,
        command="policy.explain",
        effects=_READ_EFFECTS,
    )


def _add_receipt_commands(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    """Register data-only receipt verification and comparison commands."""

    receipt_parser = subparsers.add_parser(
        "receipt",
        help="Verify or compare privacy-safe run receipts without executing a workflow",
    )
    receipt_sub = receipt_parser.add_subparsers(
        dest="receipt_command", required=True, help="Receipt actions"
    )

    verify_parser = receipt_sub.add_parser(
        "verify", help="Verify canonical receipt structure and integrity"
    )
    verify_parser.add_argument("receipt", help="Receipt file to verify")
    verify_parser.add_argument("--format", choices=["json", "text"], default="text")
    _register_subcommand(
        verify_parser,
        handler=_command_receipt_verify,
        command="receipt.verify",
        effects=_READ_EFFECTS,
    )

    compare_parser = receipt_sub.add_parser(
        "compare", help="Compare two receipts without exposing configuration values"
    )
    compare_parser.add_argument("first", help="First receipt file")
    compare_parser.add_argument("second", help="Second receipt file")
    compare_parser.add_argument("--format", choices=["json", "text"], default="text")
    _register_subcommand(
        compare_parser,
        handler=_command_receipt_compare,
        command="receipt.compare",
        effects=_READ_EFFECTS,
    )


def _add_repl_command(subparsers: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    repl_parser = subparsers.add_parser("repl", help="Start interactive REPL")
    repl_parser.add_argument(
        "--profile",
        help="Profile to apply before starting the REPL",
    )
    repl_parser.add_argument(
        "--allow-destructive",
        action="store_true",
        help="Acknowledge destructive operations submitted in this REPL session",
    )
    repl_parser.add_argument(
        "--extension",
        action="append",
        default=[],
        help="Explicit module or entrypoint=<name> selector (repeatable)",
    )
    repl_parser.add_argument(
        "--lockfile",
        help=f"Extension metadata lock path (default: project {DEFAULT_LOCK_FILENAME})",
    )
    _register_subcommand(
        repl_parser, handler=_command_repl, command="repl", effects=_EXECUTION_EFFECTS
    )


def _add_examples_command(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    examples_parser = subparsers.add_parser("examples", help="Show example Flow programs")
    _register_subcommand(
        examples_parser, handler=_command_examples, command="examples", effects=_NO_EFFECTS
    )


def _add_observability_commands(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    observability_parser = subparsers.add_parser(
        "observability", help="Run observability endpoints or print telemetry"
    )
    observability_sub = observability_parser.add_subparsers(
        dest="observability_command", required=True, help="Observability actions"
    )
    obs_start = observability_sub.add_parser("start", help="Start health/metrics server")
    obs_start.add_argument(
        "--host",
        default="127.0.0.1",
        help="Host to bind (default 127.0.0.1; override for remote access)",
    )
    obs_start.add_argument("--port", type=int, default=9464, help="Port to bind (default 9464)")
    _register_subcommand(
        obs_start,
        handler=_command_observability_start,
        command="observability.start",
        effects=_NETWORK_EFFECTS,
    )

    obs_snapshot = observability_sub.add_parser("snapshot", help="Print telemetry snapshot")
    obs_snapshot.add_argument(
        "--format",
        choices=["json", "prometheus"],
        default="json",
        help="Output format",
    )
    _register_subcommand(
        obs_snapshot,
        handler=_command_observability_snapshot,
        command="observability.snapshot",
        effects=_NO_EFFECTS,
    )

    obs_traces = observability_sub.add_parser("traces", help="Show recorded telemetry spans")
    obs_traces.add_argument(
        "--limit",
        type=_positive_int,
        default=20,
        help="Maximum number of spans to display (default: 20)",
    )
    obs_traces.add_argument(
        "--format",
        choices=["json", "text"],
        default="text",
        help="Output format",
    )
    _register_subcommand(
        obs_traces,
        handler=_command_observability_traces,
        command="observability.traces",
        effects=_NO_EFFECTS,
    )

    obs_check = observability_sub.add_parser("check", help="Run health checks and report status")
    obs_check.add_argument(
        "--format",
        choices=["json", "text"],
        default="text",
        help="Output format",
    )
    _register_subcommand(
        obs_check,
        handler=_command_observability_check,
        command="observability.check",
        effects=_NO_EFFECTS,
    )


def _add_extensions_commands(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    extensions_parser = subparsers.add_parser("extensions", help="Manage Flow extensions")
    extensions_sub = extensions_parser.add_subparsers(
        dest="extensions_command", required=True, help="Extension management"
    )

    def add_management_options(parser: argparse.ArgumentParser) -> None:
        parser.add_argument(
            "--extension",
            action="append",
            default=[],
            help="Explicit module or entrypoint=<name> selector (repeatable)",
        )
        parser.add_argument("--profile", help="Project profile used for extension selection")
        parser.add_argument("--path", help="Project path used for configuration discovery")
        parser.add_argument(
            "--lockfile",
            help=f"Extension metadata lock path (default: project {DEFAULT_LOCK_FILENAME})",
        )
        parser.add_argument(
            "--format",
            choices=["json", "text"],
            default="text",
            help="Output format",
        )

    validate_parser = extensions_sub.add_parser(
        "validate",
        help="Import and validate explicitly selected extension code",
    )
    add_management_options(validate_parser)
    _register_subcommand(
        validate_parser,
        handler=_command_extensions_validate,
        command="extensions.validate",
        effects=_DYNAMIC_EXTENSION_EFFECTS,
    )

    lock_parser = extensions_sub.add_parser(
        "lock",
        help="Import selected extensions and write deterministic public metadata",
    )
    add_management_options(lock_parser)
    _register_subcommand(
        lock_parser,
        handler=_command_extensions_lock,
        command="extensions.lock",
        effects=_DYNAMIC_EXTENSION_EFFECTS,
    )

    extensions_list = extensions_sub.add_parser(
        "list",
        help="List extensions from the data-only lock without importing code",
    )
    add_management_options(extensions_list)
    _register_subcommand(
        extensions_list,
        handler=_command_extensions_list,
        command="extensions.list",
        effects=_READ_EFFECTS,
    )

    describe_parser = extensions_sub.add_parser(
        "describe", help="Describe one locked extension without importing code"
    )
    describe_parser.add_argument("name", help="Extension name or namespace")
    add_management_options(describe_parser)
    _register_subcommand(
        describe_parser,
        handler=_command_extensions_describe,
        command="extensions.describe",
        effects=_READ_EFFECTS,
    )

    scaffold_parser = extensions_sub.add_parser("scaffold", help="Create an extension scaffold")
    scaffold_parser.add_argument("name", help="Extension identifier (e.g. analytics.metrics)")
    scaffold_parser.add_argument(
        "--output",
        default="extensions",
        help="Directory for the scaffold (default: extensions)",
    )
    _register_subcommand(
        scaffold_parser,
        handler=_command_extensions_scaffold,
        command="extensions.scaffold",
        effects=_WRITE_EFFECTS,
    )


def _add_devtools_commands(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    devtools_parser = subparsers.add_parser("devtools", help="Developer productivity helpers")
    devtools_sub = devtools_parser.add_subparsers(
        dest="devtools_command", required=True, help="Developer tooling actions"
    )
    module_parser = devtools_sub.add_parser(
        "module", help="Scaffold a Flow module and optional companion test"
    )
    module_parser.add_argument(
        "name",
        help=(
            "Dotted module path to generate (for example flow.modules.analytics). "
            "The path is created under --output."
        ),
    )
    module_parser.add_argument(
        "--output",
        default="src",
        help="Base directory that will contain the generated module (default: src)",
    )
    module_parser.add_argument(
        "--tests-output",
        default="tests",
        help=(
            "Directory that will receive the companion test file (default: tests)."
            " Use --tests-output '' to skip."
        ),
    )
    module_parser.add_argument(
        "--no-tests",
        dest="create_tests",
        action="store_false",
        help="Skip creating the companion test file",
    )
    module_parser.set_defaults(create_tests=True)
    _register_subcommand(
        module_parser,
        handler=_command_devtools_module,
        command="devtools.module",
        effects=_WRITE_EFFECTS,
    )

    doctor_parser = devtools_sub.add_parser("doctor", help="Run project health diagnostics")
    doctor_parser.add_argument(
        "--profile",
        help="Profile to resolve before running diagnostics",
    )
    doctor_parser.add_argument(
        "--format",
        choices=["json", "text"],
        default="text",
        help="Output format",
    )
    _register_subcommand(
        doctor_parser,
        handler=_command_devtools_doctor,
        command="devtools.doctor",
        effects=_READ_EFFECTS,
    )


def _add_project_commands(  # noqa: PLR0915
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    project_parser = subparsers.add_parser("project", help="Project configuration helpers")
    project_sub = project_parser.add_subparsers(
        dest="project_command", required=True, help="Project configuration actions"
    )
    inspect_parser = project_sub.add_parser("inspect", help="Show resolved project configuration")
    inspect_parser.add_argument(
        "--path",
        default=None,
        help="Path to start configuration discovery from (default: current directory)",
    )
    inspect_parser.add_argument(
        "--apply",
        action="store_true",
        help="Apply configuration to this process before exiting",
    )
    inspect_parser.add_argument(
        "--profile",
        help="Profile to resolve before printing the summary",
    )
    inspect_parser.add_argument(
        "--legacy-project",
        action="store_true",
        help="Explicitly inspect a legacy JSON/YAML project for compatibility",
    )
    _register_subcommand(
        inspect_parser,
        handler=_command_project_inspect,
        command="project.inspect",
        effects=_PROJECT_INSPECT_EFFECTS,
    )

    init_parser = project_sub.add_parser("init", help="Create a configuration scaffold")
    init_parser.add_argument(
        "--name",
        default="flow-project",
        help="Project name to store in the generated config",
    )
    init_parser.add_argument(
        "--path",
        default="flow.toml",
        help="Canonical manifest path (must be named flow.toml)",
    )
    init_parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing config file if present",
    )
    _register_subcommand(
        init_parser,
        handler=_command_project_init,
        command="project.init",
        effects=_WRITE_EFFECTS,
    )

    validate_parser = project_sub.add_parser(
        "validate",
        help="Validate every canonical project entry without executing project code",
    )
    validate_parser.add_argument(
        "--path",
        default=None,
        help="Path to start canonical project discovery from (default: current directory)",
    )
    validate_parser.add_argument("--profile", help="Profile to validate")
    validate_parser.add_argument("--format", choices=["json", "text"], default="text")
    _register_subcommand(
        validate_parser,
        handler=_command_project_validate,
        command="project.validate",
        effects=_READ_EFFECTS,
    )

    lock_parser = project_sub.add_parser(
        "lock",
        help="Write or check deterministic project lock evidence without execution",
    )
    lock_parser.add_argument(
        "--path",
        default=None,
        help="Path to start canonical project discovery from (default: current directory)",
    )
    lock_parser.add_argument("--profile", help="Profile used for lock evidence")
    lock_parser.add_argument(
        "--check",
        action="store_true",
        help="Check whether the existing project lock is fresh without writing",
    )
    lock_parser.add_argument("--format", choices=["json", "text"], default="text")
    _register_subcommand(
        lock_parser,
        handler=_command_project_lock,
        command="project.lock",
        effects=_READ_WRITE_EFFECTS,
    )

    status_parser = project_sub.add_parser(
        "status",
        help="Show public project identity and project-lock freshness without execution",
    )
    status_parser.add_argument(
        "--path",
        default=None,
        help="Path to start canonical project discovery from (default: current directory)",
    )
    status_parser.add_argument("--profile", help="Profile used for status")
    status_parser.add_argument("--format", choices=["json", "text"], default="text")
    _register_subcommand(
        status_parser,
        handler=_command_project_status,
        command="project.status",
        effects=_READ_EFFECTS,
    )

    bundle_parser = project_sub.add_parser(
        "bundle",
        help="Create a reproducible .flowbundle from a fresh project lock",
    )
    bundle_parser.add_argument(
        "--path",
        default=None,
        help="Path to start canonical project discovery from (default: current directory)",
    )
    bundle_parser.add_argument("--profile", help="Profile whose public metadata is bundled")
    bundle_parser.add_argument("--output", help="Bundle output path (default: project.flowbundle)")
    bundle_parser.add_argument(
        "--replace",
        action="store_true",
        help="Explicitly replace an existing bundle output",
    )
    bundle_parser.add_argument("--format", choices=["json", "text"], default="text")
    _register_subcommand(
        bundle_parser,
        handler=_command_project_bundle,
        command="project.bundle",
        effects=_READ_WRITE_EFFECTS,
    )

    verify_parser = project_sub.add_parser(
        "verify",
        help="Verify a .flowbundle without extraction, imports, or execution",
    )
    verify_parser.add_argument("bundle", help="Bundle file to verify")
    verify_parser.add_argument("--format", choices=["json", "text"], default="text")
    _register_subcommand(
        verify_parser,
        handler=_command_project_verify,
        command="project.verify",
        effects=_READ_EFFECTS,
    )

    inspect_bundle_parser = project_sub.add_parser(
        "inspect-bundle",
        help="Inspect a verified .flowbundle without extraction or execution",
    )
    inspect_bundle_parser.add_argument("bundle", help="Bundle file to inspect")
    inspect_bundle_parser.add_argument("--format", choices=["json", "text"], default="text")
    _register_subcommand(
        inspect_bundle_parser,
        handler=_command_project_inspect_bundle,
        command="project.inspect-bundle",
        effects=_READ_EFFECTS,
    )

    migrate_parser = project_sub.add_parser(
        "migrate",
        help="Inspect or explicitly migrate one legacy JSON/YAML project to flow.toml",
    )
    migrate_parser.add_argument(
        "--path",
        default=None,
        help="Legacy config file or directory to inspect (default: current directory)",
    )
    migration_mode = migrate_parser.add_mutually_exclusive_group(required=True)
    migration_mode.add_argument(
        "--check",
        action="store_true",
        help="Report a proposed migration without writing files",
    )
    migration_mode.add_argument(
        "--write",
        action="store_true",
        help="Atomically write an error-free canonical flow.toml",
    )
    migrate_parser.add_argument(
        "--replace",
        action="store_true",
        help="Allow --write to replace flow.toml after creating one deterministic backup",
    )
    migrate_parser.add_argument("--format", choices=["json", "text"], default="text")
    _register_subcommand(
        migrate_parser,
        handler=_command_project_migrate,
        command="project.migrate",
        effects=_READ_WRITE_EFFECTS,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="flow",
        description=(
            "Flow - The unified automation language combining declarative commands "
            "and pipeline operations"
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"flow {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", help="Available commands")
    _add_run_command(subparsers)
    _add_plan_command(subparsers)
    _add_inspect_command(subparsers)
    _add_lsp_command(subparsers)
    _add_authoring_commands(subparsers)
    _add_policy_commands(subparsers)
    _add_receipt_commands(subparsers)
    _add_repl_command(subparsers)
    _add_examples_command(subparsers)
    _add_observability_commands(subparsers)
    _add_extensions_commands(subparsers)
    _add_devtools_commands(subparsers)
    _add_project_commands(subparsers)
    _add_contract_commands(subparsers)

    return parser


def main(argv: list[str] | None = None) -> None:
    """Main CLI entry point"""

    configure_logging()
    parser = build_parser()
    args = parser.parse_args(argv)
    handler: Callable[[argparse.Namespace], None] | None = getattr(args, "func", None)
    if handler is None:
        parser.print_help()
        return
    command_label = _resolve_command_label(args)
    correlation_id = uuid.uuid4().hex
    context = {key: getattr(args, key) for key in vars(args) if key != "func"}
    context.pop("command", None)
    with log_context(correlation_id=correlation_id, command=command_label, **context):
        handler(args)


if __name__ == "__main__":
    main()
