"""Deterministic static inspection for Flow source files.

Inspection compiles and analyzes source text. It never imports ``flow.runtime``,
executes generated Python, loads extensions, or invokes runtime operations.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal, cast

from .compiler import (
    DECLARATIVE_PATTERNS,
    CompileError,
    compile_flow,
    lex,
    strip_comment,
)
from .operations import (
    OPERATION_METADATA,
    SAFE_PYTHON_BUILTIN_NAMES,
    SIMULATED_OPERATION_NAMES,
    OperationMetadata,
)
from .workflows import (
    WorkflowAnalysis,
    WorkflowAnalysisContext,
    analyze_workflows,
)
from .workflows import (
    WorkflowCall as AnalyzedWorkflowCall,
)
from .workflows import (
    WorkflowDefinition as AnyWorkflowDefinition,
)

InspectionMaturity = Literal["stable", "preview", "simulated", "unknown"]
EffectCertainty = Literal["complete", "dynamic", "unknown"]
WorkflowBinding = Literal["workflow", "ambiguous"]
INSPECTION_SCHEMA_VERSION: Final = "1.1"
_CallBinding = Literal[
    "operation",
    "safe-builtin",
    "workflow",
    "ambiguous-operation",
    "ambiguous-safe-builtin",
    "dynamic-callable",
]

_DECLARATIVE_OPERATIONS = {
    "read": "read",
    "write": "write",
    "append": "append",
    "copy": "cp",
    "move": "mv",
    "delete": "rm",
    "mkdir": "mkdir",
    "list": "files",
    "run": "sh",
}


@dataclass(frozen=True)
class CompileIssue:
    """Source-aware compiler failure details."""

    message: str
    line: int
    source: str
    suggestion: str
    code: str = "compile-error"

    def to_dict(self) -> dict[str, object]:
        return {
            "code": self.code,
            "line": self.line,
            "message": self.message,
            "source": self.source,
            "suggestion": self.suggestion,
        }


@dataclass(frozen=True)
class WorkflowDefinition:
    """One workflow definition in source order."""

    name: str
    parameters: tuple[str, ...]
    line: int
    duplicate: bool
    maturity: str = "stable"
    implicit_none: bool = False

    def to_dict(self) -> dict[str, object]:
        return {
            "duplicate": self.duplicate,
            "implicit_none": self.implicit_none,
            "line": self.line,
            "maturity": self.maturity,
            "name": self.name,
            "parameters": list(self.parameters),
        }


@dataclass(frozen=True)
class WorkflowCall:
    """One call to a workflow defined in the inspected file."""

    name: str
    line: int
    binding: WorkflowBinding = "workflow"
    enclosing_workflow: str | None = None
    selected_definition_line: int | None = None
    arguments: tuple[dict[str, object], ...] = ()
    argument_bindings: tuple[dict[str, object], ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {
            "argument_bindings": list(self.argument_bindings),
            "arguments": list(self.arguments),
            "binding": self.binding,
            "enclosing_workflow": self.enclosing_workflow,
            "line": self.line,
            "name": self.name,
            "selected_definition_line": self.selected_definition_line,
        }


@dataclass(frozen=True)
class InspectedOperation:
    """One runtime, simulated, or unknown operation occurrence."""

    name: str
    invoked_as: str
    capability: str
    maturity: InspectionMaturity
    side_effects: tuple[str, ...]
    destructive: bool
    optional_dependency: str | None
    executes_callable: bool
    effect_certainty: EffectCertainty
    line: int

    def to_dict(self) -> dict[str, object]:
        return {
            "capability": self.capability,
            "destructive": self.destructive,
            "effect_certainty": self.effect_certainty,
            "executes_callable": self.executes_callable,
            "invoked_as": self.invoked_as,
            "line": self.line,
            "maturity": self.maturity,
            "name": self.name,
            "optional_dependency": self.optional_dependency,
            "side_effects": list(self.side_effects),
        }


@dataclass(frozen=True)
class InspectionReport:
    """Stable agent-oriented representation of a static inspection."""

    file: str
    compile_status: Literal["ok", "error"]
    compile_error: CompileIssue | None
    diagnostics: tuple[CompileIssue, ...]
    workflows: tuple[WorkflowDefinition, ...]
    workflow_calls: tuple[WorkflowCall, ...]
    operations: tuple[InspectedOperation, ...]
    side_effects: tuple[str, ...]
    destructive_operations: tuple[InspectedOperation, ...]
    warnings: tuple[str, ...]
    eligible_for_dry_run: bool
    dynamic_side_effects: bool
    ambiguous_bindings: bool

    def to_dict(self) -> dict[str, object]:
        """Return the stable JSON schema used by the CLI."""

        return {
            "analysis": {
                "execution_performed": False,
                "operating_system_sandbox": False,
                "type": "static",
            },
            "compile_error": (
                None if self.compile_error is None else self.compile_error.to_dict()
            ),
            "diagnostics": [diagnostic.to_dict() for diagnostic in self.diagnostics],
            "ambiguous_bindings": self.ambiguous_bindings,
            "compile_status": self.compile_status,
            "destructive_operations": [
                operation.to_dict() for operation in self.destructive_operations
            ],
            "eligible_for_dry_run": self.eligible_for_dry_run,
            "dynamic_side_effects": self.dynamic_side_effects,
            "file": self.file,
            "operations": [operation.to_dict() for operation in self.operations],
            "schema_version": INSPECTION_SCHEMA_VERSION,
            "side_effects": list(self.side_effects),
            "warnings": list(self.warnings),
            "workflow_calls": [call.to_dict() for call in self.workflow_calls],
            "workflows": [workflow.to_dict() for workflow in self.workflows],
        }


@dataclass(frozen=True)
class _Warning:
    line: int
    message: str


@dataclass(frozen=True)
class _WorkflowScope:
    name: str
    line: int
    parameters: tuple[str, ...]


def _extract_call_names(text: str) -> tuple[str, ...]:
    """Find call-shaped dotted names while ignoring quoted text and comments."""

    calls: list[str] = []
    index = 0
    quote: str | None = None
    escaped = False

    while index < len(text):
        char = text[index]
        if quote is not None:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
            index += 1
            continue
        if char in {"'", '"'}:
            quote = char
            index += 1
            continue
        if char == "#":
            break
        if not (char.isalpha() or char == "_"):
            index += 1
            continue

        parts: list[str] = []
        cursor = index
        while True:
            start = cursor
            cursor += 1
            while cursor < len(text) and (
                text[cursor].isalnum() or text[cursor] == "_"
            ):
                cursor += 1
            parts.append(text[start:cursor])
            while cursor < len(text) and text[cursor].isspace():
                cursor += 1
            if cursor >= len(text) or text[cursor] != ".":
                break
            cursor += 1
            while cursor < len(text) and text[cursor].isspace():
                cursor += 1
            if cursor >= len(text) or not (
                text[cursor].isalpha() or text[cursor] == "_"
            ):
                break

        is_call = cursor < len(text) and text[cursor] == "("
        if not is_call and cursor < len(text) and text[cursor] == ")":
            before = index - 1
            while before >= 0 and text[before].isspace():
                before -= 1
            after = cursor + 1
            while after < len(text) and text[after].isspace():
                after += 1
            is_call = (
                before >= 0
                and text[before] == "("
                and after < len(text)
                and text[after] == "("
            )
        if is_call:
            calls.append(".".join(parts))
        index = max(index + 1, cursor)

    return tuple(calls)


def _operation_for_call(invoked_as: str, line: int) -> InspectedOperation | None:
    canonical_name = invoked_as
    if invoked_as.startswith("legacy."):
        legacy_name = invoked_as.removeprefix("legacy.")
        if legacy_name in SIMULATED_OPERATION_NAMES:
            canonical_name = legacy_name
    elif "." in invoked_as:
        canonical_name = invoked_as

    metadata: OperationMetadata | None = OPERATION_METADATA.get(canonical_name)
    if metadata is not None and metadata.internal:
        return None
    if metadata is None:
        return InspectedOperation(
            name=canonical_name,
            invoked_as=invoked_as,
            capability="unknown",
            maturity="unknown",
            side_effects=(),
            destructive=False,
            optional_dependency=None,
            executes_callable=False,
            effect_certainty="unknown",
            line=line,
        )
    effect_certainty: EffectCertainty = (
        "dynamic" if metadata.executes_callable else "complete"
    )
    return InspectedOperation(
        name=metadata.name,
        invoked_as=invoked_as,
        capability=metadata.capability,
        maturity=metadata.maturity,
        side_effects=metadata.side_effects,
        destructive=metadata.destructive,
        optional_dependency=metadata.optional_dependency,
        executes_callable=metadata.executes_callable,
        effect_certainty=effect_certainty,
        line=line,
    )


def _metadata_value(metadata: object, name: str, default: object) -> object:
    if isinstance(metadata, Mapping):
        return metadata.get(name, default)
    return getattr(metadata, name, default)


def _extension_operation_for_call(
    invoked_as: str,
    line: int,
    context: WorkflowAnalysisContext,
) -> InspectedOperation:
    """Project validated data-only extension hook metadata into inspection."""

    metadata = context.extension_operations[invoked_as]
    executes_callable = bool(_metadata_value(metadata, "executes_callable", False))
    side_effects_value = _metadata_value(metadata, "side_effects", ())
    side_effects = (
        tuple(str(effect) for effect in side_effects_value)
        if isinstance(side_effects_value, (list, tuple))
        else ()
    )
    maturity = cast(
        InspectionMaturity,
        str(_metadata_value(metadata, "maturity", "unknown")),
    )
    optional = _metadata_value(metadata, "optional_dependency", None)
    return InspectedOperation(
        name=invoked_as,
        invoked_as=invoked_as,
        capability=str(_metadata_value(metadata, "capability", "unknown")),
        maturity=maturity,
        side_effects=side_effects,
        destructive=bool(_metadata_value(metadata, "destructive", False)),
        optional_dependency=None if optional is None else str(optional),
        executes_callable=executes_callable,
        effect_certainty="dynamic" if executes_callable else "complete",
        line=line,
    )


def _dynamic_callable_for_call(
    invoked_as: str,
    line: int,
) -> InspectedOperation:
    """Represent a call through a workflow parameter without invoking it."""

    return InspectedOperation(
        name=invoked_as,
        invoked_as=invoked_as,
        capability="dynamic-callable",
        maturity="unknown",
        side_effects=(),
        destructive=False,
        optional_dependency=None,
        executes_callable=True,
        effect_certainty="dynamic",
        line=line,
    )


def _declarative_operation(text: str) -> str | None:
    for pattern_name, operation_name in _DECLARATIVE_OPERATIONS.items():
        if DECLARATIVE_PATTERNS[pattern_name].match(text):
            return operation_name

    http_match = DECLARATIVE_PATTERNS["http"].match(text)
    if http_match:
        return f"http_{http_match.group(1)}"
    return None


def _workflow_parameters(raw_parameters: str) -> tuple[str, ...]:
    return tuple(
        parameter.strip()
        for parameter in raw_parameters.split(",")
        if parameter.strip()
    )


def _workflow_definitions(source: str) -> tuple[WorkflowDefinition, ...]:
    found: list[tuple[str, tuple[str, ...], int]] = []
    pattern = DECLARATIVE_PATTERNS["workflow"]
    for line in lex(source):
        match = pattern.match(strip_comment(line.text))
        if not match:
            continue
        name, raw_parameters = match.groups()
        parameters = _workflow_parameters(raw_parameters or "")
        found.append((name, parameters, line.no))

    counts = {name: sum(item_name == name for item_name, _, _ in found) for name, _, _ in found}
    return tuple(
        WorkflowDefinition(
            name=name,
            parameters=parameters,
            line=line,
            duplicate=counts[name] > 1,
        )
        for name, parameters, line in found
    )


def _workflow_scopes(source: str) -> dict[int, _WorkflowScope]:
    """Map physical body lines to their lexically enclosing workflow."""

    scopes: dict[int, _WorkflowScope] = {}
    active: list[tuple[int, _WorkflowScope]] = []
    pattern = DECLARATIVE_PATTERNS["workflow"]

    for line_no, raw_line in enumerate(source.splitlines(), start=1):
        expanded = raw_line.replace("\t", "    ")
        text = strip_comment(expanded.strip())
        if not text:
            continue
        indent = len(expanded) - len(expanded.lstrip(" "))
        while active and indent <= active[-1][0]:
            active.pop()

        match = pattern.match(text)
        if match:
            if active:
                scopes[line_no] = active[-1][1]
            scope = _WorkflowScope(
                name=match.group(1),
                line=line_no,
                parameters=_workflow_parameters(match.group(2)),
            )
            active.append((indent, scope))
            continue
        if active:
            scopes[line_no] = active[-1][1]

    return scopes


def _workflow_definition_indents(source: str) -> dict[int, int]:
    """Return physical indentation for each workflow definition line."""

    pattern = DECLARATIVE_PATTERNS["workflow"]
    return {
        line.no: line.indent
        for line in lex(source)
        if pattern.match(strip_comment(line.text))
    }


def _call_binding(
    invoked_as: str,
    line: int,
    scope: _WorkflowScope | None,
    definitions_by_name: dict[str, tuple[WorkflowDefinition, ...]],
) -> _CallBinding:
    """Resolve a direct call using source order and conservative workflow scope."""

    if scope is not None and invoked_as in scope.parameters:
        return "dynamic-callable"

    definitions = definitions_by_name.get(invoked_as, ())
    fallback_binding: _CallBinding = (
        "safe-builtin"
        if invoked_as in SAFE_PYTHON_BUILTIN_NAMES
        else "operation"
    )
    if not definitions:
        binding = fallback_binding
    elif scope is not None:
        has_earlier_definition = any(
            definition.line <= scope.line for definition in definitions
        )
        if has_earlier_definition:
            binding = "workflow"
        elif invoked_as in OPERATION_METADATA:
            binding = "ambiguous-operation"
        elif invoked_as in SAFE_PYTHON_BUILTIN_NAMES:
            binding = "ambiguous-safe-builtin"
        else:
            binding = "workflow"
    else:
        has_earlier_definition = any(
            definition.line < line for definition in definitions
        )
        binding = "workflow" if has_earlier_definition else fallback_binding
    return binding


def _failed_report(file: str, error: CompileError) -> InspectionReport:
    issue = CompileIssue(
        message=error.message,
        line=error.line_no,
        source=error.text,
        suggestion=error.suggestion,
    )
    warning = (
        f"line {error.line_no}: compilation failed; operation analysis was not performed."
        if error.line_no
        else "compilation failed; operation analysis was not performed."
    )
    return InspectionReport(
        file=file,
        compile_status="error",
        compile_error=issue,
        diagnostics=(issue,),
        workflows=(),
        workflow_calls=(),
        operations=(),
        side_effects=(),
        destructive_operations=(),
        warnings=(warning,),
        eligible_for_dry_run=False,
        dynamic_side_effects=False,
        ambiguous_bindings=False,
    )


def _syntax_failed_report(
    file: str,
    error: SyntaxError,
    source: str,
) -> InspectionReport:
    logical_lines = lex(source)
    generated_line = error.lineno or 0
    source_line = (
        logical_lines[generated_line - 1].no
        if 0 < generated_line <= len(logical_lines)
        else generated_line
    )
    raw_lines = source.splitlines()
    source_text = (
        raw_lines[source_line - 1]
        if 0 < source_line <= len(raw_lines)
        else (error.text or "").strip()
    )
    issue = CompileIssue(
        message=error.msg,
        line=source_line,
        source=source_text,
        suggestion="Correct the expression so it is valid Flow/Python expression syntax.",
    )
    warning = (
        f"line {source_line}: generated syntax validation failed; "
        "operation analysis was not performed."
    )
    return InspectionReport(
        file=file,
        compile_status="error",
        compile_error=issue,
        diagnostics=(issue,),
        workflows=(),
        workflow_calls=(),
        operations=(),
        side_effects=(),
        destructive_operations=(),
        warnings=(warning,),
        eligible_for_dry_run=False,
        dynamic_side_effects=False,
        ambiguous_bindings=False,
    )


def _definition_from_analysis(
    definition: AnyWorkflowDefinition,
    *,
    duplicate: bool = False,
) -> WorkflowDefinition:
    analyzed = definition
    return WorkflowDefinition(
        name=analyzed.name,
        parameters=analyzed.parameter_names,
        line=analyzed.line,
        duplicate=duplicate,
        implicit_none=analyzed.implicit_none,
    )


def _definitions_from_analysis(analysis: WorkflowAnalysis) -> tuple[WorkflowDefinition, ...]:
    """Project analyzed definitions without changing the public duplicate field."""

    counts: dict[str, int] = {}
    for definition in analysis.definitions:
        counts[definition.name] = counts.get(definition.name, 0) + 1
    return tuple(
        _definition_from_analysis(definition, duplicate=counts[definition.name] > 1)
        for definition in analysis.definitions
    )


def _call_from_analysis(call: AnalyzedWorkflowCall) -> WorkflowCall:
    return WorkflowCall(
        name=call.name,
        line=call.line,
        enclosing_workflow=call.enclosing_workflow,
        selected_definition_line=call.selected_definition_line,
        arguments=tuple(argument.to_dict() for argument in call.arguments),
        argument_bindings=tuple(binding.to_dict() for binding in call.argument_bindings),
    )


def _analysis_failed_report(
    file: str,
    analysis: WorkflowAnalysis,
) -> InspectionReport:
    issues = tuple(
        CompileIssue(
            code=diagnostic.code,
            message=diagnostic.message,
            line=diagnostic.line,
            source=diagnostic.source,
            suggestion=diagnostic.suggestion,
        )
        for diagnostic in analysis.diagnostics
    )
    workflows = _definitions_from_analysis(analysis)
    workflow_calls = tuple(
        _call_from_analysis(call) for call in analysis.calls if call.binding == "workflow"
    )
    return InspectionReport(
        file=file,
        compile_status="error",
        compile_error=issues[0] if issues else None,
        diagnostics=issues,
        workflows=workflows,
        workflow_calls=workflow_calls,
        operations=(),
        side_effects=(),
        destructive_operations=(),
        warnings=tuple(
            f"line {issue.line}: workflow contract violation: {issue.message}"
            for issue in issues
        ),
        eligible_for_dry_run=False,
        dynamic_side_effects=False,
        ambiguous_bindings=False,
    )


def inspect_source(
    source: str,
    *,
    file: str = "<memory>",
    context: WorkflowAnalysisContext | None = None,
) -> InspectionReport:
    """Compile and statically analyze Flow source without executing it."""

    normalized_file = Path(file).as_posix()
    analysis_context = context or WorkflowAnalysisContext()
    try:
        analysis = analyze_workflows(source, context=analysis_context)
    except CompileError as error:
        return _failed_report(normalized_file, error)
    if analysis.diagnostics:
        return _analysis_failed_report(normalized_file, analysis)
    try:
        compiled = compile_flow(source, analysis=analysis, context=analysis_context)
    except CompileError as error:
        return _failed_report(normalized_file, error)
    try:
        compile(compiled, normalized_file, "exec")
    except SyntaxError as error:
        return _syntax_failed_report(normalized_file, error, source)

    workflows = _definitions_from_analysis(analysis)
    warnings: list[_Warning] = []
    operations: list[InspectedOperation] = []
    workflow_calls = tuple(
        _call_from_analysis(call)
        for call in analysis.calls
        if call.binding == "workflow"
    )
    for call in analysis.calls:
        if call.binding in {"safe-builtin", "workflow"}:
            continue
        if call.binding == "parameter":
            operations.append(_dynamic_callable_for_call(call.name, call.line))
            continue
        if call.binding == "extension":
            operations.append(
                _extension_operation_for_call(call.name, call.line, analysis_context)
            )
            continue
        operation = _operation_for_call(call.name, call.line)
        if operation is not None:
            operations.append(operation)

    operations.sort(key=lambda operation: (operation.line, operation.invoked_as))

    for operation in operations:
        if operation.capability == "dynamic-callable":
            warnings.append(
                _Warning(
                    operation.line,
                    (
                        f"line {operation.line}: call "
                        f"{operation.invoked_as!r} resolves to a workflow parameter; "
                        "callable side effects cannot be statically determined."
                    ),
                )
            )
        elif operation.maturity == "unknown":
            warnings.append(
                _Warning(
                    operation.line,
                    (
                        f"line {operation.line}: unknown operation "
                        f"{operation.invoked_as!r}; side effects cannot be determined."
                    ),
                )
            )
        elif operation.maturity == "simulated":
            warnings.append(
                _Warning(
                    operation.line,
                    (
                        f"line {operation.line}: simulated legacy operation "
                        f"{operation.invoked_as!r} is unavailable at runtime."
                    ),
                )
            )
        if operation.executes_callable and operation.capability != "dynamic-callable":
            warnings.append(
                _Warning(
                    operation.line,
                    (
                        f"line {operation.line}: operation "
                        f"{operation.invoked_as!r} executes user-provided callbacks; "
                        "callback side effects cannot be statically determined."
                    ),
                )
            )
        if operation.destructive:
            warnings.append(
                _Warning(
                    operation.line,
                    (
                        f"line {operation.line}: destructive operation "
                        f"{operation.invoked_as!r} detected."
                    ),
                )
            )

    non_none_effects = sorted(
        {
            effect
            for operation in operations
            for effect in operation.side_effects
            if effect != "none"
        }
    )
    has_unknown = any(operation.maturity == "unknown" for operation in operations)
    if non_none_effects:
        side_effects = tuple(non_none_effects)
    elif has_unknown:
        side_effects = ()
    else:
        side_effects = ("none",)

    destructive = tuple(operation for operation in operations if operation.destructive)
    sorted_warnings = tuple(
        warning.message for warning in sorted(warnings, key=lambda item: (item.line, item.message))
    )
    has_dynamic_side_effects = any(
        operation.executes_callable for operation in operations
    )
    eligible = all(
        operation.maturity not in {"unknown", "simulated"}
        and operation.effect_certainty == "complete"
        for operation in operations
    )

    return InspectionReport(
        file=normalized_file,
        compile_status="ok",
        compile_error=None,
        diagnostics=(),
        workflows=workflows,
        workflow_calls=workflow_calls,
        operations=tuple(operations),
        side_effects=side_effects,
        destructive_operations=destructive,
        warnings=sorted_warnings,
        eligible_for_dry_run=eligible,
        dynamic_side_effects=has_dynamic_side_effects,
        ambiguous_bindings=False,
    )


def inspect_file(
    path: str | Path,
    *,
    context: WorkflowAnalysisContext | None = None,
) -> InspectionReport:
    """Read and inspect one Flow source file."""

    file_path = Path(path)
    from .portability import read_flow_source  # noqa: PLC0415

    return inspect_source(
        read_flow_source(file_path).text,
        file=file_path.as_posix(),
        context=context,
    )


def format_json(report: InspectionReport) -> str:
    """Render stable, byte-repeatable JSON with a trailing newline."""

    return json.dumps(report.to_dict(), indent=2, sort_keys=True) + "\n"


def format_text(report: InspectionReport) -> str:
    """Render a stable human-readable inspection summary."""

    lines = [
        f"File: {report.file}",
        f"Compile: {report.compile_status}",
        "Execution performed: no",
        "Operating-system sandbox: not provided",
        f"Dry-run eligible: {'yes' if report.eligible_for_dry_run else 'no'}",
    ]
    if report.compile_error is not None:
        lines.extend(
            [
                "Compiler error:",
                (
                    f"  line {report.compile_error.line}: "
                    f"{report.compile_error.message}"
                ),
                f"  source: {report.compile_error.source}",
            ]
        )
        if report.compile_error.suggestion:
            lines.append(f"  hint: {report.compile_error.suggestion}")

    lines.append("Workflows:")
    if report.workflows:
        for workflow in report.workflows:
            parameters = ", ".join(workflow.parameters)
            suffix = " duplicate" if workflow.duplicate else ""
            lines.append(
                f"  line {workflow.line}: {workflow.name}({parameters}){suffix}"
            )
    else:
        lines.append("  none")

    lines.append("Workflow calls:")
    if report.workflow_calls:
        for call in report.workflow_calls:
            binding = " [ambiguous]" if call.binding == "ambiguous" else ""
            lines.append(f"  line {call.line}: {call.name}{binding}")
    else:
        lines.append("  none")

    lines.append("Operations:")
    if report.operations:
        for operation in report.operations:
            effects = ",".join(operation.side_effects) or "unknown"
            optional = (
                f" optional={operation.optional_dependency}"
                if operation.optional_dependency
                else ""
            )
            destructive = " destructive" if operation.destructive else ""
            callback_effects = (
                " callback-effects=unknown"
                if operation.executes_callable
                else ""
            )
            lines.append(
                f"  line {operation.line}: {operation.invoked_as} "
                f"[{operation.maturity}/{operation.capability}] "
                f"side-effects={effects}{callback_effects}{destructive}{optional}"
            )
    else:
        lines.append("  none")

    concrete_effects = (
        ", ".join(report.side_effects) if report.side_effects else "unknown"
    )
    lines.append(f"Concrete side effects: {concrete_effects}")
    if report.dynamic_side_effects:
        lines.append(
            "Dynamic callback effects: unknown "
            "(callbacks are not executed during inspection)"
        )
    if report.ambiguous_bindings:
        lines.append(
            "Ambiguous static bindings: yes "
            "(possible runtime effects are retained)"
        )
    lines.append("Destructive operations:")
    if report.destructive_operations:
        for operation in report.destructive_operations:
            lines.append(f"  line {operation.line}: {operation.invoked_as}")
    else:
        lines.append("  none")

    lines.append("Warnings:")
    if report.warnings:
        lines.extend(f"  {warning}" for warning in report.warnings)
    else:
        lines.append("  none")
    return "\n".join(lines) + "\n"


__all__ = [
    "INSPECTION_SCHEMA_VERSION",
    "CompileIssue",
    "EffectCertainty",
    "InspectedOperation",
    "InspectionReport",
    "WorkflowBinding",
    "WorkflowCall",
    "WorkflowDefinition",
    "format_json",
    "format_text",
    "inspect_file",
    "inspect_source",
]
