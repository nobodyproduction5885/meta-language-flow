"""Deterministic, non-executing execution planning for Flow source.

The planner deliberately builds on the compiler and static inspector.  It
recognizes source structure and literal values, but never imports the runtime,
loads extensions, evaluates arbitrary expressions, or invokes compiled code.
"""

# The source scanner intentionally mirrors Flow's compact grammar and needs a
# few long, exhaustive branches to retain physical source order.
# ruff: noqa: PLR0911, PLR0912, PLR0913, PLR0915

from __future__ import annotations

import ast
import json
import math
import re
from collections import defaultdict, deque
from collections.abc import Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Final, Literal

from .compiler import (
    DECLARATIVE_PATTERNS,
    CompileError,
    compile_flow,
    lex,
    parse_literal_expression,
    strip_comment,
)
from .extensions.contracts import MANIFEST_SCHEMA_VERSION, ExtensionArgument
from .inspection import (
    CompileIssue,
    InspectedOperation,
    InspectionReport,
    WorkflowCall,
    WorkflowDefinition,
    _call_binding,
    _declarative_operation,
    _dynamic_callable_for_call,
    _operation_for_call,
    _workflow_definition_indents,
    _workflow_scopes,
    inspect_source,
)
from .workflows import (
    WorkflowAnalysis,
    WorkflowAnalysisContext,
    analyze_workflows,
)
from .workflows import WorkflowCall as AnalyzedWorkflowCall

PLAN_SCHEMA_VERSION: Final = "1.0"

ArgumentCertainty = Literal[
    "literal",
    "literal-collection",
    "unresolved-expression",
    "omitted",
]
PlanStepType = Literal[
    "workflow-definition",
    "workflow-call",
    "operation",
    "ambiguous-call",
    "unknown-call",
    "simulated-call",
]
DestructiveStatus = Literal["none", "proven", "possible"]


@dataclass(frozen=True)
class PlanArgument:
    """One source argument represented without evaluating user expressions."""

    name: str | None
    position: int
    certainty: ArgumentCertainty
    source: str | None
    value: object | None

    def to_dict(self) -> dict[str, object]:
        return {
            "certainty": self.certainty,
            "name": self.name,
            "position": self.position,
            "source": self.source,
            "value": self.value,
        }


@dataclass(frozen=True)
class PlanStep:
    """One static source step in deterministic physical/lexical order."""

    index: int
    line: int
    type: PlanStepType
    enclosing_workflow: str | None
    operation: str | None
    workflow: str | None
    invoked_as: str | None
    capability: str | None
    maturity: str | None
    side_effects: tuple[str, ...]
    destructive: bool
    destructive_status: DestructiveStatus
    dynamic_callback_effects: bool
    ambiguous_binding: bool
    arguments: tuple[PlanArgument, ...]
    warnings: tuple[str, ...]
    extension_argument_schema_version: str | None = None
    argument_metadata: tuple[ExtensionArgument, ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {
            "ambiguous_binding": self.ambiguous_binding,
            "arguments": [argument.to_dict() for argument in self.arguments],
            "capability": self.capability,
            "destructive": self.destructive,
            "destructive_status": self.destructive_status,
            "dynamic_callback_effects": self.dynamic_callback_effects,
            "enclosing_workflow": self.enclosing_workflow,
            "index": self.index,
            "invoked_as": self.invoked_as,
            "line": self.line,
            "maturity": self.maturity,
            "operation": self.operation,
            "side_effects": list(self.side_effects),
            "type": self.type,
            "warnings": list(self.warnings),
            "workflow": self.workflow,
        }


@dataclass(frozen=True)
class PlanDiagnostic:
    """A source-aware compiler diagnostic carried by a plan report."""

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
class PlanReport:
    """Stable static execution-plan representation using schema ``1.0``."""

    file: str
    compile_status: Literal["ok", "error"]
    diagnostics: tuple[PlanDiagnostic, ...]
    steps: tuple[PlanStep, ...]
    warnings: tuple[str, ...]
    plan_complete: bool
    destructive_acknowledgement_required: bool
    execution_eligible: bool
    schema_version: str = PLAN_SCHEMA_VERSION
    execution_performed: bool = False
    operating_system_sandbox: bool = False

    def to_dict(self) -> dict[str, object]:
        """Return the deterministic public plan-schema payload."""

        return {
            "compile_status": self.compile_status,
            "destructive_acknowledgement_required": (self.destructive_acknowledgement_required),
            "diagnostics": [diagnostic.to_dict() for diagnostic in self.diagnostics],
            "execution_eligible": self.execution_eligible,
            "execution_performed": self.execution_performed,
            "file": self.file,
            "operating_system_sandbox": self.operating_system_sandbox,
            "plan_complete": self.plan_complete,
            "schema_version": self.schema_version,
            "steps": [step.to_dict() for step in self.steps],
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True)
class _RawArgument:
    """A source argument before safe literal classification."""

    name: str | None
    position: int
    source: str


@dataclass(frozen=True)
class _SourceCall:
    """A direct call-shaped occurrence found in one physical source line."""

    invoked_as: str
    arguments: tuple[_RawArgument, ...]


@dataclass(frozen=True)
class _Parameter:
    """Static parameter metadata used only to represent known omissions."""

    name: str
    position: int
    optional: bool = False


_IDENTIFIER_RE: Final = re.compile(r"[A-Za-z_][A-Za-z0-9_]*$")

# This deliberately small registry covers parameters whose omission changes a
# plan's meaning.  It is static metadata, not a runtime signature inspection.
_KNOWN_PARAMETERS: Final[dict[str, tuple[_Parameter, ...]]] = {
    "append": (_Parameter("path", 0), _Parameter("data", 1, optional=True)),
    "http_get": (
        _Parameter("url", 0),
        _Parameter("json_data", 1, optional=True),
        _Parameter("timeout", 2, optional=True),
    ),
    "http_post": (
        _Parameter("url", 0),
        _Parameter("json_data", 1, optional=True),
        _Parameter("timeout", 2, optional=True),
    ),
    "sh": (
        _Parameter("cmd", 0),
        _Parameter("cwd", 1, optional=True),
        _Parameter("timeout", 2, optional=True),
    ),
    "write": (_Parameter("path", 0), _Parameter("data", 1, optional=True)),
}


def _line_warnings(report: InspectionReport, line: int) -> tuple[str, ...]:
    prefix = f"line {line}:"
    return tuple(warning for warning in report.warnings if warning.startswith(prefix))


def _matching_parenthesis(text: str, opening: int) -> int | None:
    """Find the matching close parenthesis while respecting Flow strings."""

    depth = 0
    quote: str | None = None
    escaped = False
    for index in range(opening, len(text)):
        char = text[index]
        if quote is not None:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
            continue
        if char in {"'", '"'}:
            quote = char
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return index
    return None


def _top_level_argument_parts(text: str) -> tuple[str, ...]:
    """Split one argument list without interpreting any expression."""

    if not text.strip():
        return ()

    parts: list[str] = []
    start = 0
    stack: list[str] = []
    quote: str | None = None
    escaped = False
    closing = {"(": ")", "[": "]", "{": "}"}
    for index, char in enumerate(text):
        if quote is not None:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
            continue
        if char in {"'", '"'}:
            quote = char
        elif char in closing:
            stack.append(closing[char])
        elif stack and char == stack[-1]:
            stack.pop()
        elif char == "," and not stack:
            parts.append(text[start:index].strip())
            start = index + 1
    parts.append(text[start:].strip())
    return tuple(part for part in parts if part)


def _keyword_argument(part: str) -> tuple[str | None, str]:
    """Return a keyword name and value only for a top-level ``name=value``."""

    stack: list[str] = []
    quote: str | None = None
    escaped = False
    closing = {"(": ")", "[": "]", "{": "}"}
    for index, char in enumerate(part):
        if quote is not None:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
            continue
        if char in {"'", '"'}:
            quote = char
            continue
        if char in closing:
            stack.append(closing[char])
            continue
        if stack and char == stack[-1]:
            stack.pop()
            continue
        if char != "=" or stack:
            continue
        previous = part[index - 1] if index else ""
        following = part[index + 1] if index + 1 < len(part) else ""
        if previous in {"!", "=", ">", "<", ":"} or following == "=":
            continue
        name = part[:index].strip()
        if _IDENTIFIER_RE.fullmatch(name):
            return name, part[index + 1 :].strip()
    return None, part.strip()


def _direct_calls(text: str) -> tuple[_SourceCall, ...]:
    """Find direct Flow call syntax in lexical order and retain raw arguments."""

    calls: list[_SourceCall] = []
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
        if not (char.isalpha() or char == "_"):
            index += 1
            continue

        parts: list[str] = []
        cursor = index
        while True:
            start = cursor
            cursor += 1
            while cursor < len(text) and (text[cursor].isalnum() or text[cursor] == "_"):
                cursor += 1
            parts.append(text[start:cursor])
            while cursor < len(text) and text[cursor].isspace():
                cursor += 1
            if cursor >= len(text) or text[cursor] != ".":
                break
            cursor += 1
            while cursor < len(text) and text[cursor].isspace():
                cursor += 1
            if cursor >= len(text) or not (text[cursor].isalpha() or text[cursor] == "_"):
                break

        opening: int | None = cursor if cursor < len(text) and text[cursor] == "(" else None
        if opening is None and cursor < len(text) and text[cursor] == ")":
            before = index - 1
            while before >= 0 and text[before].isspace():
                before -= 1
            after = cursor + 1
            while after < len(text) and text[after].isspace():
                after += 1
            if before >= 0 and text[before] == "(" and after < len(text) and text[after] == "(":
                opening = after

        if opening is not None:
            closing = _matching_parenthesis(text, opening)
            argument_text = "" if closing is None else text[opening + 1 : closing]
            arguments: list[_RawArgument] = []
            for position, part in enumerate(_top_level_argument_parts(argument_text)):
                name, value = _keyword_argument(part)
                arguments.append(_RawArgument(name=name, position=position, source=value))
            calls.append(_SourceCall(".".join(parts), tuple(arguments)))
        index = max(index + 1, cursor)

    return tuple(calls)


def _declarative_arguments(text: str, operation: str) -> tuple[_RawArgument, ...]:
    """Map Flow declarative syntax to static runtime-operation arguments."""

    if operation == "read":
        match = DECLARATIVE_PATTERNS["read"].match(text)
        if match:
            return (_RawArgument("path", 0, match.group(1)),)
    elif operation in {"write", "append"}:
        pattern = "write" if operation == "write" else "append"
        match = DECLARATIVE_PATTERNS[pattern].match(text)
        if match:
            data, path = match.groups()
            assert data is not None and path is not None
            return (_RawArgument("path", 0, path), _RawArgument("data", 1, data))
    elif operation in {"cp", "mv"}:
        pattern = "copy" if operation == "cp" else "move"
        match = DECLARATIVE_PATTERNS[pattern].match(text)
        if match:
            source, destination = match.groups()
            assert source is not None and destination is not None
            return (
                _RawArgument("src", 0, source),
                _RawArgument("dst", 1, destination),
            )
    elif operation == "rm":
        match = DECLARATIVE_PATTERNS["delete"].match(text)
        if match:
            return (_RawArgument("path", 0, match.group(1)),)
    elif operation == "mkdir":
        match = DECLARATIVE_PATTERNS["mkdir"].match(text)
        if match:
            return (_RawArgument("path", 0, match.group(1)),)
    elif operation == "files":
        match = DECLARATIVE_PATTERNS["list"].match(text)
        if match:
            path, pattern, _variable = match.groups()
            assert path is not None
            arguments = [_RawArgument("dir", 1, path)]
            if pattern is not None:
                arguments.insert(0, _RawArgument("pattern", 0, pattern))
            return tuple(arguments)
    elif operation == "sh":
        match = DECLARATIVE_PATTERNS["run"].match(text)
        if match:
            command, working_directory, _capture = match.groups()
            assert command is not None
            arguments = [_RawArgument("cmd", 0, command)]
            if working_directory is not None:
                arguments.append(_RawArgument("cwd", 1, working_directory))
            return tuple(arguments)
    elif operation in {"http_get", "http_post"}:
        match = DECLARATIVE_PATTERNS["http"].match(text)
        if match:
            _method, url, json_data, _variable = match.groups()
            assert url is not None
            arguments = [_RawArgument("url", 0, url)]
            if json_data is not None:
                arguments.append(_RawArgument("json_data", 1, json_data))
            return tuple(arguments)
    return ()


def _json_safe_literal(value: object) -> object:
    """Convert a safely parsed literal to deterministic JSON-compatible data."""

    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else repr(value)
    if isinstance(value, bytes):
        return {"type": "bytes", "value": value.hex()}
    if isinstance(value, (list, tuple)):
        return [_json_safe_literal(item) for item in value]
    if isinstance(value, (set, frozenset)):
        items = [_json_safe_literal(item) for item in value]
        return sorted(items, key=lambda item: json.dumps(item, sort_keys=True))
    if isinstance(value, dict):
        pairs = [(_json_safe_literal(key), _json_safe_literal(item)) for key, item in value.items()]
        if all(isinstance(key, str) for key, _item in pairs):
            return {str(key): item for key, item in pairs}
        return [
            {"key": key, "value": item}
            for key, item in sorted(
                pairs,
                key=lambda pair: json.dumps(pair[0], sort_keys=True),
            )
        ]
    return repr(value)


def _plan_argument(raw: _RawArgument, name: str | None, position: int) -> PlanArgument:
    parsed, value = parse_literal_expression(raw.source)
    if not parsed:
        return PlanArgument(
            name=name,
            position=position,
            certainty="unresolved-expression",
            source=raw.source,
            value=None,
        )
    certainty: ArgumentCertainty = (
        "literal-collection"
        if isinstance(value, (dict, frozenset, list, set, tuple))
        else "literal"
    )
    return PlanArgument(
        name=name,
        position=position,
        certainty=certainty,
        source=raw.source,
        value=_json_safe_literal(value),
    )


def _plan_arguments(
    operation: str | None,
    raw_arguments: tuple[_RawArgument, ...],
) -> tuple[PlanArgument, ...]:
    parameters = _KNOWN_PARAMETERS.get(operation or "", ())
    parameters_by_name = {parameter.name: parameter for parameter in parameters}
    arguments: list[PlanArgument] = []
    supplied_names: set[str] = set()

    for raw in raw_arguments:
        parameter = (
            parameters_by_name.get(raw.name)
            if raw.name is not None
            else (parameters[raw.position] if raw.position < len(parameters) else None)
        )
        name = raw.name if raw.name is not None else (parameter.name if parameter else None)
        position = parameter.position if parameter is not None else raw.position
        if name is not None:
            supplied_names.add(name)
        arguments.append(_plan_argument(raw, name, position))

    for parameter in parameters:
        if parameter.optional and parameter.name not in supplied_names:
            arguments.append(
                PlanArgument(
                    name=parameter.name,
                    position=parameter.position,
                    certainty="omitted",
                    source=None,
                    value=None,
                )
            )
    indexed_arguments = list(enumerate(arguments))
    indexed_arguments.sort(key=lambda item: (item[1].position, item[0]))
    return tuple(argument for _order, argument in indexed_arguments)


def _operation_step(
    *,
    index: int,
    line: int,
    operation: InspectedOperation,
    arguments: tuple[_RawArgument, ...],
    enclosing_workflow: str | None,
    warnings: tuple[str, ...],
    ambiguous: bool = False,
    workflow_candidate: str | None = None,
) -> PlanStep:
    step_type: PlanStepType
    if ambiguous:
        step_type = "ambiguous-call"
    elif operation.maturity == "unknown":
        step_type = "unknown-call"
    elif operation.maturity == "simulated":
        step_type = "simulated-call"
    else:
        step_type = "operation"
    return PlanStep(
        index=index,
        line=line,
        type=step_type,
        enclosing_workflow=enclosing_workflow,
        operation=operation.name,
        workflow=workflow_candidate,
        invoked_as=operation.invoked_as,
        capability=operation.capability,
        maturity=operation.maturity,
        side_effects=operation.side_effects,
        destructive=operation.destructive,
        destructive_status="none",
        dynamic_callback_effects=operation.executes_callable,
        ambiguous_binding=ambiguous,
        arguments=_plan_arguments(operation.name, arguments),
        warnings=warnings,
    )


def _metadata_value(metadata: object, name: str, default: object) -> object:
    if isinstance(metadata, Mapping):
        return metadata.get(name, default)
    return getattr(metadata, name, default)


def _apply_extension_argument_contract(
    step: PlanStep,
    context: WorkflowAnalysisContext,
) -> PlanStep:
    """Attach non-public argument roles and redact sensitive public plan values."""

    if step.operation is None:
        return step
    metadata = context.extension_operations.get(step.operation)
    if metadata is None:
        return step
    raw_schema_version = _metadata_value(metadata, "argument_schema_version", None)
    schema_version = (
        raw_schema_version if isinstance(raw_schema_version, str) else MANIFEST_SCHEMA_VERSION
    )
    raw_arguments = _metadata_value(metadata, "arguments", ())
    argument_metadata = (
        tuple(item for item in raw_arguments if isinstance(item, ExtensionArgument))
        if isinstance(raw_arguments, (list, tuple))
        else ()
    )
    if schema_version != MANIFEST_SCHEMA_VERSION:
        return replace(step, extension_argument_schema_version=schema_version)

    remaining = list(step.arguments)
    planned: list[PlanArgument] = []
    for contract in argument_metadata:
        match = next((item for item in remaining if item.name == contract.name), None)
        if match is None:
            match = next(
                (item for item in remaining if item.position == contract.position),
                None,
            )
        if match is None:
            planned.append(
                PlanArgument(
                    name=contract.name,
                    position=contract.position,
                    certainty="omitted",
                    source=None,
                    value=None,
                )
            )
            continue
        remaining.remove(match)
        planned.append(
            replace(
                match,
                name=contract.name,
                position=contract.position,
                source="<sensitive>" if contract.sensitive else match.source,
                value=None if contract.sensitive else match.value,
            )
        )
    planned.extend(remaining)
    planned.sort(key=lambda item: (item.position, item.name or ""))
    return replace(
        step,
        arguments=tuple(planned),
        extension_argument_schema_version=schema_version,
        argument_metadata=argument_metadata,
    )


def _workflow_step(
    *,
    index: int,
    line: int,
    workflow: WorkflowCall,
    arguments: tuple[_RawArgument, ...],
    enclosing_workflow: str | None,
    warnings: tuple[str, ...],
) -> PlanStep:
    binding_by_argument: dict[int, dict[str, object]] = {}
    for binding in workflow.argument_bindings:
        raw_argument_position = binding.get("argument_position")
        if isinstance(raw_argument_position, int):
            binding_by_argument[raw_argument_position] = binding
    planned_arguments: list[PlanArgument] = []
    for raw in arguments:
        binding = binding_by_argument.get(raw.position, {})
        raw_parameter_position = binding.get("parameter_position")
        parameter_position = (
            int(raw_parameter_position) if isinstance(raw_parameter_position, int) else raw.position
        )
        raw_parameter = binding.get("parameter")
        parameter_name = str(raw_parameter) if isinstance(raw_parameter, str) else raw.name
        planned_arguments.append(_plan_argument(raw, parameter_name, parameter_position))
    planned_arguments.sort(key=lambda argument: argument.position)
    return PlanStep(
        index=index,
        line=line,
        type="workflow-call",
        enclosing_workflow=enclosing_workflow,
        operation=None,
        workflow=workflow.name,
        invoked_as=workflow.name,
        capability="reusable-workflows",
        maturity="stable",
        side_effects=(),
        destructive=False,
        destructive_status="none",
        dynamic_callback_effects=False,
        ambiguous_binding=False,
        arguments=tuple(planned_arguments),
        warnings=warnings,
    )


def _ambiguous_workflow_step(
    *,
    index: int,
    line: int,
    workflow: WorkflowCall,
    arguments: tuple[_RawArgument, ...],
    enclosing_workflow: str | None,
    warnings: tuple[str, ...],
) -> PlanStep:
    """Represent a workflow/safe-builtin collision with no operation candidate."""

    return PlanStep(
        index=index,
        line=line,
        type="ambiguous-call",
        enclosing_workflow=enclosing_workflow,
        operation=None,
        workflow=workflow.name,
        invoked_as=workflow.name,
        capability=None,
        maturity=None,
        side_effects=(),
        destructive=False,
        destructive_status="none",
        dynamic_callback_effects=False,
        ambiguous_binding=True,
        arguments=_plan_arguments(None, arguments),
        warnings=warnings,
    )


def _diagnostics(report: InspectionReport) -> tuple[PlanDiagnostic, ...]:
    issues: tuple[CompileIssue, ...] = report.diagnostics
    return tuple(
        PlanDiagnostic(
            message=issue.message,
            line=issue.line,
            source=issue.source,
            suggestion=issue.suggestion,
            code=issue.code,
        )
        for issue in issues
    )


def _expected_direct_call_counts(source: str) -> dict[tuple[int, str], int]:
    """Count source calls already represented by the lexical planner.

    The AST audit consumes these counts before creating a step. This prevents
    compiled declarative calls and pipeline continuations from becoming a
    second, duplicate plan entry.
    """

    counts: dict[tuple[int, str], int] = defaultdict(int)
    for generated_line, source_line in enumerate(lex(source), start=1):
        text = strip_comment(source_line.text)
        declarative_operation = _declarative_operation(text)
        if declarative_operation is not None:
            counts[(generated_line, declarative_operation)] += 1
        for source_call in _direct_calls(text):
            counts[(generated_line, source_call.invoked_as)] += 1
    return counts


def _ast_callable_name(node: ast.AST) -> str | None:
    """Return a direct callable name without resolving arbitrary expressions."""

    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _ast_callable_name(node.value)
        return None if parent is None else f"{parent}.{node.attr}"
    return None


def _callable_references(node: ast.AST) -> tuple[str, ...]:
    """Collect name references inside an unresolved callable expression."""

    references: list[str] = []

    class ReferenceVisitor(ast.NodeVisitor):
        def visit_Attribute(self, attribute: ast.Attribute) -> None:
            name = _ast_callable_name(attribute)
            if name is not None:
                references.append(name)
                return
            self.generic_visit(attribute)

        def visit_Name(self, name: ast.Name) -> None:
            references.append(name.id)

    ReferenceVisitor().visit(node)
    return tuple(dict.fromkeys(references))


def _ast_arguments(call: ast.Call, compiled: str) -> tuple[_RawArgument, ...]:
    """Represent generated call arguments without evaluating them."""

    arguments: list[_RawArgument] = []
    for position, argument in enumerate(call.args):
        source = ast.get_source_segment(compiled, argument)
        arguments.append(_RawArgument(None, position, source or "<unresolved>"))
    for offset, keyword in enumerate(call.keywords, start=len(call.args)):
        source = ast.get_source_segment(compiled, keyword.value)
        arguments.append(_RawArgument(keyword.arg, offset, source or "<unresolved>"))
    return tuple(arguments)


def _unknown_operation(invoked_as: str, line: int) -> InspectedOperation:
    """Create static unknown metadata for an unresolved callable expression."""

    return InspectedOperation(
        name=invoked_as,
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


def _audit_step_warning(
    line: int,
    expression: str,
    operation: InspectedOperation | None,
) -> str:
    if operation is None:
        return (
            f"line {line}: callable expression {expression!r} cannot be resolved "
            "statically; callable effects are unknown."
        )
    return (
        f"line {line}: callable expression {expression!r} cannot be resolved "
        f"statically; possible operation {operation.invoked_as!r} is retained."
    )


def _fallback_operation_warning(line: int, operation: InspectedOperation) -> str | None:
    """Explain why a direct AST-only operation keeps a plan incomplete."""

    if operation.maturity == "unknown":
        return (
            f"line {line}: unknown operation {operation.invoked_as!r} was "
            "detected through a callable expression; side effects are unknown."
        )
    if operation.maturity == "simulated":
        return (
            f"line {line}: simulated legacy operation {operation.invoked_as!r} "
            "was detected through a callable expression."
        )
    if operation.executes_callable or operation.effect_certainty != "complete":
        return (
            f"line {line}: callable expression {operation.invoked_as!r} has "
            "dynamic callback effects."
        )
    return None


def _audited_ast_steps(
    source: str,
    report: InspectionReport,
    context: WorkflowAnalysisContext,
) -> tuple[tuple[PlanStep, ...], tuple[str, ...], bool]:
    """Find valid callable expressions the lexical scanner cannot prove.

    This is an AST audit of compiler output, not an evaluator. It only creates
    steps for call nodes not already consumed by source-level recognition.
    """

    compiled = compile_flow(source, context=context)
    logical_lines = lex(source)
    expected_calls = _expected_direct_call_counts(source)
    scopes = _workflow_scopes(source)
    definition_indents = _workflow_definition_indents(source)
    definition_lists: dict[str, list[WorkflowDefinition]] = defaultdict(list)
    for workflow in report.workflows:
        if definition_indents.get(workflow.line) == 0:
            definition_lists[workflow.name].append(workflow)
    definitions_by_name = {
        name: tuple(definitions) for name, definitions in definition_lists.items()
    }
    workflow_names = {workflow.name for workflow in report.workflows}
    tree = ast.parse(compiled, mode="exec")
    calls = sorted(
        (node for node in ast.walk(tree) if isinstance(node, ast.Call)),
        key=lambda node: (node.lineno, node.col_offset),
    )
    steps: list[PlanStep] = []
    warnings: list[str] = []
    incomplete = False

    for call in calls:
        direct_name = _ast_callable_name(call.func)
        if direct_name == "__pipe":
            continue
        physical_line = (
            logical_lines[call.lineno - 1].no
            if 0 < call.lineno <= len(logical_lines)
            else call.lineno
        )
        scope = scopes.get(physical_line)
        enclosing_workflow = None if scope is None else scope.name
        raw_arguments = _ast_arguments(call, compiled)

        if direct_name is not None:
            expected_key = (call.lineno, direct_name)
            if expected_calls.get(expected_key, 0):
                expected_calls[expected_key] -= 1
                continue
            binding = _call_binding(
                direct_name,
                physical_line,
                scope,
                definitions_by_name,
            )
            if binding == "safe-builtin":
                continue
            if binding == "workflow":
                steps.append(
                    _workflow_step(
                        index=0,
                        line=physical_line,
                        workflow=WorkflowCall(direct_name, physical_line),
                        arguments=raw_arguments,
                        enclosing_workflow=enclosing_workflow,
                        warnings=(),
                    )
                )
                continue
            if binding == "ambiguous-safe-builtin":
                message = (
                    f"line {physical_line}: direct callable expression "
                    f"{direct_name!r} may bind to a workflow or safe builtin."
                )
                warnings.append(message)
                incomplete = True
                steps.append(
                    _ambiguous_workflow_step(
                        index=0,
                        line=physical_line,
                        workflow=WorkflowCall(direct_name, physical_line, binding="ambiguous"),
                        arguments=raw_arguments,
                        enclosing_workflow=enclosing_workflow,
                        warnings=(message,),
                    )
                )
                continue
            if binding == "dynamic-callable":
                operation: InspectedOperation | None = _dynamic_callable_for_call(
                    direct_name,
                    physical_line,
                )
            else:
                operation = _operation_for_call(direct_name, physical_line)
            if operation is None:
                continue
            ambiguous = binding == "ambiguous-operation"
            step_warnings: list[str] = []
            if ambiguous:
                message = (
                    f"line {physical_line}: direct callable expression "
                    f"{direct_name!r} may bind to a workflow or runtime operation."
                )
                warnings.append(message)
                step_warnings.append(message)
                incomplete = True
            fallback_warning = _fallback_operation_warning(physical_line, operation)
            if fallback_warning is not None:
                warnings.append(fallback_warning)
                step_warnings.append(fallback_warning)
                incomplete = True
            steps.append(
                _operation_step(
                    index=0,
                    line=physical_line,
                    operation=operation,
                    arguments=raw_arguments,
                    enclosing_workflow=enclosing_workflow,
                    warnings=tuple(step_warnings),
                    ambiguous=ambiguous,
                    workflow_candidate=(direct_name if binding == "ambiguous-operation" else None),
                )
            )
            continue

        expression = ast.get_source_segment(compiled, call.func) or "<unresolved>"
        references = _callable_references(call.func)
        workflow_references = tuple(
            reference for reference in references if reference in workflow_names
        )
        referenced_operations: list[InspectedOperation] = []
        for reference in references:
            candidate = _operation_for_call(reference, physical_line)
            if candidate is not None and candidate.maturity != "unknown":
                referenced_operations.append(candidate)
        destructive_operations = [
            operation for operation in referenced_operations if operation.destructive
        ]
        operation = (
            destructive_operations[0]
            if destructive_operations
            else (referenced_operations[0] if referenced_operations else None)
        )
        message = _audit_step_warning(physical_line, expression, operation)
        warnings.append(message)
        incomplete = True
        if operation is None:
            if workflow_references:
                for workflow_name in workflow_references:
                    steps.append(
                        _ambiguous_workflow_step(
                            index=0,
                            line=physical_line,
                            workflow=WorkflowCall(
                                workflow_name,
                                physical_line,
                                binding="ambiguous",
                            ),
                            arguments=raw_arguments,
                            enclosing_workflow=enclosing_workflow,
                            warnings=(message,),
                        )
                    )
            else:
                steps.append(
                    _operation_step(
                        index=0,
                        line=physical_line,
                        operation=_unknown_operation(expression, physical_line),
                        arguments=raw_arguments,
                        enclosing_workflow=enclosing_workflow,
                        warnings=(message,),
                    )
                )
            continue
        workflow_candidate = workflow_references[0] if workflow_references else None
        steps.append(
            _operation_step(
                index=0,
                line=physical_line,
                operation=operation,
                arguments=raw_arguments,
                enclosing_workflow=enclosing_workflow,
                warnings=(message,),
                ambiguous=True,
                workflow_candidate=workflow_candidate,
            )
        )
        for workflow_name in workflow_references[1:]:
            steps.append(
                _ambiguous_workflow_step(
                    index=0,
                    line=physical_line,
                    workflow=WorkflowCall(
                        workflow_name,
                        physical_line,
                        binding="ambiguous",
                    ),
                    arguments=raw_arguments,
                    enclosing_workflow=enclosing_workflow,
                    warnings=(message,),
                )
            )

    return tuple(steps), tuple(warnings), incomplete


def _merge_plan_steps(
    source_steps: tuple[PlanStep, ...],
    audit_steps: tuple[PlanStep, ...],
) -> tuple[PlanStep, ...]:
    """Merge source and AST-audit entries in stable physical source order."""

    source_by_line: dict[int, list[PlanStep]] = defaultdict(list)
    for step in source_steps:
        source_by_line[step.line].append(step)
    audit_by_line: dict[int, list[PlanStep]] = defaultdict(list)
    for step in audit_steps:
        audit_by_line[step.line].append(step)

    merged: list[PlanStep] = []
    for line in sorted(source_by_line.keys() | audit_by_line.keys()):
        merged.extend(source_by_line[line])
        merged.extend(audit_by_line[line])
    return tuple(replace(step, index=index) for index, step in enumerate(merged, start=1))


def _merge_reachability(
    current: DestructiveStatus,
    candidate: DestructiveStatus,
) -> DestructiveStatus:
    """Return the stronger value in the finite static-reachability lattice."""

    ranks = {"none": 0, "possible": 1, "proven": 2}
    return candidate if ranks[candidate] > ranks[current] else current


def _workflow_reachability(
    source: str,
    steps: tuple[PlanStep, ...],
) -> dict[int | None, DestructiveStatus]:
    """Find reachable definition identities without evaluating or inlining bodies."""

    scopes = _workflow_scopes(source)
    definition_indents = _workflow_definition_indents(source)
    definition_parents: dict[int, int | None] = {}
    top_level_definitions: dict[str, list[int]] = defaultdict(list)
    uncertain_definitions: dict[tuple[int | None, str], list[int]] = defaultdict(list)
    for step in steps:
        if step.type != "workflow-definition" or step.workflow is None:
            continue
        parent_scope = scopes.get(step.line)
        parent_line = None if parent_scope is None else parent_scope.line
        definition_parents[step.line] = parent_line
        if definition_indents.get(step.line) == 0:
            top_level_definitions[step.workflow].append(step.line)
        else:
            uncertain_definitions[(parent_line, step.workflow)].append(step.line)

    # Each tuple is source line, explicit workflow candidate, invoked name,
    # ambiguous binding. Missing safe-builtin steps are retained only when they
    # can name a non-top-level workflow candidate.
    calls_by_owner: dict[
        int | None,
        list[tuple[int, str | None, str | None, bool]],
    ] = defaultdict(list)
    seen_calls: set[tuple[int, str]] = set()
    for step in steps:
        if step.type == "workflow-definition" or step.invoked_as is None:
            continue
        scope = scopes.get(step.line)
        owner_line = None if scope is None else scope.line
        calls_by_owner[owner_line].append(
            (step.line, step.workflow, step.invoked_as, step.ambiguous_binding)
        )
        seen_calls.add((step.line, step.invoked_as))

    uncertain_names = {name for _parent, name in uncertain_definitions}
    definition_pattern = DECLARATIVE_PATTERNS["workflow"]
    for line, raw_line in enumerate(source.splitlines(), start=1):
        text = strip_comment(raw_line.strip())
        if not text or definition_pattern.match(text):
            continue
        scope = scopes.get(line)
        owner_line = None if scope is None else scope.line
        for source_call in _direct_calls(text):
            if source_call.invoked_as not in uncertain_names:
                continue
            if (line, source_call.invoked_as) in seen_calls:
                continue
            calls_by_owner[owner_line].append((line, None, source_call.invoked_as, True))

    def uncertain_targets(
        owner_line: int | None,
        invoked_as: str,
        call_line: int,
        root_call_line: int,
    ) -> tuple[int, ...]:
        candidates: set[int] = set()
        if owner_line is None:
            candidates.update(
                definition_line
                for definition_line in uncertain_definitions.get((None, invoked_as), ())
                if definition_line < call_line
            )
            return tuple(sorted(candidates))

        lexical_scope: int | None = owner_line
        immediate = True
        while lexical_scope is not None:
            for definition_line in uncertain_definitions.get((lexical_scope, invoked_as), ()):
                if not immediate or definition_line < call_line:
                    candidates.add(definition_line)
            immediate = False
            lexical_scope = definition_parents.get(lexical_scope)
        candidates.update(
            definition_line
            for definition_line in uncertain_definitions.get((None, invoked_as), ())
            if definition_line < root_call_line
        )
        return tuple(sorted(candidates))

    def call_targets(
        call: tuple[int, str | None, str | None, bool],
        owner_line: int | None,
        root_call_line: int,
    ) -> tuple[tuple[int, bool], ...]:
        call_line, workflow_name, invoked_as, ambiguous = call
        name = workflow_name or invoked_as
        if name is None:
            return ()

        targets = [
            (definition_line, True)
            for definition_line in uncertain_targets(
                owner_line,
                name,
                call_line,
                root_call_line,
            )
        ]
        if workflow_name is not None:
            preceding = [
                definition_line
                for definition_line in top_level_definitions.get(workflow_name, ())
                if definition_line < root_call_line
            ]
            if preceding:
                targets.append((preceding[-1], ambiguous))
        return tuple(targets)

    context_status: dict[tuple[int, int], DestructiveStatus] = {}
    pending: deque[tuple[int, int]] = deque()

    def record_context(
        definition_line: int,
        root_call_line: int,
        candidate: DestructiveStatus,
    ) -> None:
        key = (definition_line, root_call_line)
        current = context_status.get(key, "none")
        merged = _merge_reachability(current, candidate)
        if merged != current:
            context_status[key] = merged
            pending.append(key)

    for edge_call in calls_by_owner.get(None, ()):
        for target, ambiguous in call_targets(edge_call, None, edge_call[0]):
            record_context(
                target,
                edge_call[0],
                "possible" if ambiguous else "proven",
            )

    while pending:
        definition_line, root_call_line = pending.popleft()
        parent_status = context_status[(definition_line, root_call_line)]
        for edge_call in calls_by_owner.get(definition_line, ()):
            for target, ambiguous in call_targets(
                edge_call,
                definition_line,
                root_call_line,
            ):
                candidate: DestructiveStatus = (
                    "possible" if ambiguous or parent_status == "possible" else "proven"
                )
                record_context(target, root_call_line, candidate)

    reachability: dict[int | None, DestructiveStatus] = {None: "proven"}
    for (definition_line, _root_call_line), status in context_status.items():
        reachability[definition_line] = _merge_reachability(
            reachability.get(definition_line, "none"),
            status,
        )
    return reachability


def _shared_workflow_reachability(
    analysis: WorkflowAnalysis,
    steps: tuple[PlanStep, ...],
) -> dict[int | None, DestructiveStatus]:
    """Resolve direct and callback workflow reachability from shared source models."""

    definitions = {definition.name: definition for definition in analysis.definitions}
    calls_by_owner: dict[str | None, list[tuple[str, bool]]] = defaultdict(list)
    for edge in analysis.call_graph:
        calls_by_owner[edge.caller].append((edge.callee, False))

    callback_invocations = {
        (step.line, step.invoked_as)
        for step in steps
        if step.dynamic_callback_effects and step.invoked_as is not None
    }

    def references(source: str) -> tuple[str, ...]:
        try:
            expression = ast.parse(source, mode="eval")
        except SyntaxError:
            return ()
        return _callable_references(expression)

    def argument_sources(call: AnalyzedWorkflowCall) -> dict[int, str]:
        return {argument.position: argument.source for argument in call.arguments}

    # A workflow value only becomes an indirect edge when a known callback
    # surface can invoke it.  In particular, passing a workflow to ``print`` or
    # any ordinary operation must not make an uncalled destructive definition
    # acknowledgement-worthy.  Propagate this property through workflow
    # parameters so ``outer(callback) -> inner(callback) -> callback()`` remains
    # conservatively reachable.
    invoked_parameters: dict[str, set[str]] = {name: set() for name in definitions}
    changed = True
    while changed:
        changed = False
        for call in analysis.calls:
            owner = call.enclosing_workflow
            if owner is None:
                continue
            owner_definition = definitions.get(owner)
            if owner_definition is None:
                continue
            owner_parameters = frozenset(owner_definition.parameter_names)

            candidates: set[str] = set()
            if call.binding == "parameter" and call.name in owner_parameters:
                candidates.add(call.name)
            if (call.line, call.name) in callback_invocations:
                for argument in call.arguments:
                    candidates.update(
                        reference
                        for reference in references(argument.source)
                        if reference in owner_parameters
                    )
            if call.binding == "workflow":
                target_parameters = invoked_parameters.get(call.name, set())
                sources = argument_sources(call)
                for binding in call.argument_bindings:
                    if binding.parameter not in target_parameters:
                        continue
                    source = sources.get(binding.argument_position)
                    if source is None:
                        continue
                    candidates.update(
                        reference
                        for reference in references(source)
                        if reference in owner_parameters
                    )

            before = len(invoked_parameters[owner])
            invoked_parameters[owner].update(candidates)
            changed = changed or len(invoked_parameters[owner]) != before

    for call in analysis.calls:
        owner = call.enclosing_workflow
        sources = argument_sources(call)
        reference_sources: list[str] = []
        if (call.line, call.name) in callback_invocations:
            reference_sources.extend(sources.values())
        elif call.binding == "workflow":
            target_parameters = invoked_parameters.get(call.name, set())
            for binding in call.argument_bindings:
                if binding.parameter in target_parameters:
                    source = sources.get(binding.argument_position)
                    if source is not None:
                        reference_sources.append(source)

        for source in reference_sources:
            for reference in references(source):
                if reference in definitions:
                    calls_by_owner[owner].append((reference, True))

    # The AST audit represents indirect callable shapes such as
    # ``[cleanup][0]()`` as ambiguous workflow steps.  They do not appear as
    # direct calls in the shared scanner, but must still make the referenced
    # workflow conservatively reachable for destructive acknowledgement.
    for step in steps:
        if (
            step.workflow in definitions
            and step.type == "ambiguous-call"
            and step.ambiguous_binding
        ):
            calls_by_owner[step.enclosing_workflow].append((step.workflow, True))

    status_by_name: dict[str, DestructiveStatus] = {}
    pending: deque[str] = deque()

    def record(name: str, status: DestructiveStatus) -> None:
        current = status_by_name.get(name, "none")
        merged = _merge_reachability(current, status)
        if merged != current:
            status_by_name[name] = merged
            pending.append(name)

    for call in analysis.calls:
        if (
            call.enclosing_workflow is None
            and call.binding == "workflow"
            and call.name in definitions
        ):
            record(call.name, "proven")
    for target, indirect in calls_by_owner.get(None, ()):
        record(target, "possible" if indirect else "proven")

    while pending:
        owner = pending.popleft()
        owner_status = status_by_name[owner]
        for target, indirect in calls_by_owner.get(owner, ()):
            candidate: DestructiveStatus = (
                "possible" if indirect or owner_status == "possible" else "proven"
            )
            record(target, candidate)

    reachability: dict[int | None, DestructiveStatus] = {None: "proven"}
    for name, status in status_by_name.items():
        reachability[definitions[name].line] = status
    return reachability


def _apply_destructive_reachability(
    source: str,
    steps: tuple[PlanStep, ...],
    analysis: WorkflowAnalysis | None = None,
) -> tuple[PlanStep, ...]:
    """Separate intrinsic destructive metadata from reachable execution status."""

    reachability = (
        _shared_workflow_reachability(analysis, steps)
        if analysis is not None
        else _workflow_reachability(source, steps)
    )
    scopes = _workflow_scopes(source)
    resolved: list[PlanStep] = []
    for step in steps:
        scope = scopes.get(step.line)
        scope_line = None if scope is None else scope.line
        scope_status = reachability.get(scope_line, "none")
        if not step.destructive or step.maturity == "simulated" or scope_status == "none":
            status: DestructiveStatus = "none"
        elif step.ambiguous_binding or scope_status == "possible":
            status = "possible"
        else:
            status = "proven"
        resolved.append(replace(step, destructive_status=status))
    return tuple(resolved)


def _append_source_call(
    *,
    steps: list[PlanStep],
    source_call: _SourceCall,
    line: int,
    enclosing_workflow: str | None,
    operation_occurrences: dict[tuple[int, str], list[InspectedOperation]],
    workflow_occurrences: dict[tuple[int, str], list[WorkflowCall]],
    report: InspectionReport,
) -> None:
    """Append the plan step corresponding to one inspected source occurrence."""

    key = (line, source_call.invoked_as)
    workflow_calls = workflow_occurrences.get(key, [])
    operation_calls = operation_occurrences.get(key, [])
    warnings = _line_warnings(report, line)
    next_index = len(steps) + 1

    if workflow_calls:
        workflow = workflow_calls.pop(0)
        if workflow.binding == "ambiguous":
            if operation_calls:
                operation = operation_calls.pop(0)
                steps.append(
                    _operation_step(
                        index=next_index,
                        line=line,
                        operation=operation,
                        arguments=source_call.arguments,
                        enclosing_workflow=enclosing_workflow,
                        warnings=warnings,
                        ambiguous=True,
                        workflow_candidate=workflow.name,
                    )
                )
            else:
                steps.append(
                    _ambiguous_workflow_step(
                        index=next_index,
                        line=line,
                        workflow=workflow,
                        arguments=source_call.arguments,
                        enclosing_workflow=enclosing_workflow,
                        warnings=warnings,
                    )
                )
            return
        steps.append(
            _workflow_step(
                index=next_index,
                line=line,
                workflow=workflow,
                arguments=source_call.arguments,
                enclosing_workflow=enclosing_workflow,
                warnings=warnings,
            )
        )
        return

    if operation_calls:
        operation = operation_calls.pop(0)
        steps.append(
            _operation_step(
                index=next_index,
                line=line,
                operation=operation,
                arguments=source_call.arguments,
                enclosing_workflow=enclosing_workflow,
                warnings=warnings,
            )
        )


def plan_source(
    source: str,
    file: str = "<memory>",
    *,
    context: WorkflowAnalysisContext | None = None,
) -> PlanReport:
    """Build a static execution plan without importing or invoking the runtime."""

    analysis_context = context or WorkflowAnalysisContext()
    try:
        analysis = analyze_workflows(source, context=analysis_context)
    except CompileError:
        analysis = None
    report = inspect_source(source, file=file, context=analysis_context)
    if report.compile_status == "error":
        return PlanReport(
            file=report.file,
            compile_status=report.compile_status,
            diagnostics=_diagnostics(report),
            steps=(),
            warnings=report.warnings,
            plan_complete=False,
            destructive_acknowledgement_required=False,
            execution_eligible=False,
        )

    operation_occurrences: dict[tuple[int, str], list[InspectedOperation]] = defaultdict(list)
    for operation in report.operations:
        operation_occurrences[(operation.line, operation.invoked_as)].append(operation)
    workflow_occurrences: dict[tuple[int, str], list[WorkflowCall]] = defaultdict(list)
    for workflow_call in report.workflow_calls:
        workflow_occurrences[(workflow_call.line, workflow_call.name)].append(workflow_call)

    scopes = {} if analysis is None else analysis.scopes
    definition_pattern = DECLARATIVE_PATTERNS["workflow"]
    steps: list[PlanStep] = []
    for line, raw_line in enumerate(source.splitlines(), start=1):
        text = strip_comment(raw_line.strip())
        if not text:
            continue
        enclosing_workflow = scopes.get(line)
        definition = definition_pattern.match(text)
        if definition:
            workflow_name = definition.group(1)
            steps.append(
                PlanStep(
                    index=len(steps) + 1,
                    line=line,
                    type="workflow-definition",
                    enclosing_workflow=enclosing_workflow,
                    operation=None,
                    workflow=workflow_name,
                    invoked_as=workflow_name,
                    capability="reusable-workflows",
                    maturity="stable",
                    side_effects=(),
                    destructive=False,
                    destructive_status="none",
                    dynamic_callback_effects=False,
                    ambiguous_binding=False,
                    arguments=(),
                    warnings=_line_warnings(report, line),
                )
            )
            continue

        declarative_operation = _declarative_operation(text)
        if declarative_operation is not None:
            _append_source_call(
                steps=steps,
                source_call=_SourceCall(
                    invoked_as=declarative_operation,
                    arguments=_declarative_arguments(text, declarative_operation),
                ),
                line=line,
                enclosing_workflow=enclosing_workflow,
                operation_occurrences=operation_occurrences,
                workflow_occurrences=workflow_occurrences,
                report=report,
            )
        for source_call in _direct_calls(text):
            _append_source_call(
                steps=steps,
                source_call=source_call,
                line=line,
                enclosing_workflow=enclosing_workflow,
                operation_occurrences=operation_occurrences,
                workflow_occurrences=workflow_occurrences,
                report=report,
            )

    audit_steps, audit_warnings, audit_incomplete = _audited_ast_steps(
        source,
        report,
        analysis_context,
    )
    merged_steps = _merge_plan_steps(tuple(steps), audit_steps)
    contracted_steps = tuple(
        _apply_extension_argument_contract(step, analysis_context) for step in merged_steps
    )
    all_steps = _apply_destructive_reachability(source, contracted_steps, analysis)
    all_warnings = tuple(sorted((*report.warnings, *audit_warnings)))
    plan_complete = (
        not report.ambiguous_bindings
        and not report.dynamic_side_effects
        and not audit_incomplete
        and all(
            operation.maturity not in {"unknown", "simulated"}
            and operation.effect_certainty == "complete"
            for operation in report.operations
        )
    )
    destructive_acknowledgement_required = any(
        step.destructive_status in {"proven", "possible"} for step in all_steps
    )
    return PlanReport(
        file=report.file,
        compile_status=report.compile_status,
        diagnostics=(),
        steps=all_steps,
        warnings=all_warnings,
        plan_complete=plan_complete,
        destructive_acknowledgement_required=destructive_acknowledgement_required,
        execution_eligible=not destructive_acknowledgement_required,
    )


def plan_file(
    path: str | Path,
    *,
    context: WorkflowAnalysisContext | None = None,
) -> PlanReport:
    """Read one Flow file and build its non-executing static plan."""

    file_path = Path(path)
    from .portability import read_flow_source  # noqa: PLC0415

    return plan_source(
        read_flow_source(file_path).text,
        file=file_path.as_posix(),
        context=context,
    )


def format_json(report: PlanReport) -> str:
    """Render byte-repeatable JSON with a single trailing newline."""

    return json.dumps(report.to_dict(), indent=2, sort_keys=True) + "\n"


def format_text(report: PlanReport) -> str:
    """Render a stable human-readable plan report with a trailing newline."""

    lines = [
        f"File: {report.file}",
        f"Plan schema: {report.schema_version}",
        f"Compile: {report.compile_status}",
        f"Plan complete: {'yes' if report.plan_complete else 'no'}",
        (
            "Destructive acknowledgement required: "
            f"{'yes' if report.destructive_acknowledgement_required else 'no'}"
        ),
        f"Execution eligible: {'yes' if report.execution_eligible else 'no'}",
        "Execution performed: no",
        "Operating-system sandbox: not provided",
    ]
    if report.diagnostics:
        lines.append("Diagnostics:")
        for diagnostic in report.diagnostics:
            lines.extend(
                [
                    f"  line {diagnostic.line}: {diagnostic.message}",
                    f"  source: {diagnostic.source}",
                ]
            )
            if diagnostic.suggestion:
                lines.append(f"  hint: {diagnostic.suggestion}")

    lines.append("Steps:")
    if not report.steps:
        lines.append("  none")
    for step in report.steps:
        identity = step.operation or step.workflow or step.invoked_as or "<unknown>"
        scope = f" workflow={step.enclosing_workflow}" if step.enclosing_workflow else ""
        metadata = ""
        if step.type != "workflow-definition":
            effects = ",".join(step.side_effects)
            if not effects:
                effects = "unknown" if step.capability == "unknown" else "none"
            dynamic = "yes" if step.dynamic_callback_effects else "no"
            ambiguous = "yes" if step.ambiguous_binding else "no"
            destructive = "yes" if step.destructive else "no"
            metadata = (
                f" capability={step.capability or 'none'}"
                f" maturity={step.maturity or 'none'}"
                f" side-effects={effects}"
                f" destructive={destructive}"
                f" destructive-status={step.destructive_status}"
                f" dynamic-callback-effects={dynamic}"
                f" ambiguous-binding={ambiguous}"
            )
        lines.append(f"  {step.index}. line {step.line}: {step.type} {identity}{scope}{metadata}")
        for argument in step.arguments:
            label = argument.name or f"arg{argument.position}"
            detail = argument.source if argument.source is not None else "<omitted>"
            lines.append(f"    {label}: {argument.certainty} ({detail})")
        for warning in step.warnings:
            lines.append(f"    warning: {warning}")

    lines.append("Warnings:")
    if report.warnings:
        lines.extend(f"  {warning}" for warning in report.warnings)
    else:
        lines.append("  none")
    return "\n".join(lines) + "\n"


__all__ = [
    "PLAN_SCHEMA_VERSION",
    "ArgumentCertainty",
    "DestructiveStatus",
    "PlanArgument",
    "PlanDiagnostic",
    "PlanReport",
    "PlanStep",
    "PlanStepType",
    "format_json",
    "format_text",
    "plan_file",
    "plan_source",
]
