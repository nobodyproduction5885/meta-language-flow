"""Shared, deterministic analysis for Flow reusable workflows.

This module models source structure only.  It does not execute Flow, import the
runtime, or load extension code.  Compiler, inspection, planning, execution
preflight, and the REPL consume the same analysis result.
"""

# The scanner is intentionally exhaustive: one finite pass owns all workflow
# grammar and binding branches for every consumer.
# ruff: noqa: PLR0912, PLR0913, PLR0915

from __future__ import annotations

import keyword
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Final, Literal

from .compiler import DECLARATIVE_PATTERNS, lex, strip_comment
from .operations import OPERATION_METADATA, SAFE_PYTHON_BUILTIN_NAMES

AnalysisMode = Literal["file", "repl-submission"]
CallBinding = Literal[
    "workflow",
    "runtime",
    "safe-builtin",
    "extension",
    "parameter",
    "unknown",
]

_IDENTIFIER_RE: Final = re.compile(r"[A-Za-z_][A-Za-z0-9_]*$")
_WORKFLOW_PREFIX_RE: Final = re.compile(r"^workflow\b")
LANGUAGE_RESERVED_NAMES: Final = frozenset(
    {
        "append",
        "copy",
        "delete",
        "elif",
        "else",
        "for",
        "http",
        "if",
        "in",
        "legacy",
        "let",
        "list",
        "make",
        "move",
        "print",
        "read",
        "return",
        "run",
        "to",
        "workflow",
        "write",
    }
)

_DECLARATIVE_CALLS: Final = {
    "append": "append",
    "copy": "cp",
    "delete": "rm",
    "http": "http",
    "list": "files",
    "mkdir": "mkdir",
    "print": "print",
    "read": "read",
    "run": "sh",
    "move": "mv",
    "write": "write",
}


@dataclass(frozen=True)
class WorkflowAnalysisContext:
    """Data-only names and operation metadata used during analysis."""

    runtime_names: frozenset[str] = field(
        default_factory=lambda: frozenset(OPERATION_METADATA)
    )
    safe_builtin_names: frozenset[str] = field(
        default_factory=lambda: SAFE_PYTHON_BUILTIN_NAMES
    )
    language_reserved_names: frozenset[str] = field(
        default_factory=lambda: LANGUAGE_RESERVED_NAMES
    )
    extension_namespaces: frozenset[str] = field(default_factory=frozenset)
    extension_operations: Mapping[str, object] = field(default_factory=dict)

    @classmethod
    def with_extensions(
        cls,
        operations: Mapping[str, object],
        *,
        namespaces: frozenset[str] | None = None,
    ) -> WorkflowAnalysisContext:
        """Build a context from validated public extension metadata.

        SDK v1 publishes namespace objects as the only top-level extension
        bindings.  ``operations`` consequently uses fully qualified names
        (for example ``sqlite.query``); local hook components are never
        treated as Flow symbols by the workflow analyzer.
        """

        derived_namespaces = frozenset(
            name.split(".", maxsplit=1)[0] for name in operations if "." in name
        )
        return cls(
            extension_namespaces=namespaces or derived_namespaces,
            extension_operations=dict(operations),
        )


@dataclass(frozen=True)
class WorkflowParameter:
    name: str
    position: int
    line: int

    def to_dict(self) -> dict[str, object]:
        return {"line": self.line, "name": self.name, "position": self.position}


@dataclass(frozen=True)
class WorkflowDefinition:
    name: str
    parameters: tuple[WorkflowParameter, ...]
    line: int
    indent: int
    order: int
    end_line: int
    has_explicit_return: bool
    implicit_none: bool

    @property
    def parameter_names(self) -> tuple[str, ...]:
        return tuple(parameter.name for parameter in self.parameters)

    def to_dict(self) -> dict[str, object]:
        return {
            "end_line": self.end_line,
            "has_explicit_return": self.has_explicit_return,
            "implicit_none": self.implicit_none,
            "indent": self.indent,
            "line": self.line,
            "name": self.name,
            "order": self.order,
            "parameters": [parameter.to_dict() for parameter in self.parameters],
        }


@dataclass(frozen=True)
class WorkflowArgument:
    name: str | None
    position: int
    source: str

    def to_dict(self) -> dict[str, object]:
        return {"name": self.name, "position": self.position, "source": self.source}


@dataclass(frozen=True)
class ArgumentBinding:
    argument_position: int
    argument_name: str | None
    parameter: str | None
    parameter_position: int | None
    source: str

    def to_dict(self) -> dict[str, object]:
        return {
            "argument_name": self.argument_name,
            "argument_position": self.argument_position,
            "parameter": self.parameter,
            "parameter_position": self.parameter_position,
            "source": self.source,
        }


@dataclass(frozen=True)
class WorkflowCall:
    name: str
    line: int
    enclosing_workflow: str | None
    binding: CallBinding
    arguments: tuple[WorkflowArgument, ...]
    argument_bindings: tuple[ArgumentBinding, ...]
    selected_definition_line: int | None

    def to_dict(self) -> dict[str, object]:
        return {
            "argument_bindings": [binding.to_dict() for binding in self.argument_bindings],
            "arguments": [argument.to_dict() for argument in self.arguments],
            "binding": self.binding,
            "enclosing_workflow": self.enclosing_workflow,
            "line": self.line,
            "name": self.name,
            "selected_definition_line": self.selected_definition_line,
        }


@dataclass(frozen=True)
class WorkflowGraphEdge:
    caller: str
    callee: str
    call_line: int

    def to_dict(self) -> dict[str, object]:
        return {"call_line": self.call_line, "callee": self.callee, "caller": self.caller}


@dataclass(frozen=True)
class WorkflowCycle:
    path: tuple[str, ...]
    definition_lines: tuple[int, ...]
    call_lines: tuple[int, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "call_lines": list(self.call_lines),
            "definition_lines": list(self.definition_lines),
            "path": list(self.path),
        }


@dataclass(frozen=True)
class WorkflowDiagnostic:
    code: str
    message: str
    line: int
    source: str
    suggestion: str

    def to_dict(self) -> dict[str, object]:
        return {
            "code": self.code,
            "line": self.line,
            "message": self.message,
            "source": self.source,
            "suggestion": self.suggestion,
        }


@dataclass(frozen=True)
class WorkflowAnalysis:
    definitions: tuple[WorkflowDefinition, ...]
    calls: tuple[WorkflowCall, ...]
    call_graph: tuple[WorkflowGraphEdge, ...]
    cycles: tuple[WorkflowCycle, ...]
    diagnostics: tuple[WorkflowDiagnostic, ...]
    scopes: Mapping[int, str]

    @property
    def valid(self) -> bool:
        return not self.diagnostics

    @property
    def workflow_names(self) -> frozenset[str]:
        return frozenset(definition.name for definition in self.definitions)

    def definition_for_call(self, call: WorkflowCall) -> WorkflowDefinition | None:
        return next(
            (
                definition
                for definition in self.definitions
                if definition.line == call.selected_definition_line
            ),
            None,
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "call_graph": [edge.to_dict() for edge in self.call_graph],
            "calls": [call.to_dict() for call in self.calls],
            "cycles": [cycle.to_dict() for cycle in self.cycles],
            "definitions": [definition.to_dict() for definition in self.definitions],
            "diagnostics": [diagnostic.to_dict() for diagnostic in self.diagnostics],
        }


@dataclass(frozen=True)
class _ScannedCall:
    name: str
    arguments: tuple[WorkflowArgument, ...]


@dataclass
class _DefinitionDraft:
    name: str
    parameters: tuple[WorkflowParameter, ...]
    line: int
    indent: int
    order: int
    end_line: int
    has_return: bool = False
    body_lines: int = 0


def _source_text(raw_lines: list[str], line: int) -> str:
    return raw_lines[line - 1].strip() if 0 < line <= len(raw_lines) else ""


def _diagnostic(
    diagnostics: list[WorkflowDiagnostic],
    raw_lines: list[str],
    *,
    code: str,
    message: str,
    line: int,
    suggestion: str,
) -> None:
    diagnostics.append(
        WorkflowDiagnostic(
            code=code,
            message=message,
            line=line,
            source=_source_text(raw_lines, line),
            suggestion=suggestion,
        )
    )


def _matching_parenthesis(text: str, opening: int) -> int | None:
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


def _argument_parts(text: str) -> tuple[str, ...]:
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
    return tuple(parts)


def _keyword_argument(part: str) -> tuple[str | None, str]:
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


def _scan_calls(text: str) -> tuple[_ScannedCall, ...]:
    calls: list[_ScannedCall] = []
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

        opening = cursor
        if (
            opening < len(text)
            and text[opening] == ")"
            and index > 0
            and text[index - 1] == "("
        ):
            opening += 1
            while opening < len(text) and text[opening].isspace():
                opening += 1
        if opening < len(text) and text[opening] == "(":
            closing = _matching_parenthesis(text, opening)
            if closing is not None:
                argument_text = text[opening + 1 : closing]
                arguments = tuple(
                    WorkflowArgument(name, position, value)
                    for position, part in enumerate(_argument_parts(argument_text))
                    for name, value in (_keyword_argument(part),)
                )
                calls.append(_ScannedCall(".".join(parts), arguments))
        index = max(index + 1, opening)
    return tuple(calls)


def _declarative_call(text: str) -> str | None:
    for pattern_name, call_name in _DECLARATIVE_CALLS.items():
        match = DECLARATIVE_PATTERNS[pattern_name].match(text)
        if not match:
            continue
        if pattern_name == "http":
            return f"http_{match.group(1)}"
        return call_name
    return None


def _validate_call_shape(
    call: _ScannedCall,
    line: int,
    diagnostics: list[WorkflowDiagnostic],
    raw_lines: list[str],
) -> None:
    named_seen: set[str] = set()
    saw_named = False
    for argument in call.arguments:
        if not argument.source:
            _diagnostic(
                diagnostics,
                raw_lines,
                code="empty-argument",
                message=f"Call {call.name!r} contains an empty argument",
                line=line,
                suggestion="Remove the extra comma or provide an argument value.",
            )
        if argument.name is None:
            if saw_named:
                _diagnostic(
                    diagnostics,
                    raw_lines,
                    code="positional-after-named",
                    message=(
                        f"Call {call.name!r} has a positional argument after a named argument"
                    ),
                    line=line,
                    suggestion="Place every positional argument before named arguments.",
                )
            continue
        saw_named = True
        if argument.name in named_seen:
            _diagnostic(
                diagnostics,
                raw_lines,
                code="repeated-named-argument",
                message=(
                    f"Call {call.name!r} repeats named argument {argument.name!r}"
                ),
                line=line,
                suggestion="Supply each named argument once.",
            )
        named_seen.add(argument.name)


def _bind_arguments(
    call: _ScannedCall,
    definition: WorkflowDefinition,
    line: int,
    diagnostics: list[WorkflowDiagnostic],
    raw_lines: list[str],
) -> tuple[ArgumentBinding, ...]:
    parameters = definition.parameters
    by_name = {parameter.name: parameter for parameter in parameters}
    positional = [argument for argument in call.arguments if argument.name is None]
    named = [argument for argument in call.arguments if argument.name is not None]
    bindings: list[ArgumentBinding] = []
    supplied: set[str] = set()
    positional_supplied: set[str] = set()

    if len(positional) > len(parameters):
        _diagnostic(
            diagnostics,
            raw_lines,
            code="too-many-positional-arguments",
            message=(
                f"Workflow {definition.name!r} accepts {len(parameters)} argument(s) "
                f"but received {len(positional)} positional argument(s)"
            ),
            line=line,
            suggestion=f"Match the declared parameters: {', '.join(definition.parameter_names)}.",
        )

    for index, argument in enumerate(positional):
        parameter = parameters[index] if index < len(parameters) else None
        if parameter is not None:
            supplied.add(parameter.name)
            positional_supplied.add(parameter.name)
        bindings.append(
            ArgumentBinding(
                argument_position=argument.position,
                argument_name=None,
                parameter=None if parameter is None else parameter.name,
                parameter_position=None if parameter is None else parameter.position,
                source=argument.source,
            )
        )

    for argument in named:
        assert argument.name is not None
        parameter = by_name.get(argument.name)
        if parameter is None:
            _diagnostic(
                diagnostics,
                raw_lines,
                code="unknown-named-argument",
                message=(
                    f"Workflow {definition.name!r} has no parameter {argument.name!r}"
                ),
                line=line,
                suggestion=f"Use one of: {', '.join(definition.parameter_names)}.",
            )
        elif parameter.name in positional_supplied:
            _diagnostic(
                diagnostics,
                raw_lines,
                code="duplicate-argument-value",
                message=(
                    f"Workflow {definition.name!r} receives multiple values for "
                    f"parameter {parameter.name!r}"
                ),
                line=line,
                suggestion="Remove either the positional or named value.",
            )
        elif parameter.name not in supplied:
            supplied.add(parameter.name)
        bindings.append(
            ArgumentBinding(
                argument_position=argument.position,
                argument_name=argument.name,
                parameter=None if parameter is None else parameter.name,
                parameter_position=None if parameter is None else parameter.position,
                source=argument.source,
            )
        )

    missing = [parameter.name for parameter in parameters if parameter.name not in supplied]
    if missing:
        _diagnostic(
            diagnostics,
            raw_lines,
            code="missing-required-argument",
            message=(
                f"Workflow {definition.name!r} is missing required argument(s): "
                + ", ".join(missing)
            ),
            line=line,
            suggestion="Supply every declared workflow parameter.",
        )
    return tuple(bindings)


def _canonical_cycle(path: tuple[str, ...], order: Mapping[str, int]) -> tuple[str, ...]:
    body = path[:-1]
    if not body:
        return path
    start = min(range(len(body)), key=lambda index: order.get(body[index], 10**9))
    rotated = body[start:] + body[:start]
    return (*rotated, rotated[0])


def _find_cycles(
    definitions: tuple[WorkflowDefinition, ...],
    edges: tuple[WorkflowGraphEdge, ...],
) -> tuple[WorkflowCycle, ...]:
    order = {definition.name: definition.order for definition in definitions}
    definition_lines = {definition.name: definition.line for definition in definitions}
    adjacency: dict[str, list[WorkflowGraphEdge]] = {
        definition.name: [] for definition in definitions
    }
    for edge in edges:
        adjacency.setdefault(edge.caller, []).append(edge)
    for outgoing in adjacency.values():
        outgoing.sort(key=lambda edge: (order.get(edge.callee, 10**9), edge.call_line))

    colors: dict[str, int] = {name: 0 for name in adjacency}
    found: dict[tuple[str, ...], WorkflowCycle] = {}
    for start in sorted(adjacency, key=lambda name: order.get(name, 10**9)):
        if colors[start] != 0:
            continue
        node_path: list[str] = [start]
        edge_path: list[int] = []
        positions = {start: 0}
        colors[start] = 1
        stack: list[tuple[str, int]] = [(start, 0)]
        while stack:
            node, edge_index = stack[-1]
            outgoing = adjacency.get(node, [])
            if edge_index >= len(outgoing):
                colors[node] = 2
                positions.pop(node, None)
                stack.pop()
                node_path.pop()
                if edge_path:
                    edge_path.pop()
                continue
            stack[-1] = (node, edge_index + 1)
            edge = outgoing[edge_index]
            target = edge.callee
            if colors.get(target, 0) == 0:
                colors[target] = 1
                positions[target] = len(node_path)
                node_path.append(target)
                edge_path.append(edge.call_line)
                stack.append((target, 0))
                continue
            if colors.get(target) != 1:
                continue
            cycle_start = positions[target]
            raw_path = tuple((*node_path[cycle_start:], target))
            raw_calls = tuple((*edge_path[cycle_start:], edge.call_line))
            canonical = _canonical_cycle(raw_path, order)
            shift = raw_path[:-1].index(canonical[0])
            canonical_calls = raw_calls[shift:] + raw_calls[:shift]
            found.setdefault(
                canonical,
                WorkflowCycle(
                    path=canonical,
                    definition_lines=tuple(definition_lines[name] for name in canonical[:-1]),
                    call_lines=canonical_calls,
                ),
            )
    return tuple(found[path] for path in sorted(found, key=lambda item: order[item[0]]))


def analyze_workflows(
    source: str,
    *,
    context: WorkflowAnalysisContext | None = None,
    mode: AnalysisMode = "file",
    established_definitions: Mapping[str, WorkflowDefinition] | None = None,
) -> WorkflowAnalysis:
    """Return one complete static workflow analysis for ``source``."""

    analysis_context = context or WorkflowAnalysisContext()
    established = dict(established_definitions or {})
    raw_lines = source.splitlines()
    logical_lines = lex(source)
    diagnostics: list[WorkflowDiagnostic] = []
    mutable_definitions: list[_DefinitionDraft] = []
    definition_lines_seen: dict[str, int] = {}

    unsupported_prefixes = (
        (
            re.compile(r"^@"),
            "unsupported-workflow-decorator",
            "Decorators are not part of the Flow workflow grammar",
            "Remove the decorator and call a workflow explicitly.",
        ),
        (
            re.compile(r"^(?:import\b|from\s+\S+\s+import\b)"),
            "unsupported-workflow-import",
            "Imports and package loading are not part of the Flow workflow grammar",
            "Expose optional behavior through an explicitly selected extension namespace.",
        ),
        (
            re.compile(r"^package\b"),
            "unsupported-workflow-package",
            "Package declarations are not part of the Flow workflow grammar",
            "Keep workflows file-local or use an explicitly selected extension.",
        ),
        (
            re.compile(r"^class\b"),
            "unsupported-workflow-class",
            "Class definitions are not part of the Flow workflow grammar",
            "Use a top-level workflow definition instead.",
        ),
        (
            re.compile(r"^(?:async\s+)?def\b"),
            "unsupported-workflow-function-definition",
            "Python function definitions are not part of the Flow workflow grammar",
            "Use a top-level 'workflow name(parameter, ...):' definition instead.",
        ),
    )
    for line in logical_lines:
        text = strip_comment(line.text)
        for pattern, code, message, suggestion in unsupported_prefixes:
            if pattern.match(text):
                _diagnostic(
                    diagnostics,
                    raw_lines,
                    code=code,
                    message=message,
                    line=line.no,
                    suggestion=suggestion,
                )
                break

    for line in logical_lines:
        text = strip_comment(line.text)
        if not _WORKFLOW_PREFIX_RE.match(text):
            continue
        match = DECLARATIVE_PATTERNS["workflow"].match(text)
        if match is None:
            _diagnostic(
                diagnostics,
                raw_lines,
                code="invalid-workflow-header",
                message="Workflow header does not match 'workflow name(parameter, ...):'",
                line=line.no,
                suggestion="Remove defaults, types, decorators, and variadic parameters.",
            )
            continue
        name, raw_parameters = match.groups()
        parameters_raw = (
            tuple(part.strip() for part in raw_parameters.split(","))
            if raw_parameters.strip()
            else ()
        )
        parameters: list[WorkflowParameter] = []
        parameter_names: set[str] = set()
        for position, parameter_name in enumerate(parameters_raw):
            if not _IDENTIFIER_RE.fullmatch(parameter_name) or keyword.iskeyword(parameter_name):
                _diagnostic(
                    diagnostics,
                    raw_lines,
                    code="invalid-workflow-parameter",
                    message=f"Invalid workflow parameter {parameter_name!r}",
                    line=line.no,
                    suggestion="Use a unique identifier without defaults or annotations.",
                )
                continue
            if parameter_name in parameter_names:
                _diagnostic(
                    diagnostics,
                    raw_lines,
                    code="duplicate-workflow-parameter",
                    message=f"Workflow {name!r} repeats parameter {parameter_name!r}",
                    line=line.no,
                    suggestion="Declare each parameter once.",
                )
            parameter_names.add(parameter_name)
            parameters.append(WorkflowParameter(parameter_name, position, line.no))

        if line.indent != 0:
            _diagnostic(
                diagnostics,
                raw_lines,
                code="nested-workflow-definition",
                message=f"Workflow {name!r} must be defined at top level",
                line=line.no,
                suggestion="Move the workflow definition to column one.",
            )
        if name in definition_lines_seen:
            _diagnostic(
                diagnostics,
                raw_lines,
                code="duplicate-workflow-definition",
                message=(
                    f"Workflow {name!r} duplicates the definition at line "
                    f"{definition_lines_seen[name]}"
                ),
                line=line.no,
                suggestion="Keep one definition per file or REPL submission.",
            )
        else:
            definition_lines_seen[name] = line.no

        reserved_groups = (
            (analysis_context.runtime_names, "Flow runtime operation"),
            (analysis_context.safe_builtin_names, "safe Python builtin"),
            (analysis_context.language_reserved_names, "Flow language word"),
            (analysis_context.extension_namespaces, "extension namespace"),
        )
        for names, label in reserved_groups:
            if name in names:
                _diagnostic(
                    diagnostics,
                    raw_lines,
                    code="reserved-workflow-name",
                    message=f"Workflow name {name!r} collides with a {label}",
                    line=line.no,
                    suggestion="Choose a workflow-specific name.",
                )
                break
        if keyword.iskeyword(name):
            _diagnostic(
                diagnostics,
                raw_lines,
                code="reserved-workflow-name",
                message=f"Workflow name {name!r} is reserved by Python",
                line=line.no,
                suggestion="Choose a non-keyword workflow name.",
            )
        mutable_definitions.append(
            _DefinitionDraft(
                name=name,
                parameters=tuple(parameters),
                line=line.no,
                indent=line.indent,
                order=len(mutable_definitions),
                end_line=line.no,
            )
        )

    top_level_names = {
        item.name for item in mutable_definitions if item.indent == 0
    }
    callable_names = (
        analysis_context.runtime_names
        | analysis_context.safe_builtin_names
        | analysis_context.language_reserved_names
        | analysis_context.extension_namespaces
        | frozenset(top_level_names)
        | frozenset(established)
        | frozenset({"legacy"})
    )
    for item in mutable_definitions:
        for parameter in item.parameters:
            if parameter.name in callable_names:
                _diagnostic(
                    diagnostics,
                    raw_lines,
                    code="callable-shadowing-parameter",
                    message=(
                        f"Parameter {parameter.name!r} in workflow {item.name!r} "
                        "shadows a callable name"
                    ),
                    line=item.line,
                    suggestion="Rename the parameter so callable binding remains explicit.",
                )

    definition_by_line = {item.line: item for item in mutable_definitions}
    active_definition: _DefinitionDraft | None = None
    scopes: dict[int, str] = {}
    physical_lines: list[tuple[int, int, str]] = []
    for line_no, raw_line in enumerate(raw_lines, start=1):
        expanded = raw_line.replace("\t", "    ")
        text = expanded.strip()
        if not strip_comment(text):
            continue
        indent = len(expanded) - len(expanded.lstrip(" "))
        physical_lines.append((line_no, indent, text))
        if line_no in definition_by_line:
            candidate = definition_by_line[line_no]
            if indent == 0:
                active_definition = candidate
            elif active_definition is not None:
                scopes[line_no] = active_definition.name
            continue
        if active_definition is not None and indent > active_definition.indent:
            scopes[line_no] = active_definition.name
            active_definition.end_line = line_no
            active_definition.body_lines += 1
            if DECLARATIVE_PATTERNS["return"].match(strip_comment(text)):
                active_definition.has_return = True
            continue
        active_definition = None
        if DECLARATIVE_PATTERNS["return"].match(strip_comment(text)):
            _diagnostic(
                diagnostics,
                raw_lines,
                code="return-outside-workflow",
                message="return is only valid inside a workflow",
                line=line_no,
                suggestion="Move return into a top-level workflow body.",
            )

    definitions = tuple(
        WorkflowDefinition(
            name=item.name,
            parameters=item.parameters,
            line=item.line,
            indent=item.indent,
            order=item.order,
            end_line=item.end_line,
            has_explicit_return=item.has_return,
            implicit_none=not item.has_return,
        )
        for item in mutable_definitions
    )
    for item in mutable_definitions:
        if item.indent == 0 and item.body_lines == 0:
            _diagnostic(
                diagnostics,
                raw_lines,
                code="empty-workflow-body",
                message=f"Workflow {item.name!r} has an empty body",
                line=item.line,
                suggestion="Add at least one statement; falling through then returns None.",
            )

    definitions_by_name: dict[str, list[WorkflowDefinition]] = {}
    for definition in definitions:
        if definition.indent == 0:
            definitions_by_name.setdefault(definition.name, []).append(definition)

    calls: list[WorkflowCall] = []
    for line_no, _indent, physical_text in physical_lines:
        text = strip_comment(physical_text)
        if not text or _WORKFLOW_PREFIX_RE.match(text):
            continue
        enclosing_name = scopes.get(line_no)
        enclosing_definition = next(
            (definition for definition in definitions if definition.name == enclosing_name),
            None,
        )
        scanned_calls = list(_scan_calls(text))
        declarative = _declarative_call(text)
        if declarative is not None:
            scanned_calls.insert(0, _ScannedCall(declarative, ()))
        for scanned in scanned_calls:
            _validate_call_shape(scanned, line_no, diagnostics, raw_lines)
            selected: WorkflowDefinition | None = None
            binding: CallBinding
            if "." in scanned.name:
                if scanned.name.startswith("legacy.") and (
                    scanned.name.removeprefix("legacy.") in analysis_context.runtime_names
                ):
                    binding = "runtime"
                elif scanned.name in analysis_context.extension_operations:
                    binding = "extension"
                else:
                    binding = "unknown"
            elif enclosing_definition is not None and (
                scanned.name in enclosing_definition.parameter_names
            ):
                binding = "parameter"
            elif scanned.name in analysis_context.extension_namespaces:
                binding = "unknown"
                _diagnostic(
                    diagnostics,
                    raw_lines,
                    code="invalid-reserved-call",
                    message=(
                        f"Extension namespace {scanned.name!r} is not directly callable"
                    ),
                    line=line_no,
                    suggestion=f"Call a registered hook such as {scanned.name}.hook(...).",
                )
            elif scanned.name in analysis_context.safe_builtin_names:
                binding = "safe-builtin"
            elif scanned.name in analysis_context.runtime_names or scanned.name == "legacy":
                binding = "runtime"
            elif scanned.name in definitions_by_name:
                selected = definitions_by_name[scanned.name][0]
                binding = "workflow"
                if enclosing_definition is None and selected.line >= line_no:
                    if mode == "repl-submission" and scanned.name in established:
                        # A REPL namespace already has this workflow before the
                        # submission starts.  A current redefinition has not
                        # executed yet, so an earlier top-level call binds to the
                        # established definition rather than being rejected as a
                        # forward call to the later replacement.
                        selected = established[scanned.name]
                    else:
                        _diagnostic(
                            diagnostics,
                            raw_lines,
                            code="workflow-call-before-definition",
                            message=(
                                f"Top-level call to workflow {scanned.name!r} occurs before "
                                f"its definition at line {selected.line}"
                            ),
                            line=line_no,
                            suggestion="Move the call below the workflow definition.",
                        )
            elif mode == "repl-submission" and scanned.name in established:
                selected = established[scanned.name]
                binding = "workflow"
            else:
                binding = "unknown"
                _diagnostic(
                    diagnostics,
                    raw_lines,
                    code="undefined-workflow",
                    message=f"Call {scanned.name!r} does not name a defined workflow or operation",
                    line=line_no,
                    suggestion="Define the workflow or use a registered Flow operation.",
                )
            argument_bindings = (
                _bind_arguments(scanned, selected, line_no, diagnostics, raw_lines)
                if binding == "workflow" and selected is not None
                else ()
            )
            calls.append(
                WorkflowCall(
                    name=scanned.name,
                    line=line_no,
                    enclosing_workflow=enclosing_name,
                    binding=binding,
                    arguments=scanned.arguments,
                    argument_bindings=argument_bindings,
                    selected_definition_line=None if selected is None else selected.line,
                )
            )

    graph = tuple(
        WorkflowGraphEdge(call.enclosing_workflow, call.name, call.line)
        for call in calls
        if call.binding == "workflow" and call.enclosing_workflow is not None
    )
    cycles = _find_cycles(definitions, graph)
    for cycle in cycles:
        definitions_label = ", ".join(
            f"{name}=line {line}"
            for name, line in zip(cycle.path[:-1], cycle.definition_lines, strict=True)
        )
        edges_label = ", ".join(
            f"{caller}->{callee}=line {line}"
            for caller, callee, line in zip(
                cycle.path[:-1], cycle.path[1:], cycle.call_lines, strict=True
            )
        )
        _diagnostic(
            diagnostics,
            raw_lines,
            code="recursive-workflow-cycle",
            message=(
                f"Recursive workflow cycle: {' -> '.join(cycle.path)}; "
                f"definitions: {definitions_label}; calls: {edges_label}"
            ),
            line=cycle.call_lines[0],
            suggestion="Remove the recursive call edge; Flow workflows are non-recursive.",
        )

    graph_by_caller: dict[str, list[WorkflowGraphEdge]] = {}
    for edge in graph:
        graph_by_caller.setdefault(edge.caller, []).append(edge)
    definition_line_by_name = {definition.name: definition.line for definition in definitions}
    for root_call in calls:
        if root_call.binding != "workflow" or root_call.enclosing_workflow is not None:
            continue
        pending: list[tuple[str, tuple[str, ...]]] = [(root_call.name, (root_call.name,))]
        visited: set[str] = set()
        while pending:
            current, path = pending.pop()
            if current in visited:
                continue
            visited.add(current)
            for edge in reversed(graph_by_caller.get(current, [])):
                target_line = definition_line_by_name.get(edge.callee, 0)
                next_path = (*path, edge.callee)
                if target_line >= root_call.line:
                    _diagnostic(
                        diagnostics,
                        raw_lines,
                        code="transitive-workflow-before-definition",
                        message=(
                            f"Top-level call {' -> '.join(next_path)} reaches workflow "
                            f"{edge.callee!r} before its definition at line {target_line}"
                        ),
                        line=root_call.line,
                        suggestion="Move the top-level call below every reachable definition.",
                    )
                pending.append((edge.callee, next_path))

    ordered_diagnostics = tuple(
        sorted(diagnostics, key=lambda item: (item.line, item.code, item.message))
    )
    return WorkflowAnalysis(
        definitions=definitions,
        calls=tuple(calls),
        call_graph=tuple(
            sorted(graph, key=lambda edge: (edge.call_line, edge.caller, edge.callee))
        ),
        cycles=cycles,
        diagnostics=ordered_diagnostics,
        scopes=dict(sorted(scopes.items())),
    )


__all__ = [
    "LANGUAGE_RESERVED_NAMES",
    "AnalysisMode",
    "ArgumentBinding",
    "CallBinding",
    "WorkflowAnalysis",
    "WorkflowAnalysisContext",
    "WorkflowArgument",
    "WorkflowCall",
    "WorkflowCycle",
    "WorkflowDefinition",
    "WorkflowDiagnostic",
    "WorkflowGraphEdge",
    "WorkflowParameter",
    "analyze_workflows",
]
