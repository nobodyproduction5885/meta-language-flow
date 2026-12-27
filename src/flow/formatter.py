"""Conservative lossless Flow formatting built on shared static authorities."""

from __future__ import annotations

import ast
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final

from .compiler import CompileError, compile_flow
from .inspection import inspect_source
from .planning import plan_source
from .workflows import (
    WorkflowAnalysis,
    WorkflowAnalysisContext,
    analyze_workflows,
)

FORMATTER_CONTRACT_VERSION = "1.0"

_OPENING: Final = frozenset("([{")
_CLOSING: Final = frozenset(")]}")
_MATCHING: Final = {")": "(", "]": "[", "}": "{"}
_CONTROL_WORDS: Final = frozenset(
    {"and", "elif", "for", "if", "in", "not", "or", "return", "while"}
)
_STRING_PREFIXES: Final = frozenset({"b", "br", "f", "fr", "r", "rb", "rf", "u"})
_MULTI_OPERATORS: Final = (
    "**=",
    "//=",
    "<<=",
    ">>=",
    "->",
    "==",
    "!=",
    "<=",
    ">=",
    ":=",
    "+=",
    "-=",
    "*=",
    "/=",
    "%=",
    "&=",
    "|=",
    "^=",
    "**",
    "//",
    "<<",
    ">>",
)
_OPERATORS: Final = frozenset("=|+-*/%@&^~<>")
_NUMBER_RE: Final = re.compile(
    r"(?:"
    r"0[xX][0-9a-fA-F_]+|"
    r"0[bB][01_]+|"
    r"0[oO][0-7_]+|"
    r"(?:(?:\d[\d_]*(?:\.\d[\d_]*)?)|(?:\.\d[\d_]+))"
    r"(?:[eE][+-]?\d[\d_]*)?[jJ]?"
    r")"
)


class FormatError(ValueError):
    """A bounded reason why source cannot be formatted safely."""


@dataclass(frozen=True)
class PhysicalLine:
    """One exactly recoverable physical source line."""

    number: int
    text: str
    indentation: str
    code: str
    comment: str
    newline: str = ""


@dataclass(frozen=True)
class _Token:
    kind: str
    text: str


@dataclass(frozen=True)
class _SemanticFingerprint:
    compiled_ast: str
    workflow: tuple[object, ...]
    inspection: tuple[object, ...]
    plan: tuple[object, ...]


def _quoted_end(text: str, start: int) -> int | None:
    quote = text[start]
    backslashes = 0
    for index in range(start + 1, len(text)):
        char = text[index]
        if char == "\\":
            backslashes += 1
            continue
        if char == quote and backslashes % 2 == 0:
            return index + 1
        backslashes = 0
    return None


def _split_comment(text: str) -> tuple[str, str]:
    """Split at a real line comment, accounting for escaped quote parity."""

    index = 0
    while index < len(text):
        char = text[index]
        if char in {"'", '"'}:
            end = _quoted_end(text, index)
            if end is None:
                return text, ""
            index = end
            continue
        if char == "#":
            return text[:index], text[index:]
        index += 1
    return text, ""


def _line_parts(number: int, text: str, newline: str) -> PhysicalLine:
    indentation = text[: len(text) - len(text.lstrip(" \t"))]
    body = text[len(indentation) :]
    code, comment = _split_comment(body)
    return PhysicalLine(
        number=number,
        text=text,
        indentation=indentation,
        code=code,
        comment=comment,
        newline=newline,
    )


def physical_lines(source: str) -> tuple[PhysicalLine, ...]:
    """Split source without losing text or LF, CRLF, CR, and final-newline state."""

    if not isinstance(source, str):
        raise TypeError("source must be text")
    result: list[PhysicalLine] = []
    start = 0
    index = 0
    number = 1
    while index < len(source):
        char = source[index]
        if char not in {"\r", "\n"}:
            index += 1
            continue
        if char == "\r" and index + 1 < len(source) and source[index + 1] == "\n":
            newline = "\r\n"
            end = index + 2
        else:
            newline = char
            end = index + 1
        result.append(_line_parts(number, source[start:index], newline))
        number += 1
        start = end
        index = end
    if start < len(source) or not result:
        result.append(_line_parts(number, source[start:], ""))
    return tuple(result)


def _lex_code(code: str) -> tuple[_Token, ...]:
    tokens: list[_Token] = []
    index = 0
    while index < len(code):
        char = code[index]
        if char.isspace():
            index += 1
            continue
        if char in {"'", '"'}:
            if code.startswith(char * 3, index):
                raise FormatError("unsafe-tokenization")
            end = _quoted_end(code, index)
            if end is None:
                raise FormatError("unsafe-tokenization")
            tokens.append(_Token("string", code[index:end]))
            index = end
            continue
        if char.isalpha() or char == "_":
            end = index + 1
            while end < len(code) and (code[end].isalnum() or code[end] == "_"):
                end += 1
            tokens.append(_Token("word", code[index:end]))
            index = end
            continue
        number = _NUMBER_RE.match(code, index)
        if number is not None:
            tokens.append(_Token("number", number.group()))
            index = number.end()
            continue
        operator = next(
            (candidate for candidate in _MULTI_OPERATORS if code.startswith(candidate, index)),
            None,
        )
        if operator is not None:
            tokens.append(_Token("operator", operator))
            index += len(operator)
            continue
        if char in _OPERATORS:
            tokens.append(_Token("operator", char))
        elif char in "()[]{},:;.":
            tokens.append(_Token("punctuation", char))
        else:
            tokens.append(_Token("other", char))
        index += 1
    return tuple(tokens)


def _contexts(tokens: tuple[_Token, ...]) -> tuple[tuple[str, ...], ...]:
    stack: list[str] = []
    result: list[tuple[str, ...]] = []
    for token in tokens:
        result.append(tuple(stack))
        if token.text in _OPENING:
            stack.append(token.text)
        elif token.text in _CLOSING and stack and stack[-1] == _MATCHING[token.text]:
            stack.pop()
    return tuple(result)


def _operator_role(  # noqa: PLR0911 - lexical roles are intentionally explicit
    tokens: tuple[_Token, ...],
    index: int,
    contexts: tuple[tuple[str, ...], ...],
) -> str | None:
    token = tokens[index]
    if token.kind != "operator":
        return None
    if token.text == ".":
        return "tight"
    if token.text == "=" and contexts[index]:
        return "tight"
    if token.text == "|" and index == 0:
        return "leading"
    if token.text not in {"+", "-", "~", "*", "**"}:
        return "binary"
    if index == 0:
        return "unary"
    previous = tokens[index - 1]
    if (
        previous.text in _OPENING
        or previous.text in {",", ":", ";"}
        or previous.kind == "operator"
        or (previous.kind == "word" and previous.text in _CONTROL_WORDS)
    ):
        return "unary"
    return "binary"


def _space_before(  # noqa: PLR0911, PLR0912 - canonical boundaries are explicit
    tokens: tuple[_Token, ...],
    index: int,
    contexts: tuple[tuple[str, ...], ...],
) -> bool:
    if index == 0:
        return False
    token = tokens[index]
    previous = tokens[index - 1]

    if token.text in _CLOSING or token.text in {",", ":", ";", "."}:
        return False
    current_role = _operator_role(tokens, index, contexts)
    previous_role = _operator_role(tokens, index - 1, contexts)
    if current_role == "tight":
        return False
    if current_role == "binary":
        return True
    if current_role == "leading":
        return False
    if current_role == "unary":
        if previous_role == "binary":
            return True
        if previous_role == "tight":
            return False
        return (
            previous.text in {",", ";"}
            or previous.kind in {"number", "string", "word"}
            or previous.text in _CLOSING
        )
    if previous_role in {"tight", "unary"}:
        return False
    if previous_role in {"binary", "leading"}:
        return True

    if previous.text in _OPENING or previous.text == ".":
        return False
    if previous.text in {",", ";"}:
        return True
    if previous.text == ":":
        previous_context = contexts[index - 1]
        return not previous_context or previous_context[-1] != "["

    if token.text in _OPENING:
        if previous.text in _CLOSING:
            return token.text == "{"
        if previous.kind in {"number", "string", "word"}:
            if previous.kind == "word" and previous.text in _CONTROL_WORDS:
                return True
            return token.text == "{"
        return False

    if (
        previous.kind == "word"
        and previous.text.casefold() in _STRING_PREFIXES
        and token.kind == "string"
    ):
        return False
    return True


def _format_code(code: str) -> str:
    tokens = _lex_code(code)
    contexts = _contexts(tokens)
    output: list[str] = []
    for index, token in enumerate(tokens):
        if _space_before(tokens, index, contexts):
            output.append(" ")
        output.append(token.text)
    return "".join(output)


def _indent_width(indentation: str) -> int:
    width = len(indentation.replace("\t", "    "))
    if width % 2:
        raise FormatError("unsafe-indentation")
    return width


def _render_source(source: str) -> str:
    output: list[str] = []
    logical_indent: int | None = None
    for line in physical_lines(source):
        if not line.code.strip() and not line.comment:
            output.append("")
            continue

        indent = _indent_width(line.indentation)
        code = line.code.strip()
        comment = line.comment
        if code:
            rendered_code = _format_code(code)
            tokens = _lex_code(code)
            if tokens and tokens[0].text == "|":
                if logical_indent is None:
                    raise FormatError("unsafe-pipeline-continuation")
                indent = logical_indent + 2
            else:
                logical_indent = indent
            rendered = " " * indent + rendered_code
            if comment:
                rendered += "  " + comment
        else:
            rendered = " " * indent + comment
        output.append(rendered)

    while output and not output[-1]:
        output.pop()
    return "\n".join(output) + "\n"


def _source_key(source: str | None) -> object:
    if source is None:
        return None
    return tuple(token.text for token in _lex_code(source))


def _freeze(value: object) -> object:
    if isinstance(value, Mapping):
        return tuple(sorted((str(key), _freeze(item)) for key, item in value.items()))
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(item) for item in value)
    if isinstance(value, (set, frozenset)):
        return tuple(sorted((_freeze(item) for item in value), key=repr))
    return value


def _workflow_key(analysis: WorkflowAnalysis) -> tuple[object, ...]:
    definitions = tuple(
        (
            definition.name,
            tuple(
                (parameter.name, parameter.position, parameter.line)
                for parameter in definition.parameters
            ),
            definition.line,
            definition.indent,
            definition.order,
            definition.end_line,
            definition.has_explicit_return,
            definition.implicit_none,
        )
        for definition in analysis.definitions
    )
    calls = tuple(
        (
            call.name,
            call.line,
            call.enclosing_workflow,
            call.binding,
            tuple(
                (argument.name, argument.position, _source_key(argument.source))
                for argument in call.arguments
            ),
            tuple(
                (
                    binding.argument_position,
                    binding.argument_name,
                    binding.parameter,
                    binding.parameter_position,
                    _source_key(binding.source),
                )
                for binding in call.argument_bindings
            ),
            call.selected_definition_line,
        )
        for call in analysis.calls
    )
    graph = tuple((edge.caller, edge.callee, edge.call_line) for edge in analysis.call_graph)
    cycles = tuple(
        (cycle.path, cycle.definition_lines, cycle.call_lines) for cycle in analysis.cycles
    )
    scopes = tuple(sorted(analysis.scopes.items()))
    return definitions, calls, graph, cycles, scopes


def _semantic_fingerprint(
    source: str,
    context: WorkflowAnalysisContext,
    *,
    failure: str,
) -> _SemanticFingerprint:
    try:
        analysis = analyze_workflows(source, context=context)
        if analysis.diagnostics:
            raise FormatError(failure)
        compiled = compile_flow(source, analysis=analysis, context=context)
        compiled_ast = ast.dump(ast.parse(compiled, mode="exec"), include_attributes=False)
        inspection = inspect_source(source, file="<formatter>", context=context)
        if inspection.compile_status != "ok":
            raise FormatError(failure)
        plan = plan_source(source, file="<formatter>", context=context)
        if plan.compile_status != "ok":
            raise FormatError(failure)
    except FormatError:
        raise
    except (CompileError, MemoryError, RecursionError, SyntaxError, TypeError, ValueError) as exc:
        raise FormatError(failure) from exc

    inspection_key: tuple[object, ...] = (
        tuple(
            (
                operation.name,
                operation.invoked_as,
                operation.capability,
                operation.maturity,
                operation.side_effects,
                operation.destructive,
                operation.optional_dependency,
                operation.executes_callable,
                operation.effect_certainty,
                operation.line,
                analysis.scopes.get(operation.line),
            )
            for operation in inspection.operations
        ),
        inspection.side_effects,
        inspection.dynamic_side_effects,
        inspection.ambiguous_bindings,
    )
    plan_key: tuple[object, ...] = (
        tuple(
            (
                step.index,
                step.line,
                step.type,
                step.enclosing_workflow,
                step.operation,
                step.workflow,
                step.invoked_as,
                step.capability,
                step.maturity,
                step.side_effects,
                step.destructive,
                step.destructive_status,
                step.dynamic_callback_effects,
                step.ambiguous_binding,
                tuple(
                    (
                        argument.name,
                        argument.position,
                        argument.certainty,
                        _source_key(argument.source),
                        _freeze(argument.value),
                    )
                    for argument in step.arguments
                ),
            )
            for step in plan.steps
        ),
        plan.plan_complete,
        plan.destructive_acknowledgement_required,
        plan.execution_eligible,
    )
    return _SemanticFingerprint(
        compiled_ast=compiled_ast,
        workflow=_workflow_key(analysis),
        inspection=inspection_key,
        plan=plan_key,
    )


def _preservation_fingerprint(source: str) -> tuple[object, ...]:
    records: list[object] = []
    for line in physical_lines(source):
        code = line.code.strip()
        comment = line.comment
        if not code and not comment:
            records.append(("blank",))
            continue
        indent = _indent_width(line.indentation)
        if not code:
            records.append(("comment", indent, comment))
            continue
        records.append(
            (
                "code",
                tuple(token.text for token in _lex_code(code)),
                comment or None,
            )
        )
    while records and records[-1] == ("blank",):
        records.pop()
    return tuple(records)


def format_source(source: str, *, context: WorkflowAnalysisContext | None = None) -> str:
    """Return canonical source after token, compiler, workflow, and plan proofs."""

    if not isinstance(source, str):
        raise FormatError("invalid-source-type")
    try:
        source.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise FormatError("invalid-source-encoding") from exc

    decoded_source = source.removeprefix("\ufeff")
    analysis_context = context or WorkflowAnalysisContext()
    original_tokens = _preservation_fingerprint(decoded_source)
    original_semantics = _semantic_fingerprint(
        decoded_source,
        analysis_context,
        failure="unsafe-source",
    )
    formatted = _render_source(decoded_source)
    if _preservation_fingerprint(formatted) != original_tokens:
        raise FormatError("token-preservation-mismatch")
    formatted_semantics = _semantic_fingerprint(
        formatted,
        analysis_context,
        failure="invalid-formatted-source",
    )
    if formatted_semantics != original_semantics:
        raise FormatError("semantic-mismatch")
    if _render_source(formatted) != formatted:
        raise FormatError("non-idempotent-output")
    return formatted


__all__ = [
    "FORMATTER_CONTRACT_VERSION",
    "FormatError",
    "PhysicalLine",
    "format_source",
    "physical_lines",
]
