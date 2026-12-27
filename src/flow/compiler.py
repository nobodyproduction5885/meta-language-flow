from __future__ import annotations

import ast
import keyword
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, cast

if TYPE_CHECKING:
    from collections.abc import Mapping

    from .workflows import (
        AnalysisMode,
        WorkflowAnalysis,
        WorkflowAnalysisContext,
        WorkflowDefinition,
    )


@dataclass
class Line:
    indent: int
    text: str
    no: int


class CompileError(Exception):
    """Compilation error with source context and an optional suggestion."""

    def __init__(
        self,
        message: str,
        line_no: int = 0,
        text: str = "",
        suggestion: str = "",
    ) -> None:
        self.message = message
        self.line_no = line_no
        self.text = text
        self.suggestion = suggestion
        super().__init__(self._format_error())

    def _format_error(self) -> str:
        output = f"SyntaxError at line {self.line_no}" if self.line_no else "SyntaxError"
        output += f": {self.message}\n"
        if self.text:
            output += f"  {self.text}\n"
        if self.suggestion:
            output += f"  Hint: {self.suggestion}\n"
        return output


def lex(src: str) -> list[Line]:
    """Tokenize source into validated logical lines.

    A physical line beginning with ``|`` continues the previous logical line.
    This keeps long pipelines readable without introducing a general-purpose
    line-continuation grammar.
    """

    lines: list[Line] = []
    for line_no, raw in enumerate(src.splitlines(), start=1):
        if not raw.strip():
            continue

        expanded = raw.replace("\t", "    ")
        indent = len(expanded) - len(expanded.lstrip(" "))
        if indent % 2 != 0:
            raise CompileError(
                "Invalid indentation",
                line_no=line_no,
                text=raw,
                suggestion=f"Use two-space indentation, not {indent} spaces",
            )

        text = expanded.strip()
        if not strip_comment(text):
            continue
        if text.startswith("|"):
            if not lines:
                raise CompileError(
                    "Pipeline continuation has no previous expression",
                    line_no=line_no,
                    text=raw,
                    suggestion="Start the pipeline with a value on the previous line",
                )
            previous = lines[-1]
            if indent <= previous.indent:
                raise CompileError(
                    "Pipeline continuation must be indented",
                    line_no=line_no,
                    text=raw,
                    suggestion="Indent continuation lines two spaces beyond the pipeline start",
                )
            previous.text = f"{previous.text} {text}"
            continue

        lines.append(Line(indent=indent, text=text, no=line_no))

    return lines


def strip_comment(line: str) -> str:
    """Remove comments while preserving quoted strings."""

    output: list[str] = []
    quote: str | None = None
    index = 0
    while index < len(line):
        char = line[index]
        if quote:
            output.append(char)
            if char == quote and line[index - 1] != "\\":
                quote = None
            index += 1
            continue
        if char in ("'", '"'):
            quote = char
            output.append(char)
            index += 1
            continue
        if char == "#":
            break
        output.append(char)
        index += 1
    return "".join(output).rstrip()


def _rewrite_pipeline(expr: str) -> str:
    """Convert pipeline operators to ``__pipe`` function calls."""

    parts: list[str] = []
    buffer = ""
    depth = 0
    quote: str | None = None
    index = 0

    while index < len(expr):
        char = expr[index]
        if quote:
            buffer += char
            if char == quote and expr[index - 1] != "\\":
                quote = None
            index += 1
            continue
        if char in ("'", '"'):
            quote = char
            buffer += char
            index += 1
            continue
        if char == "(":
            depth += 1
            buffer += char
            index += 1
            continue
        if char == ")":
            depth = max(0, depth - 1)
            buffer += char
            index += 1
            continue
        if char == "|" and depth == 0:
            part = buffer.strip()
            if not part:
                raise ValueError("Pipeline stages cannot be empty")
            parts.append(part)
            buffer = ""
            index += 1
            continue
        buffer += char
        index += 1

    final_part = buffer.strip()
    if final_part:
        parts.append(final_part)

    if len(parts) <= 1:
        return expr
    return "__pipe(" + ", ".join(parts) + ")"


def _flow_string_value(expr: str) -> str | None:
    """Return a quoted Flow string value, treating backslashes literally."""

    expr = expr.strip()
    if len(expr) < 2 or expr[0] not in ("'", '"') or expr[-1] != expr[0]:
        return None

    quote = expr[0]
    value: list[str] = []
    escaped = False
    for char in expr[1:-1]:
        if escaped:
            if char in {quote, "\\"}:
                value.append(char)
            else:
                value.append("\\")
                value.append(char)
            escaped = False
        elif char == "\\":
            escaped = True
        else:
            value.append(char)
    if escaped:
        value.append("\\")
    return "".join(value)


def _rewrite_flow_strings(expr: str) -> str:
    """Rewrite quoted Flow strings as safe Python string literals."""

    output: list[str] = []
    index = 0
    while index < len(expr):
        char = expr[index]
        if char not in ("'", '"'):
            output.append(char)
            index += 1
            continue

        start = index
        quote = char
        index += 1
        escaped = False
        terminated = False
        while index < len(expr):
            current = expr[index]
            index += 1
            if escaped:
                escaped = False
            elif current == "\\":
                escaped = True
            elif current == quote:
                terminated = True
                break

        if not terminated:
            raise ValueError("Unterminated string literal")

        literal = expr[start:index]
        value = _flow_string_value(literal)
        output.append(repr(value) if value is not None else literal)
    return "".join(output)


def _literal_node_value(node: ast.AST) -> object:
    """Return a literal AST value, rejecting all executable expressions."""

    if isinstance(node, ast.Constant):
        value = node.value
        if value is None or isinstance(value, (bool, bytes, complex, float, int, str)):
            return cast(object, value)
        raise ValueError("unsupported literal constant")
    if isinstance(node, ast.List):
        return [_literal_node_value(element) for element in node.elts]
    if isinstance(node, ast.Tuple):
        return tuple(_literal_node_value(element) for element in node.elts)
    if isinstance(node, ast.Set):
        return {_literal_node_value(element) for element in node.elts}
    if isinstance(node, ast.Dict):
        if any(key is None for key in node.keys):
            raise ValueError("mapping unpacking is not a literal value")
        return {
            _literal_node_value(cast(ast.AST, key)): _literal_node_value(value)
            for key, value in zip(node.keys, node.values, strict=True)
        }
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
        numeric_value = _literal_node_value(node.operand)
        if isinstance(numeric_value, bool) or not isinstance(
            numeric_value, (complex, float, int)
        ):
            raise ValueError("unary literal requires a numeric value")
        return numeric_value if isinstance(node.op, ast.UAdd) else -numeric_value
    raise ValueError("expression is not a supported literal")


def parse_literal_expression(expr: str) -> tuple[bool, object | None]:
    """Safely parse one Flow literal expression without executing user code.

    Flow strings intentionally treat most backslash sequences literally, unlike
    Python strings. Reuse the compiler's string rewrite before parsing a strict
    AST literal-node subset so static consumers observe the same literal value
    as compiled Flow source. The boolean distinguishes a valid literal whose
    value is ``None`` from an expression that cannot be represented without
    evaluation.
    """

    try:
        node = ast.parse(_rewrite_flow_strings(expr.strip()), mode="eval")
        return True, _literal_node_value(node.body)
    except (MemoryError, RecursionError, SyntaxError, TypeError, ValueError):
        return False, None


def _compile_expr(expr: str) -> str:
    """Compile a Flow expression fragment into a Python expression."""

    rewritten = _rewrite_flow_strings(expr)
    if "|" in rewritten:
        return _rewrite_pipeline(rewritten)
    return rewritten


def _compile_parameters(raw_parameters: str) -> str:
    """Validate the deliberately small workflow parameter grammar."""

    raw_parameters = raw_parameters.strip()
    if not raw_parameters:
        return ""

    parameters = [parameter.strip() for parameter in raw_parameters.split(",")]
    for parameter in parameters:
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", parameter):
            raise ValueError(
                "Workflow parameters must be comma-separated names without defaults or types"
            )
        if keyword.iskeyword(parameter):
            raise ValueError(
                f"Workflow parameter name {parameter!r} cannot be a Python keyword"
            )
    if len(parameters) != len(set(parameters)):
        raise ValueError("Workflow parameter names must be unique")
    return ", ".join(parameters)


DECLARATIVE_PATTERNS = {
    "assign": re.compile(r"^(?:let\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$"),
    "print": re.compile(r"^print\s+(.+)$"),
    "read": re.compile(r"^read\s+(.+)\s*->\s*([A-Za-z_][A-Za-z0-9_]*)$"),
    "write": re.compile(r"^write\s+(.+)\s+to\s+(.+)$"),
    "append": re.compile(r"^append\s+(.+)\s+to\s+(.+)$"),
    "copy": re.compile(r"^copy\s+(.+)\s+to\s+(.+)$"),
    "move": re.compile(r"^move\s+(.+)\s+to\s+(.+)$"),
    "delete": re.compile(r"^delete\s+(.+)$"),
    "mkdir": re.compile(r"^make\s+dir\s+(.+)$"),
    "list": re.compile(
        r'^list\s+(.+?)(?:\s+matching\s+(".*?"|\'.*?\'))?\s*->\s*'
        r"([A-Za-z_][A-Za-z0-9_]*)$"
    ),
    "run": re.compile(
        r"^run\s+(.+?)(?:\s+in\s+(.+?))?"
        r"(?:\s+capture\s*->\s*([A-Za-z_][A-Za-z0-9_]*))?$"
    ),
    "http": re.compile(
        r"^http\s+(get|post)\s+(.+?)(?:\s+json\s+(.+?))?\s*->\s*"
        r"([A-Za-z_][A-Za-z0-9_]*)$"
    ),
    "workflow": re.compile(
        r"^workflow\s+([A-Za-z_][A-Za-z0-9_]*)\s*\((.*?)\):$"
    ),
    "return": re.compile(r"^return(?:\s+(.+))?$"),
    "if": re.compile(r"^if\s+(.+):$"),
    "elif": re.compile(r"^elif\s+(.+):$"),
    "else": re.compile(r"^else:$"),
    "for": re.compile(r"^for\s+([A-Za-z_][A-Za-z0-9_]*)\s+in\s+(.+):$"),
}


def compile_flow(
    src: str,
    *,
    analysis: WorkflowAnalysis | None = None,
    context: WorkflowAnalysisContext | None = None,
    mode: AnalysisMode = "file",
    established_definitions: Mapping[str, WorkflowDefinition] | None = None,
) -> str:
    """Compile contract-valid Flow source to Python.

    Workflow structure and binding are validated by the shared source analyzer
    before Python is emitted.  ``repl-submission`` mode permits names established
    by earlier successful REPL submissions while retaining strict file behavior.
    """

    # Always derive the analysis from the exact source and binding context being
    # compiled.  Callers may pass a precomputed result to avoid duplicate work at
    # higher layers, but it is only a consistency assertion: accepting a stale
    # result would let that caller bypass the workflow contract entirely.
    from .workflows import analyze_workflows  # noqa: PLC0415 - break import cycle

    expected_analysis = analyze_workflows(
        src,
        context=context,
        mode=mode,
        established_definitions=established_definitions,
    )
    if analysis is not None and analysis != expected_analysis:
        raise CompileError(
            "Provided workflow analysis does not match the source and binding context",
            suggestion=(
                "Recompute the analysis for this source, context, and REPL state, "
                "or omit the analysis argument."
            ),
        )
    analysis = expected_analysis
    if analysis.diagnostics:
        diagnostic = analysis.diagnostics[0]
        raise CompileError(
            diagnostic.message,
            line_no=diagnostic.line,
            text=diagnostic.source,
            suggestion=diagnostic.suggestion,
        )

    lines = lex(src)
    python_lines: list[str] = []
    indent_stack = [0]

    for line in lines:
        current_indent = indent_stack[-1]
        if line.indent > current_indent:
            increase = line.indent - current_indent
            if increase != 2:
                raise CompileError(
                    "Invalid indentation increase",
                    line_no=line.no,
                    text=line.text,
                    suggestion=f"Indent should increase by two spaces, not {increase}",
                )
            indent_stack.append(line.indent)
        elif line.indent < current_indent:
            while indent_stack and line.indent < indent_stack[-1]:
                indent_stack.pop()
            if indent_stack and line.indent != indent_stack[-1]:
                raise CompileError(
                    "Inconsistent indentation",
                    line_no=line.no,
                    text=line.text,
                    suggestion="Current indent does not match a previous block level",
                )

        text = strip_comment(line.text)
        if not text:
            continue

        capture_var: str | None = None
        expr_text = text
        capture_match = re.search(r"\s->\s([A-Za-z_][A-Za-z0-9_]*)\s*$", text)
        if capture_match:
            capture_var = capture_match.group(1)
            expr_text = text[: capture_match.start()].rstrip()

        compiled_line: str | None = None
        for pattern_name, pattern in DECLARATIVE_PATTERNS.items():
            match = pattern.match(text)
            if not match:
                continue
            try:
                compiled_line = _compile_declarative(
                    pattern_name,
                    match.groups(),
                    capture_var,
                )
            except Exception as exc:
                raise CompileError(
                    f"Error compiling {pattern_name} command",
                    line_no=line.no,
                    text=line.text,
                    suggestion=str(exc),
                ) from exc
            break

        if compiled_line is None:
            try:
                working_text = _compile_expr(expr_text)
            except Exception as exc:
                raise CompileError(
                    "Invalid expression syntax",
                    line_no=line.no,
                    text=line.text,
                    suggestion=f"Expression error: {exc}",
                ) from exc

            if capture_var:
                compiled_line = f"(__tmp := ({working_text})); {capture_var} = __tmp"
            else:
                compiled_line = working_text

        python_lines.append(" " * line.indent + compiled_line)

    return "\n".join(python_lines)


def _compile_declarative(
    pattern_name: str,
    groups: tuple[str | None, ...],
    capture_var: str | None = None,
) -> str:
    """Compile one declarative command into Python source."""

    _ = capture_var

    if pattern_name == "assign":
        name, expr = groups
        assert name is not None and expr is not None
        return f"{name} = {_compile_expr(expr)}"

    if pattern_name == "print":
        expr = groups[0]
        assert expr is not None
        compiled = _compile_expr(expr)
        if not compiled.startswith("(") or not compiled.endswith(")"):
            compiled = f"({compiled})"
        return f"print{compiled}"

    if pattern_name == "read":
        path, variable = groups
        assert path is not None and variable is not None
        return f"{variable} = read({_compile_expr(path)})"

    if pattern_name == "write":
        data, path = groups
        assert data is not None and path is not None
        return f"write({_compile_expr(path)}, {_compile_expr(data)})"

    if pattern_name == "append":
        data, path = groups
        assert data is not None and path is not None
        return f"append({_compile_expr(path)}, {_compile_expr(data)})"

    if pattern_name == "copy":
        source, destination = groups
        assert source is not None and destination is not None
        return f"cp({_compile_expr(source)}, {_compile_expr(destination)})"

    if pattern_name == "move":
        source, destination = groups
        assert source is not None and destination is not None
        return f"mv({_compile_expr(source)}, {_compile_expr(destination)})"

    if pattern_name == "delete":
        path = groups[0]
        assert path is not None
        return f"rm({_compile_expr(path)})"

    if pattern_name == "mkdir":
        path = groups[0]
        assert path is not None
        return f"mkdir({_compile_expr(path)})"

    if pattern_name == "list":
        path, pattern, variable = groups
        assert path is not None and variable is not None
        compiled_path = _compile_expr(path)
        if pattern:
            pattern_value = _flow_string_value(pattern) or pattern.strip("\"'")
            return f"{variable} = files({pattern_value!r}, dir={compiled_path})"
        return f"{variable} = files('*', dir={compiled_path})"

    if pattern_name == "run":
        command, working_directory, capture = groups
        assert command is not None
        compiled_command = _compile_expr(command)
        compiled_cwd = _compile_expr(working_directory) if working_directory else None
        invocation = (
            f"sh({compiled_command}, cwd={compiled_cwd})"
            if compiled_cwd
            else f"sh({compiled_command})"
        )
        return f"{capture} = {invocation}" if capture else invocation

    if pattern_name == "http":
        method, url, json_data, variable = groups
        assert method is not None and url is not None and variable is not None
        compiled_url = _compile_expr(url)
        if json_data:
            return (
                f"{variable} = http_{method}({compiled_url}, "
                f"json_data={_compile_expr(json_data)})"
            )
        return f"{variable} = http_{method}({compiled_url})"

    if pattern_name == "workflow":
        name, raw_parameters = groups
        assert name is not None and raw_parameters is not None
        if keyword.iskeyword(name):
            raise ValueError(f"Workflow name {name!r} cannot be a Python keyword")
        return f"def {name}({_compile_parameters(raw_parameters)}):"

    if pattern_name == "return":
        expression = groups[0]
        return "return" if expression is None else f"return {_compile_expr(expression)}"

    if pattern_name == "if":
        expression = groups[0]
        assert expression is not None
        return f"if {_compile_expr(expression)}:"

    if pattern_name == "elif":
        expression = groups[0]
        assert expression is not None
        return f"elif {_compile_expr(expression)}:"

    if pattern_name == "else":
        return "else:"

    if pattern_name == "for":
        variable, expression = groups
        assert variable is not None and expression is not None
        return f"for {variable} in {_compile_expr(expression)}:"

    raise ValueError(f"Unknown declarative pattern: {pattern_name}")
