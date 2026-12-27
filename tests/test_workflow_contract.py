"""Focused evidence for the stable reusable-workflow contract."""

from __future__ import annotations

import json
import textwrap

import pytest

from flow.compiler import CompileError, compile_flow
from flow.inspection import format_json as format_inspection_json
from flow.inspection import inspect_source
from flow.planning import format_json as format_plan_json
from flow.planning import plan_source
from flow.workflows import WorkflowAnalysis, WorkflowAnalysisContext, analyze_workflows


def _source(text: str) -> str:
    return textwrap.dedent(text).strip() + "\n"


def _codes(source: str, *, context: WorkflowAnalysisContext | None = None) -> set[str]:
    return {issue.code for issue in analyze_workflows(source, context=context).diagnostics}


def _execute(source: str, *, analysis: WorkflowAnalysis | None = None) -> dict[str, object]:
    namespace: dict[str, object] = {}
    code = compile_flow(source) if analysis is None else compile_flow(source, analysis=analysis)
    exec(compile(code, "<workflow-contract>", "exec"), namespace, namespace)  # noqa: S102
    return namespace


def test_strict_workflow_header_and_top_level_definition_rules() -> None:
    invalid_header = _source(
        """
        workflow render(value="default"):
          return value
        """
    )
    nested = _source(
        """
        if True:
          workflow render(value):
            return value
        """
    )

    assert "invalid-workflow-parameter" in _codes(invalid_header)
    assert "nested-workflow-definition" in _codes(nested)

    with pytest.raises(CompileError, match="top level"):
        compile_flow(nested)


@pytest.mark.parametrize(
    ("source", "expected_code"),
    [
        (
            _source(
                """
                @len
                workflow decorated():
                  return 1
                """
            ),
            "unsupported-workflow-decorator",
        ),
        ("import os\n", "unsupported-workflow-import"),
        ("from os import path\n", "unsupported-workflow-import"),
        ("package helpers\n", "unsupported-workflow-package"),
        (
            _source(
                """
                class Helper:
                  value = 1
                """
            ),
            "unsupported-workflow-class",
        ),
        (
            _source(
                """
                def read(path):
                  write("shadow.txt", "side effect")
                """
            ),
            "unsupported-workflow-function-definition",
        ),
        (
            _source(
                """
                async def helper():
                  pass
                """
            ),
            "unsupported-workflow-function-definition",
        ),
    ],
)
def test_excluded_general_purpose_constructs_are_flow_diagnostics(
    source: str,
    expected_code: str,
) -> None:
    analysis = analyze_workflows(source)

    assert expected_code in {issue.code for issue in analysis.diagnostics}
    with pytest.raises(CompileError):
        compile_flow(source, analysis=analysis)

    inspection = inspect_source(source, file="excluded.flow")
    plan = plan_source(source, file="excluded.flow")
    assert inspection.compile_status == "error"
    assert expected_code in {issue.code for issue in inspection.diagnostics}
    assert plan.compile_status == "error"
    assert expected_code in {issue.code for issue in plan.diagnostics}


@pytest.mark.parametrize(
    ("source", "expected_code"),
    [
        (
            _source(
                """
                workflow render():
                  return "first"

                workflow render():
                  return "second"
                """
            ),
            "duplicate-workflow-definition",
        ),
        (
            _source(
                """
                workflow read(value):
                  return value
                """
            ),
            "reserved-workflow-name",
        ),
        (
            _source(
                """
                workflow len(value):
                  return value
                """
            ),
            "reserved-workflow-name",
        ),
        (
            _source(
                """
                workflow legacy(value):
                  return value
                """
            ),
            "reserved-workflow-name",
        ),
    ],
)
def test_duplicate_and_builtin_reserved_workflow_names_are_rejected(
    source: str,
    expected_code: str,
) -> None:
    assert expected_code in _codes(source)


def test_extension_context_reserves_namespaces_but_not_local_hook_components() -> None:
    context = WorkflowAnalysisContext.with_extensions(
        {"sqlite.query": object()},
        namespaces=frozenset({"sqlite"}),
    )
    namespace_source = _source(
        """
        workflow sqlite(path):
          return path
        """
    )
    local_workflow_source = _source(
        """
        workflow query(value):
          return value

        result = query("ok")
        """
    )
    local_parameter_source = _source(
        """
        workflow passthrough(query):
          return query
        """
    )
    namespace_parameter_source = _source(
        """
        workflow passthrough(sqlite):
          return sqlite
        """
    )

    assert "reserved-workflow-name" in _codes(namespace_source, context=context)
    assert "callable-shadowing-parameter" in _codes(
        namespace_parameter_source,
        context=context,
    )

    local_workflow = analyze_workflows(local_workflow_source, context=context)
    local_parameter = analyze_workflows(local_parameter_source, context=context)
    repl_workflow = analyze_workflows(
        local_workflow_source,
        context=context,
        mode="repl-submission",
    )

    assert local_workflow.valid
    assert local_parameter.valid
    assert repl_workflow.valid
    assert local_workflow.calls[-1].name == "query"
    assert local_workflow.calls[-1].binding == "workflow"
    assert compile_flow(local_workflow_source, context=context)


def test_fully_qualified_extension_calls_remain_extension_bindings() -> None:
    context = WorkflowAnalysisContext.with_extensions(
        {"sqlite.query": object()},
        namespaces=frozenset({"sqlite"}),
    )
    source = _source(
        """
        rows = sqlite.query("items.db", "select 1", [])
        """
    )

    analysis = analyze_workflows(source, context=context)

    assert analysis.valid
    assert len(analysis.calls) == 1
    assert analysis.calls[0].name == "sqlite.query"
    assert analysis.calls[0].binding == "extension"
    assert compile_flow(source, context=context)


def test_duplicate_and_callable_shadowing_parameters_are_rejected() -> None:
    duplicate_parameters = _source(
        """
        workflow choose(value, value):
          return value
        """
    )
    callable_shadow = _source(
        """
        workflow choose(read):
          return read("input.txt")
        """
    )

    assert "duplicate-workflow-parameter" in _codes(duplicate_parameters)
    assert "callable-shadowing-parameter" in _codes(callable_shadow)


@pytest.mark.parametrize(
    ("call", "expected_code"),
    [
        ("missing()", "undefined-workflow"),
        ("needs()", "missing-required-argument"),
        ("needs(1, 2)", "too-many-positional-arguments"),
        ("needs(other=1)", "unknown-named-argument"),
        ("needs(1, value=2)", "duplicate-argument-value"),
        ("needs(value=1, value=2)", "repeated-named-argument"),
        ("needs(value=1, 2)", "positional-after-named"),
    ],
)
def test_workflow_call_binding_diagnostics_are_source_aware(
    call: str,
    expected_code: str,
) -> None:
    source = _source(
        f"""
        workflow needs(value):
          return value

        result = {call}
        """
    )
    analysis = analyze_workflows(source)

    assert expected_code in {issue.code for issue in analysis.diagnostics}
    report = inspect_source(source, file="binding.flow")
    assert report.compile_status == "error"
    assert report.compile_error is not None
    assert report.compile_error.line == 4


def test_top_level_call_before_definition_and_reserved_callable_calls_are_diagnosed() -> None:
    before_definition = _source(
        """
        assemble()

        workflow assemble():
          return "ok"
        """
    )
    extension_context = WorkflowAnalysisContext.with_extensions(
        {"sqlite.query": object()},
        namespaces=frozenset({"sqlite"}),
    )
    reserved_call = _source("sqlite()")

    assert "workflow-call-before-definition" in _codes(before_definition)
    assert "invalid-reserved-call" in _codes(reserved_call, context=extension_context)


def test_top_level_return_is_rejected_and_bare_and_implicit_returns_are_none() -> None:
    top_level_return = _source("return 1")
    bare_return = _source(
        """
        workflow blank():
          return

        result = blank()
        """
    )
    implicit_return = _source(
        """
        workflow noop():
          marker = "done"

        result = noop()
        """
    )

    assert "return-outside-workflow" in _codes(top_level_return)

    bare_namespace = _execute(bare_return)
    assert bare_namespace["result"] is None

    analysis = analyze_workflows(implicit_return)
    assert analysis.definitions[0].implicit_none is True
    implicit_namespace = _execute(implicit_return)
    assert implicit_namespace["result"] is None


@pytest.mark.parametrize(
    ("source", "path", "definition_lines", "call_lines"),
    [
        (
            _source(
                """
                workflow cleanup():
                  return cleanup()
                """
            ),
            ("cleanup", "cleanup"),
            (1,),
            (2,),
        ),
        (
            _source(
                """
                workflow first():
                  return second()

                workflow second():
                  return first()
                """
            ),
            ("first", "second", "first"),
            (1, 4),
            (2, 5),
        ),
        (
            _source(
                """
                workflow one():
                  return two()

                workflow two():
                  return three()

                workflow three():
                  return one()
                """
            ),
            ("one", "two", "three", "one"),
            (1, 4, 7),
            (2, 5, 8),
        ),
    ],
)
def test_recursion_cycles_include_deterministic_paths_and_locations(
    source: str,
    path: tuple[str, ...],
    definition_lines: tuple[int, ...],
    call_lines: tuple[int, ...],
) -> None:
    analysis = analyze_workflows(source)

    assert len(analysis.cycles) == 1
    cycle = analysis.cycles[0]
    assert cycle.path == path
    assert cycle.definition_lines == definition_lines
    assert cycle.call_lines == call_lines
    issue = next(
        issue
        for issue in analysis.diagnostics
        if issue.code == "recursive-workflow-cycle"
    )
    assert " -> ".join(path) in issue.message
    assert "definitions:" in issue.message
    assert "calls:" in issue.message


def test_transitive_source_order_rejects_unavailable_forward_workflow() -> None:
    source = _source(
        """
        workflow outer():
          return inner()

        result = outer()

        workflow inner():
          return "ready"
        """
    )
    analysis = analyze_workflows(source)

    issue = next(
        issue
        for issue in analysis.diagnostics
        if issue.code == "transitive-workflow-before-definition"
    )
    assert issue.line == 4
    assert "outer -> inner" in issue.message
    assert "line 6" in issue.message


def test_forward_body_reference_is_valid_after_all_reachable_definitions() -> None:
    source = _source(
        """
        workflow outer(value):
          return inner(value)

        workflow inner(value):
          return value + value

        result = outer("go")
        """
    )
    analysis = analyze_workflows(source)

    assert analysis.valid
    call = next(call for call in analysis.calls if call.name == "inner")
    assert call.enclosing_workflow == "outer"
    assert call.selected_definition_line == 4
    assert call.argument_bindings[0].parameter == "value"

    namespace = _execute(source)
    assert namespace["result"] == "gogo"


def test_inspection_and_plan_json_are_deterministic_and_preserve_workflow_metadata() -> None:
    source = _source(
        """
        workflow label(prefix, value):
          return prefix + value

        result = label("item:", value="flow")
        """
    )

    first_inspection = format_inspection_json(inspect_source(source, file="stable.flow"))
    second_inspection = format_inspection_json(inspect_source(source, file="stable.flow"))
    first_plan = format_plan_json(plan_source(source, file="stable.flow"))
    second_plan = format_plan_json(plan_source(source, file="stable.flow"))

    assert first_inspection == second_inspection
    assert first_plan == second_plan
    inspection_payload = json.loads(first_inspection)
    plan_payload = json.loads(first_plan)
    assert inspection_payload["schema_version"] == "1.1"
    assert plan_payload["schema_version"] == "1.0"
    workflow_call = inspection_payload["workflow_calls"][0]
    assert workflow_call["enclosing_workflow"] is None
    assert workflow_call["selected_definition_line"] == 1
    assert [binding["parameter"] for binding in workflow_call["argument_bindings"]] == [
        "prefix",
        "value",
    ]


def test_destructive_workflow_reachability_uses_the_shared_call_graph() -> None:
    source = _source(
        """
        workflow cleanup(path):
          delete path

        workflow run_cleanup(path):
          return cleanup(path)

        run_cleanup("victim.txt")
        """
    )
    report = plan_source(source, file="destructive.flow")

    assert report.compile_status == "ok"
    assert report.destructive_acknowledgement_required is True
    destructive = next(step for step in report.steps if step.operation == "rm")
    assert destructive.enclosing_workflow == "cleanup"
    assert destructive.destructive_status == "proven"


def test_file_duplicates_remain_invalid_but_repl_redefinition_is_submission_scoped() -> None:
    first_submission = _source(
        """
        workflow label():
          return "first"
        """
    )
    second_submission = _source(
        """
        workflow label():
          return "second"
        """
    )
    duplicate_submission = _source(
        """
        workflow label():
          return "first"

        workflow label():
          return "second"
        """
    )

    first = analyze_workflows(first_submission, mode="repl-submission")
    established = {definition.name: definition for definition in first.definitions}
    second = analyze_workflows(
        second_submission,
        mode="repl-submission",
        established_definitions=established,
    )
    duplicate = analyze_workflows(
        duplicate_submission,
        mode="repl-submission",
        established_definitions=established,
    )

    assert first.valid
    assert second.valid
    assert "duplicate-workflow-definition" in {issue.code for issue in duplicate.diagnostics}
    assert "duplicate-workflow-definition" in _codes(duplicate_submission)

    namespace = _execute(first_submission, analysis=first)
    second_code = compile_flow(second_submission, analysis=second)
    exec(compile(second_code, "second-repl", "exec"), namespace, namespace)  # noqa: S102
    assert namespace["label"]() == "second"
