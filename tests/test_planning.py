from __future__ import annotations

import json
import os
import socket
import subprocess
from pathlib import Path

import pytest

from flow import runtime
from flow.extensions import loader as extension_loader
from flow.extensions.contracts import ExtensionHook
from flow.planning import (
    PLAN_SCHEMA_VERSION,
    format_json,
    format_text,
    plan_file,
    plan_source,
)
from flow.workflows import WorkflowAnalysisContext

PROJECT_ROOT = Path(__file__).resolve().parents[1]
CORE_EXAMPLES = PROJECT_ROOT / "examples" / "core"
FIXTURE_ROOT = PROJECT_ROOT / "tests" / "fixtures" / "execution_contract"


def _fixture(name: str) -> Path:
    path = FIXTURE_ROOT / name
    assert path.is_file(), f"Missing execution-contract fixture: {path}"
    return path


def _payload_from_source(source: str, *, file: str) -> dict[str, object]:
    return json.loads(format_json(plan_source(source, file=file)))


def _payload_from_file(path: Path) -> dict[str, object]:
    return json.loads(format_json(plan_file(path)))


def _steps(payload: dict[str, object]) -> list[dict[str, object]]:
    raw_steps = payload["steps"]
    assert isinstance(raw_steps, list)
    assert all(isinstance(step, dict) for step in raw_steps)
    return raw_steps


def _same_local_hook_context() -> WorkflowAnalysisContext:
    """Provide separate metadata for matching namespace-local hook names."""

    return WorkflowAnalysisContext.with_extensions(
        {
            "alpha.apply": ExtensionHook(
                name="apply",
                description="Apply an in-memory transformation.",
                capability="alpha.apply",
                maturity="stable",
                side_effects=("none",),
                destructive=False,
                executes_callable=False,
            ),
            "beta.apply": ExtensionHook(
                name="apply",
                description="Write a durable transformation.",
                capability="beta.apply",
                maturity="preview",
                side_effects=("filesystem-write",),
                destructive=True,
                executes_callable=True,
            ),
        },
        namespaces=frozenset({"alpha", "beta"}),
    )


def test_plan_keeps_same_local_extension_hook_metadata_isolated() -> None:
    context = _same_local_hook_context()
    report = plan_source(
        'alpha.apply("safe")\nbeta.apply("write")\n',
        file="isolated-extension-metadata.flow",
        context=context,
    )
    steps = {
        str(step["invoked_as"]): step
        for step in _steps(json.loads(format_json(report)))
        if step["invoked_as"] in {"alpha.apply", "beta.apply"}
    }

    assert steps["alpha.apply"]["capability"] == "alpha.apply"
    assert steps["alpha.apply"]["maturity"] == "stable"
    assert steps["alpha.apply"]["side_effects"] == ["none"]
    assert steps["alpha.apply"]["destructive"] is False
    assert steps["alpha.apply"]["dynamic_callback_effects"] is False
    assert steps["beta.apply"]["capability"] == "beta.apply"
    assert steps["beta.apply"]["maturity"] == "preview"
    assert steps["beta.apply"]["side_effects"] == ["filesystem-write"]
    assert steps["beta.apply"]["destructive"] is True
    assert steps["beta.apply"]["dynamic_callback_effects"] is True
    assert report.destructive_acknowledgement_required is True

    alpha_only = plan_source(
        'alpha.apply("safe")\n',
        file="alpha-only.flow",
        context=context,
    )
    beta_only = plan_source(
        'beta.apply("write")\n',
        file="beta-only.flow",
        context=context,
    )
    assert alpha_only.destructive_acknowledgement_required is False
    assert beta_only.destructive_acknowledgement_required is True


@pytest.mark.parametrize(
    "example",
    sorted(CORE_EXAMPLES.glob("*.flow")),
    ids=lambda path: path.stem,
)
def test_canonical_examples_have_stable_complete_plan_evidence(example: Path) -> None:
    first = plan_file(example)
    second = plan_file(example)
    first_json = format_json(first)

    assert format_text(first) == format_text(second)
    assert first_json == format_json(second)
    assert first_json.endswith("\n")

    payload = json.loads(first_json)
    assert payload["schema_version"] == PLAN_SCHEMA_VERSION == "1.0"
    assert payload["file"] == example.as_posix()
    assert payload["compile_status"] == "ok"
    assert payload["diagnostics"] == []
    assert payload["plan_complete"] is True
    requires_acknowledgement = example.name == "conditional_file.flow"
    assert (
        payload["destructive_acknowledgement_required"]
        is requires_acknowledgement
    )
    assert payload["execution_eligible"] is not requires_acknowledgement
    assert payload["execution_performed"] is False
    assert payload["operating_system_sandbox"] is False


def test_plan_distinguishes_all_required_step_types() -> None:
    sources = {
        "workflows.flow": (CORE_EXAMPLES / "workflow_composition.flow").read_text(
            encoding="utf-8"
        ),
        "ambiguous.flow": '[rm][0]("victim.txt")\n',
        "unknown.flow": 'custom_extension.hook("payload")\n',
        "simulated.flow": _fixture("simulated_legacy_operation.flow").read_text(
            encoding="utf-8"
        ),
    }

    step_types = {
        step["type"]
        for file, source in sources.items()
        for step in _steps(_payload_from_source(source, file=file))
    }

    assert {
        "workflow-definition",
        "workflow-call",
        "operation",
        "ambiguous-call",
        "unknown-call",
        "simulated-call",
    } <= step_types


def test_plan_preserves_physical_source_order_and_workflow_scope() -> None:
    payload = _payload_from_file(CORE_EXAMPLES / "log_report.flow")
    steps = _steps(payload)
    operation_steps = [step for step in steps if step["type"] == "operation"]

    assert [(step["line"], step["operation"]) for step in operation_steps] == [
        (5, "grep"),
        (6, "tail"),
        (8, "mkdir"),
        (9, "read"),
        (10, "write"),
    ]
    assert [step["enclosing_workflow"] for step in operation_steps] == [
        "select_errors",
        "select_errors",
        None,
        None,
        None,
    ]
    assert [step["index"] for step in steps] == list(range(1, len(steps) + 1))
    assert [step["line"] for step in steps] == sorted(step["line"] for step in steps)


def test_plan_represents_all_argument_certainty_classes_without_evaluation() -> None:
    fixture_names = (
        "scalar_literals.flow",
        "literal_collections.flow",
        "unresolved_expression.flow",
        "unresolved_variable.flow",
        "omitted_arguments.flow",
    )
    arguments = [
        argument
        for name in fixture_names
        for step in _steps(_payload_from_file(_fixture(name)))
        for argument in step["arguments"]
    ]

    assert {argument["certainty"] for argument in arguments} == {
        "literal",
        "literal-collection",
        "omitted",
        "unresolved-expression",
    }
    unresolved_sources = {
        argument["source"]
        for argument in arguments
        if argument["certainty"] == "unresolved-expression"
    }
    assert {"prefix + suffix", "target_path"} <= unresolved_sources
    assert all(
        argument["value"] is None
        for argument in arguments
        if argument["certainty"] == "unresolved-expression"
    )


def test_compile_failure_has_source_aware_diagnostic_and_no_executable_plan() -> None:
    payload = _payload_from_file(_fixture("compile_failure.flow"))

    assert payload["compile_status"] == "error"
    assert payload["plan_complete"] is False
    assert payload["execution_eligible"] is False
    assert payload["steps"] == []
    diagnostics = payload["diagnostics"]
    assert isinstance(diagnostics, list)
    assert diagnostics == [
        {
            "code": "compile-error",
            "line": 1,
            "message": "invalid syntax",
            "source": "value = (1 + )",
            "suggestion": "Correct the expression so it is valid Flow/Python expression syntax.",
        }
    ]


def test_planning_never_invokes_runtime_extensions_or_external_side_effects(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fixture_names = (
        "write.flow",
        "delete.flow",
        "move.flow",
        "shell.flow",
        "archive_extract.flow",
        "environment_mutation.flow",
    )
    sources = []
    for name in fixture_names:
        target = tmp_path / name
        target.write_text(_fixture(name).read_text(encoding="utf-8"), encoding="utf-8")
        sources.append(target)
    network_source = tmp_path / "network.flow"
    network_source.write_text(
        'http get "https://example.invalid" -> response\n', encoding="utf-8"
    )
    sources.append(network_source)

    calls: list[str] = []

    def forbidden(*_args: object, **_kwargs: object) -> None:
        calls.append("called")
        raise AssertionError("planning invoked a side effect")

    for name in ("write", "rm", "mv", "sh", "http_get", "setenv", "zip_extract"):
        monkeypatch.setattr(runtime, name, forbidden)
    monkeypatch.setattr(extension_loader, "load_extensions", forbidden)
    monkeypatch.setattr(subprocess, "check_output", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.chdir(tmp_path)
    before_environment = dict(os.environ)

    for source in sources:
        report = plan_file(source)
        assert report.execution_performed is False

    assert calls == []
    assert dict(os.environ) == before_environment
    assert not (tmp_path / "written.txt").exists()
    assert not (tmp_path / "archive-output").exists()


@pytest.mark.parametrize(
    ("source", "expected_status"),
    [
        ('((rm))("victim.txt")\n', "proven"),
        ('[rm][0]("victim.txt")\n', "possible"),
    ],
)
def test_planner_conservatively_audits_indirect_destructive_call_shapes(
    source: str,
    expected_status: str,
) -> None:
    payload = _payload_from_source(source, file="indirect.flow")
    steps = _steps(payload)
    destructive = next(step for step in steps if step["operation"] == "rm")

    assert destructive["destructive_status"] == expected_status
    assert payload["destructive_acknowledgement_required"] is True
    if expected_status == "possible":
        assert destructive["type"] == "ambiguous-call"
        assert payload["plan_complete"] is False


@pytest.mark.parametrize(
    ("fixture_name", "enclosing_workflow", "expected_status", "acknowledgement"),
    [
        ("uncalled_destructive_workflow.flow", "cleanup", "none", False),
        ("direct_destructive_workflow.flow", "cleanup", "proven", True),
        ("transitive_destructive_workflow.flow", "cleanup", "proven", True),
    ],
)
def test_destructive_status_tracks_static_workflow_reachability(
    fixture_name: str,
    enclosing_workflow: str,
    expected_status: str,
    acknowledgement: bool,
) -> None:
    payload = _payload_from_file(_fixture(fixture_name))
    destructive = next(step for step in _steps(payload) if step["operation"] == "rm")

    assert destructive["destructive"] is True
    assert destructive["enclosing_workflow"] == enclosing_workflow
    assert destructive["destructive_status"] == expected_status
    assert payload["destructive_acknowledgement_required"] is acknowledgement
    assert payload["execution_eligible"] is not acknowledgement


@pytest.mark.parametrize(
    "fixture_name",
    (
        "ambiguous_runtime_workflow_destructive.flow",
        "ambiguous_reachable_destructive_workflow.flow",
        "safe_builtin_workflow_collision.flow",
    ),
)
def test_workflow_name_collisions_produce_source_aware_empty_plans(
    fixture_name: str,
) -> None:
    fixture = _fixture(fixture_name)
    report = plan_file(fixture)
    payload = json.loads(format_json(report))

    assert payload["compile_status"] == "error"
    assert payload["plan_complete"] is False
    assert payload["execution_eligible"] is False
    assert payload["steps"] == []
    diagnostic = payload["diagnostics"][0]
    assert diagnostic["code"] == "reserved-workflow-name"
    assert "collides" in diagnostic["message"]
    assert format_text(report) == format_text(plan_file(fixture))
    assert format_json(report) == format_json(plan_file(fixture))


@pytest.mark.parametrize(
    "fixture_name",
    [
        "unreachable_destructive_cycle.flow",
        "reachable_destructive_cycle.flow",
    ],
)
def test_workflow_cycles_produce_finite_source_aware_compile_errors(
    fixture_name: str,
) -> None:
    report = plan_file(_fixture(fixture_name))
    payload = json.loads(format_json(report))

    assert payload["compile_status"] == "error"
    assert payload["steps"] == []
    diagnostic = payload["diagnostics"][0]
    assert diagnostic["code"] == "recursive-workflow-cycle"
    assert "first -> second -> first" in diagnostic["message"]
    assert "definitions:" in diagnostic["message"]
    assert "calls:" in diagnostic["message"]
    assert format_json(report) == format_json(plan_file(_fixture(fixture_name)))


def test_top_level_call_before_definition_is_a_source_aware_compile_error() -> None:
    source = """\
cleanup()

workflow cleanup():
  delete "victim.txt"
"""
    payload = _payload_from_source(source, file="source-order.flow")
    assert payload["compile_status"] == "error"
    assert payload["steps"] == []
    diagnostic = payload["diagnostics"][0]
    assert diagnostic["code"] == "workflow-call-before-definition"
    assert diagnostic["line"] == 1
    assert "before its definition" in diagnostic["message"]
    assert payload["destructive_acknowledgement_required"] is False
    assert payload["plan_complete"] is False


def test_indirect_known_workflow_reference_is_conservatively_reachable() -> None:
    source = """\
workflow cleanup():
  delete "victim.txt"

[cleanup][0]()
"""
    payload = _payload_from_source(source, file="indirect-workflow.flow")
    steps = _steps(payload)
    indirect = next(step for step in steps if step["line"] == 4)
    destructive = next(step for step in steps if step["operation"] == "rm")

    assert indirect["type"] == "ambiguous-call"
    assert indirect["workflow"] == "cleanup"
    assert indirect["ambiguous_binding"] is True
    assert destructive["destructive_status"] == "possible"
    assert payload["destructive_acknowledgement_required"] is True
    assert payload["plan_complete"] is False


@pytest.mark.parametrize(
    "source",
    [
        """\
workflow cleanup():
  delete "victim.txt"

print(cleanup)
""",
        """\
workflow cleanup():
  delete "victim.txt"

workflow hold(callback):
  print "not invoked"

hold(cleanup)
""",
    ],
)
def test_non_callback_values_do_not_make_destructive_workflows_reachable(
    source: str,
) -> None:
    payload = _payload_from_source(source, file="non-callback.flow")
    destructive = next(step for step in _steps(payload) if step["operation"] == "rm")

    assert destructive["destructive_status"] == "none"
    assert payload["destructive_acknowledgement_required"] is False


def test_invoked_workflow_parameter_keeps_destructive_reference_reachable() -> None:
    source = """\
workflow cleanup():
  delete "victim.txt"

workflow invoke(callback):
  callback()

invoke(cleanup)
"""
    payload = _payload_from_source(source, file="callback-workflow.flow")
    destructive = next(step for step in _steps(payload) if step["operation"] == "rm")

    assert destructive["destructive_status"] == "possible"
    assert payload["destructive_acknowledgement_required"] is True


def test_nested_workflow_is_a_source_aware_compile_error() -> None:
    source = """\
workflow outer():
  workflow cleanup():
    delete "victim.txt"
  cleanup()

outer()
"""
    payload = _payload_from_source(source, file="nested-reachable.flow")
    assert payload["compile_status"] == "error"
    assert payload["steps"] == []
    diagnostic = payload["diagnostics"][0]
    assert diagnostic["code"] == "nested-workflow-definition"
    assert diagnostic["line"] == 2
    assert "top level" in diagnostic["message"]
    assert payload["plan_complete"] is False


@pytest.mark.parametrize(
    "source",
    [
        """\
workflow cleanup():
  delete "victim.txt"

workflow cleanup():
  print "safe"

cleanup()
""",
        """\
workflow cleanup():
  print "safe"

cleanup()

workflow cleanup():
  delete "victim.txt"
""",
        """\
workflow cleanup():
  delete "victim.txt"

cleanup()

workflow cleanup():
  print "safe"
""",
    ],
)
def test_duplicate_workflow_definitions_are_compile_errors(source: str) -> None:
    payload = _payload_from_source(source, file="redefinition.flow")

    assert payload["compile_status"] == "error"
    assert payload["steps"] == []
    diagnostic = payload["diagnostics"][0]
    assert diagnostic["code"] == "duplicate-workflow-definition"
    assert "duplicates the definition" in diagnostic["message"]


@pytest.mark.parametrize(
    ("fixture_name", "invoked_as"),
    [
        ("simulated_destructive_direct.flow", "db_delete"),
        ("simulated_destructive_legacy.flow", "legacy.db_delete"),
    ],
)
def test_simulated_destructive_metadata_does_not_require_acknowledgement(
    fixture_name: str,
    invoked_as: str,
) -> None:
    payload = _payload_from_file(_fixture(fixture_name))
    simulated = next(
        step for step in _steps(payload) if step["operation"] == "db_delete"
    )

    assert simulated["type"] == "simulated-call"
    assert simulated["invoked_as"] == invoked_as
    assert simulated["destructive"] is True
    assert simulated["destructive_status"] == "none"
    assert payload["destructive_acknowledgement_required"] is False
    assert payload["plan_complete"] is False
    assert any("simulated legacy operation" in warning for warning in payload["warnings"])


def test_uncalled_destructive_definition_is_explicit_in_text_and_json() -> None:
    report = plan_file(_fixture("uncalled_destructive_workflow.flow"))
    text = format_text(report)
    payload = json.loads(format_json(report))
    destructive = next(step for step in _steps(payload) if step["operation"] == "rm")

    assert text == format_text(plan_file(_fixture("uncalled_destructive_workflow.flow")))
    assert format_json(report) == format_json(
        plan_file(_fixture("uncalled_destructive_workflow.flow"))
    )
    assert "workflow=cleanup" in text
    assert "destructive=yes destructive-status=none" in text
    assert destructive["destructive"] is True
    assert destructive["destructive_status"] == "none"


def test_legacy_prefix_only_normalizes_registered_simulated_operations() -> None:
    payload = _payload_from_source('legacy.rm("victim.txt")\n', file="legacy.flow")
    step = _steps(payload)[0]

    assert step["type"] == "unknown-call"
    assert step["operation"] == "legacy.rm"
    assert step["destructive"] is False
    assert payload["destructive_acknowledgement_required"] is False
    assert payload["plan_complete"] is False


def test_optional_arguments_are_ordered_by_runtime_position() -> None:
    payload = _payload_from_source('sh("echo safe", timeout=1)\n', file="shell.flow")
    arguments = _steps(payload)[0]["arguments"]

    assert [argument["position"] for argument in arguments] == [0, 1, 2]
    assert [argument["name"] for argument in arguments] == ["cmd", "cwd", "timeout"]
    assert arguments[1]["certainty"] == "omitted"


def test_declarative_operations_preserve_runtime_argument_order_and_safety_metadata() -> None:
    source = '''\
read "input.txt" -> input_data
write "payload" to "out.txt"
append "tail" to "out.txt"
copy "out.txt" to "copy.txt"
move "copy.txt" to "moved.txt"
delete "moved.txt"
make dir "reports"
list "reports" matching "*.log" -> logs
run "echo safe" in "reports" capture -> output
http get "https://example.invalid/get" json {"request": true} -> get_response
http post "https://example.invalid/post" json {"request": false} -> post_response
'''

    payload = _payload_from_source(source, file="declarative-safety.flow")
    steps = {
        str(step["invoked_as"]): step
        for step in _steps(payload)
    }

    assert [step["invoked_as"] for step in _steps(payload)] == [
        "read",
        "write",
        "append",
        "cp",
        "mv",
        "rm",
        "mkdir",
        "files",
        "sh",
        "http_get",
        "http_post",
    ]
    assert [argument["name"] for argument in steps["files"]["arguments"]] == [
        "pattern",
        "dir",
    ]
    assert [argument["name"] for argument in steps["sh"]["arguments"]] == [
        "cmd",
        "cwd",
        "timeout",
    ]
    assert steps["sh"]["arguments"][2]["certainty"] == "omitted"
    for operation in ("http_get", "http_post"):
        assert [argument["name"] for argument in steps[operation]["arguments"]] == [
            "url",
            "json_data",
            "timeout",
        ]
        assert steps[operation]["arguments"][1]["certainty"] == "unresolved-expression"
        assert steps[operation]["arguments"][2]["certainty"] == "omitted"
    assert steps["mv"]["destructive_status"] == "proven"
    assert steps["rm"]["destructive_status"] == "proven"
    assert payload["destructive_acknowledgement_required"] is True
    assert payload["execution_eligible"] is False


def test_complex_literal_arguments_are_json_safe_and_byte_repeatable() -> None:
    source = (
        r'write("payload.txt", {"pair": ("a,b", 2), '
        r'3: b"\x00", "set": {2, 1}})'
        "\n"
    )

    first = plan_source(source, file="literal-serialization.flow")
    second = plan_source(source, file="literal-serialization.flow")
    payload = json.loads(format_json(first))
    data = _steps(payload)[0]["arguments"][1]

    assert format_json(first) == format_json(second)
    assert format_text(first) == format_text(second)
    assert data["certainty"] == "literal-collection"
    assert data["value"] == [
        {"key": "pair", "value": ["a,b", 2]},
        {"key": "set", "value": [1, 2]},
        {"key": 3, "value": {"type": "bytes", "value": "5c783030"}},
    ]


@pytest.mark.parametrize(
    ("source", "invoked_as", "warning_fragment"),
    [
        (
            '((custom_callable))(value=1)\n',
            "custom_callable",
            "unknown operation 'custom_callable' was detected through a callable expression",
        ),
        (
            '((legacy.db_delete))("record")\n',
            "legacy.db_delete",
            (
                "simulated legacy operation 'legacy.db_delete' was detected "
                "through a callable expression"
            ),
        ),
    ],
)
def test_ast_only_calls_preserve_conservative_diagnostics(
    source: str,
    invoked_as: str,
    warning_fragment: str,
) -> None:
    first = plan_source(source, file="ast-only.flow")
    second = plan_source(source, file="ast-only.flow")
    payload = json.loads(format_json(first))
    step = _steps(payload)[0]

    assert format_json(first) == format_json(second)
    assert format_text(first) == format_text(second)
    assert step["invoked_as"] == invoked_as
    matching_warning = next(
        warning for warning in payload["warnings"] if warning_fragment in warning
    )
    assert step["warnings"] == [matching_warning]
    assert warning_fragment in step["warnings"][0]
    assert payload["plan_complete"] is False
    assert payload["execution_performed"] is False


def test_ambiguous_callable_expression_marks_all_workflow_targets_possible() -> None:
    source = '''\
workflow cleanup():
  delete "victim.txt"
workflow archive():
  delete "archive.txt"
([cleanup, archive][0])()
'''

    payload = _payload_from_source(source, file="ambiguous-workflow-targets.flow")
    steps = _steps(payload)
    ambiguous = [step for step in steps if step["line"] == 5]
    destructive = [step for step in steps if step["operation"] == "rm"]

    assert [(step["type"], step["workflow"], step["ambiguous_binding"]) for step in ambiguous] == [
        ("ambiguous-call", "cleanup", True),
        ("ambiguous-call", "archive", True),
    ]
    assert [step["destructive_status"] for step in destructive] == [
        "possible",
        "possible",
    ]
    assert payload["plan_complete"] is False
    assert payload["destructive_acknowledgement_required"] is True
    assert payload["execution_eligible"] is False


def test_callback_reference_propagates_through_nested_workflow_context() -> None:
    source = '''\
workflow cleanup():
  delete "victim.txt"
workflow forward(callback):
  async_map(callback, ["payload"])
workflow outer(callback):
  forward(callback)
outer(cleanup)
'''

    payload = _payload_from_source(source, file="nested-callback-context.flow")
    steps = _steps(payload)
    cleanup = next(step for step in steps if step["operation"] == "rm")
    callback_surface = next(step for step in steps if step["invoked_as"] == "async_map")
    forwarded_call = next(
        step
        for step in steps
        if step["type"] == "workflow-call" and step["invoked_as"] == "forward"
    )

    assert cleanup["enclosing_workflow"] == "cleanup"
    assert cleanup["destructive_status"] == "possible"
    assert callback_surface["dynamic_callback_effects"] is True
    assert callback_surface["enclosing_workflow"] == "forward"
    assert forwarded_call["enclosing_workflow"] == "outer"
    assert forwarded_call["arguments"] == [
        {
            "certainty": "unresolved-expression",
            "name": "callback",
            "position": 0,
            "source": "callback",
            "value": None,
        }
    ]
    assert payload["destructive_acknowledgement_required"] is True
    assert payload["execution_eligible"] is False
