from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
from pathlib import Path

import pytest

from flow import runtime
from flow.cli import main
from flow.extensions import loader as extension_loader
from flow.extensions.contracts import ExtensionHook
from flow.inspection import format_json, format_text, inspect_file, inspect_source
from flow.workflows import WorkflowAnalysisContext

HIGHER_ORDER_CASES = (
    (
        "async_map",
        "filesystem-write",
        """
workflow callback(value):
  write("callback-write.txt", value)

result = async_map(callback, ["payload"])
""".strip(),
    ),
    (
        "parallel_for",
        "filesystem-delete",
        """
workflow callback(path):
  rm(path)

parallel_for(callback, ["victim.txt"])
""".strip(),
    ),
    (
        "concurrent_exec",
        "process",
        """
workflow callback():
  return sh("echo should-not-run", timeout=1)

result = concurrent_exec([callback])
""".strip(),
    ),
    (
        "try_catch",
        "network",
        """
workflow callback():
  return http_get("https://example.invalid", timeout=0.01)

result = try_catch(callback)
""".strip(),
    ),
    (
        "ignore_error",
        "environment-write",
        """
workflow callback():
  return setenv("FLOW_INSPECT_SENTINEL", "changed")

result = ignore_error(callback)
""".strip(),
    ),
)


def _same_local_hook_context() -> WorkflowAnalysisContext:
    """Provide distinct fully qualified metadata for an identical hook name."""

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


def test_inspection_keeps_same_local_extension_hook_metadata_isolated() -> None:
    report = inspect_source(
        'alpha.apply("safe")\nbeta.apply("write")\n',
        file="isolated-extension-metadata.flow",
        context=_same_local_hook_context(),
    )

    assert report.compile_status == "ok"
    operations = {operation.invoked_as: operation for operation in report.operations}
    assert operations["alpha.apply"].capability == "alpha.apply"
    assert operations["alpha.apply"].maturity == "stable"
    assert operations["alpha.apply"].side_effects == ("none",)
    assert operations["alpha.apply"].destructive is False
    assert operations["alpha.apply"].executes_callable is False
    assert operations["beta.apply"].capability == "beta.apply"
    assert operations["beta.apply"].maturity == "preview"
    assert operations["beta.apply"].side_effects == ("filesystem-write",)
    assert operations["beta.apply"].destructive is True
    assert operations["beta.apply"].executes_callable is True
    assert report.destructive_operations == (operations["beta.apply"],)


def test_text_output_is_stable_and_agent_readable() -> None:
    report = inspect_source(
        """
workflow save(value):
  value | write("out.txt")

save("ok")
""".strip(),
        file="sample.flow",
    )

    assert format_text(report) == (
        "File: sample.flow\n"
        "Compile: ok\n"
        "Execution performed: no\n"
        "Operating-system sandbox: not provided\n"
        "Dry-run eligible: yes\n"
        "Workflows:\n"
        "  line 1: save(value)\n"
        "Workflow calls:\n"
        "  line 4: save\n"
        "Operations:\n"
        "  line 2: write [stable/filesystem] side-effects=filesystem-write\n"
        "Concrete side effects: filesystem-write\n"
        "Destructive operations:\n"
        "  none\n"
        "Warnings:\n"
        "  none\n"
    )


def test_json_output_is_sorted_and_byte_identical() -> None:
    source = 'result = json_dump({"ok": True})\nwrite result to "result.json"\n'
    first = format_json(inspect_source(source, file="stable.flow"))
    second = format_json(inspect_source(source, file="stable.flow"))

    assert first == second
    payload = json.loads(first)
    assert payload["schema_version"] == "1.1"
    assert payload["analysis"] == {
        "execution_performed": False,
        "operating_system_sandbox": False,
        "type": "static",
    }
    assert [operation["name"] for operation in payload["operations"]] == [
        "json_dump",
        "write",
    ]
    assert not payload["dynamic_side_effects"]
    assert not payload["ambiguous_bindings"]


@pytest.mark.parametrize(
    ("helper", "expected_concrete_effect", "source"),
    HIGHER_ORDER_CASES,
)
def test_higher_order_helpers_report_unknown_callback_effects(
    helper: str,
    expected_concrete_effect: str,
    source: str,
) -> None:
    report = inspect_source(source, file=f"{helper}.flow")
    helper_operation = next(
        operation for operation in report.operations if operation.name == helper
    )

    assert report.compile_status == "ok"
    assert helper_operation.line == 4
    assert helper_operation.side_effects == ("none",)
    assert helper_operation.executes_callable
    assert helper_operation.effect_certainty == "dynamic"
    assert expected_concrete_effect in report.side_effects
    assert report.dynamic_side_effects
    assert not report.ambiguous_bindings
    assert not report.eligible_for_dry_run
    assert (
        f"line 4: operation {helper!r} executes user-provided callbacks; "
        "callback side effects cannot be statically determined."
    ) in report.warnings

    text = format_text(report)
    assert f"line 4: {helper} " in text
    assert "side-effects=none callback-effects=unknown" in text
    assert (
        "Dynamic callback effects: unknown "
        "(callbacks are not executed during inspection)"
    ) in text
    assert text == format_text(
        inspect_source(source, file=f"{helper}.flow")
    )

    encoded = format_json(report)
    assert encoded == format_json(
        inspect_source(source, file=f"{helper}.flow")
    )
    payload = json.loads(encoded)
    inspected_helper = next(
        operation
        for operation in payload["operations"]
        if operation["name"] == helper
    )
    assert payload["schema_version"] == "1.1"
    assert payload["dynamic_side_effects"] is True
    assert payload["ambiguous_bindings"] is False
    assert inspected_helper["executes_callable"] is True
    assert inspected_helper["effect_certainty"] == "dynamic"
    assert inspected_helper["side_effects"] == ["none"]


def test_parenthesized_higher_order_helper_keeps_dynamic_effect_metadata() -> None:
    report = inspect_source(
        "result = (async_map)(callback, [1])\n",
        file="parenthesized-helper.flow",
    )

    assert [(operation.name, operation.effect_certainty) for operation in report.operations] == [
        ("async_map", "dynamic")
    ]
    assert report.dynamic_side_effects
    assert not report.eligible_for_dry_run


def test_cli_emits_text_and_json_formats(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    workflow = tmp_path / "inspect.flow"
    workflow.write_text('result = json_dump({"ok": True})\n', encoding="utf-8")

    main(["inspect", str(workflow)])
    text_output = capsys.readouterr().out
    assert "Compile: ok" in text_output
    assert "Execution performed: no" in text_output

    main(["inspect", str(workflow), "--format", "json"])
    json_output = capsys.readouterr().out
    assert json.loads(json_output)["compile_status"] == "ok"


def test_invalid_source_reports_compiler_line() -> None:
    report = inspect_source("  | count()\n", file="invalid.flow")

    assert report.compile_status == "error"
    assert report.compile_error is not None
    assert report.compile_error.line == 1
    assert "no previous expression" in report.compile_error.message
    assert not report.eligible_for_dry_run


def test_generated_syntax_error_reports_original_source_line() -> None:
    report = inspect_source("value = (1 + )\n", file="invalid-expression.flow")

    assert report.compile_status == "error"
    assert report.compile_error is not None
    assert report.compile_error.line == 1
    assert report.compile_error.source == "value = (1 + )"


def test_undefined_workflow_is_a_source_aware_compile_error() -> None:
    report = inspect_source("mystery_operation()\n", file="unknown.flow")

    assert report.compile_status == "error"
    assert report.compile_error is not None
    assert report.compile_error.code == "undefined-workflow"
    assert report.compile_error.line == 1
    assert report.operations == ()
    assert not report.eligible_for_dry_run


def test_simulated_direct_and_legacy_calls_are_explicit() -> None:
    report = inspect_source(
        'db_connect("sqlite:///data.db")\nlegacy.redis_get({}, "key")\n',
        file="legacy.flow",
    )

    assert [operation.maturity for operation in report.operations] == [
        "simulated",
        "simulated",
    ]
    assert [operation.invoked_as for operation in report.operations] == [
        "db_connect",
        "legacy.redis_get",
    ]
    assert len(report.warnings) == 2
    assert not report.eligible_for_dry_run


def test_duplicate_workflow_definitions_are_source_aware_errors() -> None:
    report = inspect_source(
        """
workflow inner(value):
  return value

workflow outer(value):
  return inner(value)

workflow inner(value):
  return "replacement"

result = outer("ok")
""".strip(),
        file="workflows.flow",
    )

    assert [(workflow.name, workflow.line) for workflow in report.workflows] == [
        ("inner", 1),
        ("outer", 4),
        ("inner", 7),
    ]
    assert [workflow.duplicate for workflow in report.workflows] == [True, False, True]
    assert report.compile_status == "error"
    assert report.compile_error is not None
    assert report.compile_error.code == "duplicate-workflow-definition"
    assert report.compile_error.line == 7
    assert [(call.name, call.line) for call in report.workflow_calls] == [
        ("inner", 5),
        ("outer", 10),
    ]
    assert report.operations == ()
    assert not report.ambiguous_bindings
    assert not report.eligible_for_dry_run
    assert any("duplicates the definition" in warning for warning in report.warnings)
    assert format_json(report) == format_json(
        inspect_source(
            """
workflow inner(value):
  return value

workflow outer(value):
  return inner(value)

workflow inner(value):
  return "replacement"

result = outer("ok")
""".strip(),
            file="workflows.flow",
        )
    )


def test_runtime_workflow_name_collision_is_a_compile_error() -> None:
    source = """
write("result.txt", "payload")

workflow write(value):
  return value
""".strip()
    report = inspect_source(source, file="runtime-before-workflow.flow")

    assert report.compile_status == "error"
    assert report.compile_error is not None
    assert report.compile_error.code == "reserved-workflow-name"
    assert report.workflow_calls == ()
    assert report.operations == ()
    assert not report.ambiguous_bindings
    assert not report.eligible_for_dry_run
    assert format_json(report) == format_json(
        inspect_source(source, file="runtime-before-workflow.flow")
    )


def test_runtime_workflow_name_is_rejected_before_call_binding() -> None:
    source = """
workflow write(value):
  return value

result = write("payload")
""".strip()
    report = inspect_source(source, file="workflow-after-definition.flow")

    assert report.compile_status == "error"
    assert report.compile_error is not None
    assert report.compile_error.code == "reserved-workflow-name"
    assert report.operations == ()
    assert report.workflow_calls == ()
    assert not report.eligible_for_dry_run
    assert format_json(report) == format_json(
        inspect_source(source, file="workflow-after-definition.flow")
    )


def test_safe_builtin_workflow_name_collision_is_a_compile_error() -> None:
    source = """
result = len([1, 2])

workflow len(value):
  return value
""".strip()
    report = inspect_source(source, file="builtin-before-workflow.flow")

    assert report.compile_status == "error"
    assert report.compile_error is not None
    assert report.compile_error.code == "reserved-workflow-name"
    assert report.operations == ()
    assert report.workflow_calls == ()
    assert not report.eligible_for_dry_run


def test_safe_builtin_workflow_name_is_rejected_before_call_binding() -> None:
    source = """
workflow len(value):
  return value

result = len("payload")
""".strip()
    report = inspect_source(source, file="builtin-after-workflow.flow")

    assert report.compile_status == "error"
    assert report.compile_error is not None
    assert report.compile_error.code == "reserved-workflow-name"
    assert report.operations == ()
    assert report.workflow_calls == ()
    assert not report.eligible_for_dry_run


def test_forward_workflow_composition_remains_a_workflow_call() -> None:
    source = """
workflow outer(value):
  return inner(value)

workflow inner(value):
  return value
""".strip()
    report = inspect_source(source, file="forward-workflow.flow")

    assert report.operations == ()
    assert [
        (call.name, call.line, call.binding)
        for call in report.workflow_calls
    ] == [("inner", 2, "workflow")]
    assert report.warnings == ()
    assert not report.ambiguous_bindings
    assert report.eligible_for_dry_run
    assert format_json(report) == format_json(
        inspect_source(source, file="forward-workflow.flow")
    )


def test_forward_runtime_workflow_collision_is_a_compile_error() -> None:
    source = """
workflow outer(value):
  return write("result.txt", value)

workflow write(path, value):
  return value
""".strip()
    report = inspect_source(source, file="ambiguous-write.flow")

    assert report.compile_status == "error"
    assert report.compile_error is not None
    assert report.compile_error.code == "reserved-workflow-name"
    assert report.operations == ()
    assert report.workflow_calls == ()
    assert not report.ambiguous_bindings
    assert not report.eligible_for_dry_run
    text = format_text(report)
    assert text == format_text(
        inspect_source(source, file="ambiguous-write.flow")
    )
    assert format_json(report) == format_json(
        inspect_source(source, file="ambiguous-write.flow")
    )


def test_forward_safe_builtin_workflow_collision_is_a_compile_error() -> None:
    source = """
workflow outer(value):
  return len(value)

workflow len(value):
  return value
""".strip()
    report = inspect_source(source, file="ambiguous-len.flow")

    assert report.compile_status == "error"
    assert report.compile_error is not None
    assert report.compile_error.code == "reserved-workflow-name"
    assert report.operations == ()
    assert report.workflow_calls == ()
    assert not report.ambiguous_bindings
    assert not report.eligible_for_dry_run
    assert format_json(report) == format_json(
        inspect_source(source, file="ambiguous-len.flow")
    )


def test_nested_workflow_definition_is_a_compile_error() -> None:
    source = """
workflow outer():
  workflow write(value):
    return value

write("result.txt", "payload")
""".strip()
    report = inspect_source(source, file="nested-workflow.flow")

    assert report.compile_status == "error"
    assert report.compile_error is not None
    assert report.compile_error.code == "nested-workflow-definition"
    assert report.workflow_calls == ()
    assert report.operations == ()
    assert not report.ambiguous_bindings
    assert not report.eligible_for_dry_run


def test_callable_workflow_parameter_shadowing_is_a_compile_error() -> None:
    source = """
workflow outer(read):
  return read("payload")
""".strip()
    report = inspect_source(source, file="callable-parameter.flow")

    assert report.compile_status == "error"
    assert report.compile_error is not None
    assert report.compile_error.code == "callable-shadowing-parameter"
    assert report.workflow_calls == ()
    assert report.operations == ()
    assert not report.dynamic_side_effects
    assert not report.eligible_for_dry_run


def test_declarative_direct_and_multiline_pipeline_source_lines() -> None:
    report = inspect_source(
        """
read "input.txt" -> content
result = content
  | grep("ERROR")
  | write("errors.txt")
rm("old.txt")
""".strip(),
        file="lines.flow",
    )

    assert [(operation.name, operation.line) for operation in report.operations] == [
        ("read", 1),
        ("grep", 3),
        ("write", 4),
        ("rm", 5),
    ]
    assert report.destructive_operations[0].name == "rm"
    assert "filesystem-delete" in report.side_effects


def test_safe_python_builtins_are_not_reported_as_operations() -> None:
    report = inspect_source(
        "values = range(3)\nsize = len(values)\nlabel = str(size)\n",
        file="builtins.flow",
    )

    assert report.operations == ()
    assert report.side_effects == ("none",)


def test_inspection_does_not_invoke_side_effects(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source_path = tmp_path / "side-effects.flow"
    source_path.write_text(
        """
write "payload" to "created.txt"
delete "victim.txt"
result = sh("echo should-not-run", timeout=1)
http get "https://example.invalid" -> response
setenv("FLOW_INSPECT_SENTINEL", "changed")
zip_extract("archive.zip", "extracted")
custom_extension.hook()
""".strip(),
        encoding="utf-8",
    )
    victim = tmp_path / "victim.txt"
    victim.write_text("keep", encoding="utf-8")
    calls: list[str] = []

    def forbidden(*_args: object, **_kwargs: object) -> None:
        calls.append("called")
        raise AssertionError("inspection invoked a side effect")

    for name in ("write", "rm", "sh", "http_get", "setenv", "zip_extract"):
        monkeypatch.setattr(runtime, name, forbidden)
    monkeypatch.setattr(extension_loader, "load_extensions", forbidden)
    monkeypatch.setattr(subprocess, "check_output", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    before_environment = dict(os.environ)

    report = inspect_file(source_path)

    assert report.compile_status == "ok"
    assert not calls
    assert victim.read_text(encoding="utf-8") == "keep"
    assert not (tmp_path / "created.txt").exists()
    assert not (tmp_path / "extracted").exists()
    assert dict(os.environ) == before_environment


def test_inspection_does_not_execute_higher_order_callbacks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = """
workflow writes(value):
  write("created.txt", value)

workflow deletes(path):
  rm(path)

workflow runs_process():
  return sh("echo should-not-run", timeout=1)

workflow opens_network():
  return http_get("https://example.invalid", timeout=0.01)

workflow changes_environment():
  return setenv("FLOW_INSPECT_SENTINEL", "changed")

async_map(writes, ["payload"])
parallel_for(deletes, ["victim.txt"])
concurrent_exec([runs_process])
try_catch(opens_network)
ignore_error(changes_environment)
""".strip()
    victim = tmp_path / "victim.txt"
    victim.write_text("keep", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("FLOW_INSPECT_SENTINEL", "original")
    calls: list[str] = []

    def forbidden(*_args: object, **_kwargs: object) -> None:
        calls.append("called")
        raise AssertionError("inspection executed a callback side effect")

    for name in ("write", "rm", "sh", "http_get", "setenv"):
        monkeypatch.setattr(runtime, name, forbidden)
        monkeypatch.setitem(runtime.FLOW_BUILTINS, name, forbidden)
        monkeypatch.setitem(runtime.SAFE_GLOBALS, name, forbidden)
    monkeypatch.setattr(subprocess, "check_output", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)

    report = inspect_source(source, file="higher-order-side-effects.flow")

    assert report.compile_status == "ok"
    assert {
        operation.name
        for operation in report.operations
        if operation.executes_callable
    } == {
        "async_map",
        "concurrent_exec",
        "ignore_error",
        "parallel_for",
        "try_catch",
    }
    assert report.dynamic_side_effects
    assert not report.eligible_for_dry_run
    assert not calls
    assert victim.read_text(encoding="utf-8") == "keep"
    assert not (tmp_path / "created.txt").exists()
    assert os.environ["FLOW_INSPECT_SENTINEL"] == "original"


def test_fresh_cli_inspection_does_not_load_configured_extension(
    tmp_path: Path,
) -> None:
    extension = tmp_path / "exploding_extension.py"
    extension.write_text("raise AssertionError('extension imported')\n", encoding="utf-8")
    workflow = tmp_path / "safe.flow"
    workflow.write_text('result = json_dump({"ok": True})\n', encoding="utf-8")
    environment = dict(os.environ)
    environment["FLOW_EXTENSION_PATH"] = "exploding_extension"
    environment["PYTHONPATH"] = os.pathsep.join(
        [str(tmp_path), environment.get("PYTHONPATH", "")]
    )

    result = subprocess.run(
        [sys.executable, "-m", "flow", "inspect", str(workflow), "--format", "json"],
        capture_output=True,
        check=False,
        env=environment,
        text=True,
    )

    assert result.returncode == 0
    assert json.loads(result.stdout)["compile_status"] == "ok"
    assert "extension imported" not in result.stderr
