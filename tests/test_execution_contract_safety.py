from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from flow import cli, runtime
from flow.authoring import public_identity
from flow.planning import format_json, format_text, plan_file, plan_source

PROJECT_ROOT = Path(__file__).resolve().parents[1]
CORE_EXAMPLES = tuple(sorted((PROJECT_ROOT / "examples" / "core").glob("*.flow")))
FIXTURE_ROOT = PROJECT_ROOT / "tests" / "fixtures" / "execution_contract"
FOCUSED_FIXTURES = tuple(sorted(FIXTURE_ROOT.glob("*.flow")))
PLANNED_FILES = (*CORE_EXAMPLES, *FOCUSED_FIXTURES)
WORKFLOW_COMPILE_FAILURE_FIXTURES = frozenset(
    {
        "ambiguous_reachable_destructive_workflow.flow",
        "ambiguous_runtime_workflow_destructive.flow",
        "reachable_destructive_cycle.flow",
        "safe_builtin_workflow_collision.flow",
        "unknown_operation.flow",
        "unreachable_destructive_cycle.flow",
    }
)


def _is_compile_failure(path: Path) -> bool:
    return path.name == "compile_failure.flow" or (
        path.name in WORKFLOW_COMPILE_FAILURE_FIXTURES
    )


def _single_trailing_newline(payload: bytes) -> None:
    assert payload.endswith(b"\n")
    assert not payload.endswith(b"\n\n")


def _invoke_plan_cli(
    arguments: list[str], capsys: pytest.CaptureFixture[str]
) -> tuple[int, bytes]:
    try:
        cli.main(arguments)
    except SystemExit as error:
        status = 0 if error.code is None else int(error.code)
    else:
        status = 0
    captured = capsys.readouterr()
    return status, captured.out.encode("utf-8")


def _plan_payload(path: Path) -> dict[str, object]:
    return json.loads(format_json(plan_file(path)))


def _steps(payload: dict[str, object]) -> list[dict[str, object]]:
    steps = payload["steps"]
    assert isinstance(steps, list)
    assert all(isinstance(step, dict) for step in steps)
    return steps


def test_execution_contract_fixture_inventory_is_complete() -> None:
    assert len(CORE_EXAMPLES) == 8
    assert {path.name for path in FOCUSED_FIXTURES} == {
        "acknowledged_destructive.flow",
        "ambiguous_reachable_destructive_workflow.flow",
        "ambiguous_runtime_workflow_destructive.flow",
        "archive_extract.flow",
        "blocked_destructive.flow",
        "compile_failure.flow",
        "delete.flow",
        "direct_destructive_workflow.flow",
        "dynamic_callback.flow",
        "environment_mutation.flow",
        "harmless_before_destructive.flow",
        "literal_collections.flow",
        "move.flow",
        "omitted_arguments.flow",
        "reachable_destructive_cycle.flow",
        "safe_builtin_workflow_collision.flow",
        "scalar_literals.flow",
        "shell.flow",
        "simulated_destructive_direct.flow",
        "simulated_destructive_legacy.flow",
        "simulated_legacy_operation.flow",
        "transitive_destructive_workflow.flow",
        "uncalled_destructive_workflow.flow",
        "unknown_operation.flow",
        "unreachable_destructive_cycle.flow",
        "unresolved_expression.flow",
        "unresolved_variable.flow",
        "write.flow",
    }


@pytest.mark.parametrize("path", PLANNED_FILES, ids=lambda path: path.name)
@pytest.mark.parametrize("output_format", ("text", "json"))
def test_plan_output_is_repeatable_and_dry_run_byte_identical(
    path: Path,
    output_format: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    formatter = format_json if output_format == "json" else format_text
    first_report = replace(plan_file(path), file=public_identity(path.as_posix()))
    second_report = replace(plan_file(path), file=public_identity(path.as_posix()))
    first = formatter(first_report).encode("utf-8")
    second = formatter(second_report).encode("utf-8")
    _single_trailing_newline(first)
    assert first == second

    format_arguments = ["--format", output_format]
    plan_status, plan_first = _invoke_plan_cli(
        ["plan", str(path), *format_arguments], capsys
    )
    repeated_plan_status, plan_second = _invoke_plan_cli(
        ["plan", str(path), *format_arguments], capsys
    )
    dry_run_status, dry_run_first = _invoke_plan_cli(
        ["run", str(path), "--dry-run", *format_arguments], capsys
    )
    repeated_dry_run_status, dry_run_second = _invoke_plan_cli(
        ["run", str(path), "--dry-run", *format_arguments], capsys
    )

    expected_status = 1 if _is_compile_failure(path) else 0
    assert (
        plan_status,
        repeated_plan_status,
        dry_run_status,
        repeated_dry_run_status,
    ) == (expected_status,) * 4
    assert plan_first == plan_second == dry_run_first == dry_run_second == first
    _single_trailing_newline(plan_first)

    if output_format == "json":
        payload = json.loads(plan_first)
        rendered = json.dumps(payload, indent=2, sort_keys=True).encode("utf-8") + b"\n"
        assert rendered == plan_first
        assert payload["execution_performed"] is False
        assert payload["operating_system_sandbox"] is False


@pytest.mark.parametrize(
    (
        "fixture_name",
        "expected",
    ),
    [
        (
            "write.flow",
            ("operation", "write", "filesystem-write", False, True, "none", False),
        ),
        (
            "delete.flow",
            ("operation", "rm", "filesystem-delete", False, True, "proven", True),
        ),
        (
            "move.flow",
            ("operation", "mv", "filesystem-delete", False, True, "proven", True),
        ),
        (
            "shell.flow",
            ("operation", "sh", "process", False, True, "none", False),
        ),
        (
            "archive_extract.flow",
            ("operation", "zip_extract", "archive-read", False, True, "none", False),
        ),
        (
            "environment_mutation.flow",
            ("operation", "setenv", "environment-write", False, True, "none", False),
        ),
        (
            "dynamic_callback.flow",
            ("operation", "async_map", "none", True, False, "none", False),
        ),
        (
            "simulated_legacy_operation.flow",
            ("simulated-call", "db_connect", None, False, False, "none", False),
        ),
    ],
)
def test_focused_steps_preserve_effect_and_acknowledgement_policy(
    fixture_name: str,
    expected: tuple[str, str | None, str | None, bool, bool, str, bool],
) -> None:
    (
        step_type,
        operation,
        side_effect,
        dynamic,
        complete,
        destructive_status,
        acknowledgement_required,
    ) = expected
    payload = _plan_payload(FIXTURE_ROOT / fixture_name)
    steps = _steps(payload)
    step = next(
        candidate
        for candidate in steps
        if candidate["type"] == step_type and candidate["operation"] == operation
    )

    assert payload["plan_complete"] is complete
    assert payload["destructive_acknowledgement_required"] is acknowledgement_required
    assert step["dynamic_callback_effects"] is dynamic
    assert step["destructive_status"] == destructive_status
    if side_effect is not None:
        assert side_effect in step["side_effects"]


def test_nested_workflow_is_a_source_aware_compile_error() -> None:
    source = """\
workflow outer():
  workflow local(value):
    return value

write "payload" to "result.txt"
"""
    payload = json.loads(format_json(plan_source(source, file="nested.flow")))
    assert payload["compile_status"] == "error"
    assert payload["steps"] == []
    diagnostic = payload["diagnostics"][0]
    assert diagnostic["code"] == "nested-workflow-definition"
    assert diagnostic["line"] == 2
    assert "top level" in diagnostic["message"]
    assert payload["plan_complete"] is False


@pytest.mark.parametrize(
    ("fixture_name", "diagnostic_code"),
    [
        ("ambiguous_runtime_workflow_destructive.flow", "reserved-workflow-name"),
        ("ambiguous_reachable_destructive_workflow.flow", "reserved-workflow-name"),
        ("safe_builtin_workflow_collision.flow", "reserved-workflow-name"),
        ("unknown_operation.flow", "undefined-workflow"),
        ("reachable_destructive_cycle.flow", "recursive-workflow-cycle"),
        ("unreachable_destructive_cycle.flow", "recursive-workflow-cycle"),
    ],
)
def test_strict_workflow_fixture_errors_are_source_aware_and_non_executable(
    fixture_name: str,
    diagnostic_code: str,
) -> None:
    payload = _plan_payload(FIXTURE_ROOT / fixture_name)

    assert payload["compile_status"] == "error"
    assert payload["steps"] == []
    assert payload["execution_eligible"] is False
    diagnostic = payload["diagnostics"][0]
    assert diagnostic["code"] == diagnostic_code
    assert diagnostic["line"] >= 1
    assert diagnostic["source"]


def test_plan_and_dry_run_do_not_reach_runtime_or_external_side_effects(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    workflow = tmp_path / "all-side-effects.flow"
    workflow.write_text(
        """\
write("created.txt", "payload")
append("append.txt", "payload")
rm("victim.txt")
mv("source.txt", "moved.txt")
sh("echo should-not-run", timeout=1)
http_get("https://example.invalid")
http_post("https://example.invalid", {"payload": True})
setenv("FLOW_EXECUTION_CONTRACT_SENTINEL", "changed")
zip_extract("archive.zip", "zip-output")
tar_extract("archive.tar", "tar-output")
workflow callback(value):
  return write("callback.txt", value)
async_map(callback, ["payload"])
unregistered_extension.hook()
""",
        encoding="utf-8",
    )
    victim = tmp_path / "victim.txt"
    source = tmp_path / "source.txt"
    victim.write_text("preserve", encoding="utf-8")
    source.write_text("preserve", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("FLOW_EXECUTION_CONTRACT_SENTINEL", "unchanged")

    calls: list[str] = []

    def forbidden(*_args: object, **_kwargs: object) -> None:
        calls.append("side effect")
        raise AssertionError("planning invoked runtime behavior")

    runtime_names = (
        "write",
        "append",
        "rm",
        "mv",
        "sh",
        "http_get",
        "http_post",
        "setenv",
        "zip_extract",
        "tar_extract",
        "async_map",
    )
    for name in runtime_names:
        monkeypatch.setattr(runtime, name, forbidden)
        monkeypatch.setitem(runtime.FLOW_BUILTINS, name, forbidden)
        monkeypatch.setitem(runtime.SAFE_GLOBALS, name, forbidden)
    monkeypatch.setattr(cli.ExtensionManager, "discover_selected", forbidden)
    monkeypatch.setattr(cli.ExtensionManager, "register_selected", forbidden)
    monkeypatch.setattr(subprocess, "run", forbidden)
    monkeypatch.setattr(subprocess, "check_output", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    safe_globals_before = dict(runtime.SAFE_GLOBALS)
    environment_before = dict(os.environ)

    for arguments in (
        ["plan", str(workflow), "--format", "json"],
        ["run", str(workflow), "--dry-run", "--format", "json"],
    ):
        status, output = _invoke_plan_cli(arguments, capsys)
        assert status == 0
        assert json.loads(output)["execution_performed"] is False

    assert calls == []
    assert dict(runtime.SAFE_GLOBALS) == safe_globals_before
    assert dict(os.environ) == environment_before
    assert victim.read_text(encoding="utf-8") == "preserve"
    assert source.read_text(encoding="utf-8") == "preserve"
    assert not any(
        (tmp_path / name).exists()
        for name in ("created.txt", "append.txt", "moved.txt", "callback.txt")
    )
    assert not (tmp_path / "zip-output").exists()
    assert not (tmp_path / "tar-output").exists()


def test_plan_and_dry_run_read_metadata_without_activating_extensions(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    module_name = "execution_contract_exploding_extension"
    workflow = tmp_path / "workflow.flow"
    workflow.write_text('write "payload" to "created.txt"\n', encoding="utf-8")
    (tmp_path / "flow.toml").write_text(
        f'''\
[env]
FLOW_EXECUTION_CONTRACT_CONFIG = "base"

[extensions]
modules = ["{module_name}"]

[profiles.planning.env]
FLOW_EXECUTION_CONTRACT_CONFIG = "profile"
''',
        encoding="utf-8",
    )
    (tmp_path / f"{module_name}.py").write_text(
        "raise AssertionError('planning imported an extension')\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.setenv("FLOW_PROFILE", "planning")
    monkeypatch.setenv("FLOW_EXTENSION_PATH", module_name)
    monkeypatch.setenv("FLOW_EXECUTION_CONTRACT_CONFIG", "caller")
    monkeypatch.delitem(sys.modules, module_name, raising=False)

    calls: list[str] = []

    def forbidden(*_args: object, **_kwargs: object) -> None:
        calls.append("activation")
        raise AssertionError("planning activated project configuration or extensions")

    monkeypatch.setattr(cli.FlowProjectConfig, "activation", forbidden)
    monkeypatch.setattr(cli.ExtensionManager, "discover_selected", forbidden)
    monkeypatch.setattr(cli.ExtensionManager, "register_selected", forbidden)
    environment_before = dict(os.environ)

    for arguments in (
        ["plan", str(workflow), "--format", "json"],
        ["run", str(workflow), "--dry-run", "--format", "json"],
    ):
        status, output = _invoke_plan_cli(arguments, capsys)
        assert status == 0
        payload = json.loads(output)
        assert payload["plan_complete"] is False
        assert payload["execution_eligible"] is False
        assert any("extension metadata unavailable" in warning for warning in payload["warnings"])

    assert calls == []
    assert module_name not in sys.modules
    assert dict(os.environ) == environment_before
    assert not (tmp_path / "created.txt").exists()
