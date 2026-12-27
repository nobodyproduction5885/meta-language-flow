from __future__ import annotations

import zipfile
from pathlib import Path

import pytest

from flow.cli import run_file
from flow.compiler import CompileError, compile_flow
from flow.inspection import format_json, format_text, inspect_file
from flow.runtime import SAFE_GLOBALS

CORE_EXAMPLES = Path(__file__).resolve().parents[1] / "examples" / "core"
EXECUTED_CORE_EXAMPLES = {
    "archive_roundtrip.flow",
    "conditional_file.flow",
    "csv_transform.flow",
    "file_inventory.flow",
    "json_report.flow",
    "log_report.flow",
    "shell_report.flow",
    "workflow_composition.flow",
}


def _execute(source: str) -> dict[str, object]:
    compiled = compile_flow(source)
    namespace = dict(SAFE_GLOBALS)
    exec(compile(compiled, "<test>", "exec"), namespace, namespace)  # noqa: S102
    return namespace


def _copy_core_example(name: str, tmp_path: Path) -> Path:
    target = tmp_path / name
    target.write_text((CORE_EXAMPLES / name).read_text(encoding="utf-8"), encoding="utf-8")
    return target


def test_multiline_pipeline_compiles_and_executes() -> None:
    source = """
items = [1, 2, 3]
result = items
  | count()
"""
    namespace = _execute(source)
    assert namespace["result"] == 3


def test_pipeline_continuation_requires_indentation() -> None:
    with pytest.raises(CompileError, match="must be indented"):
        compile_flow('content = "value"\n| count()\n')


def test_pipeline_continuation_requires_a_starting_value() -> None:
    with pytest.raises(CompileError, match="no previous expression"):
        compile_flow("  | count()\n")


def test_pipeline_continuation_ignores_intervening_comment() -> None:
    namespace = _execute(
        "content = [1, 2]\nresult = content\n# keep this readable\n  | count()\n"
    )
    assert namespace["result"] == 2


def test_comment_does_not_hide_orphaned_pipeline_continuation() -> None:
    with pytest.raises(CompileError, match="no previous expression"):
        compile_flow("# no starting value\n  | count()\n")


def test_workflow_definition_compiles_and_executes() -> None:
    source = """
workflow item_count(items):
  return items | count()

result = item_count(["one", "two"])
"""
    namespace = _execute(source)
    assert namespace["result"] == 2


def test_workflow_can_call_another_workflow() -> None:
    namespace = _execute(
        """
workflow summarize(items):
  return item_count(items)

workflow item_count(items):
  return items | count()

result = summarize(["one", "two", "three"])
"""
    )
    assert namespace["result"] == 3


@pytest.mark.parametrize(
    ("source", "message"),
    [
        ("workflow class(value):\n  return value\n", "reserved by Python"),
        ("workflow valid(for):\n  return for\n", "Invalid workflow parameter"),
    ],
)
def test_workflow_identifiers_reject_python_keywords(source: str, message: str) -> None:
    with pytest.raises(CompileError, match=message):
        compile_flow(source)


def test_duplicate_workflow_definition_is_rejected() -> None:
    source = """
workflow label():
  return "first"

workflow label():
  return "second"

result = label()
"""

    with pytest.raises(CompileError, match="duplicates the definition"):
        compile_flow(source)


@pytest.mark.parametrize(
    ("invocation", "message"),
    [
        ("needs()", r"missing required argument"),
        ("needs(1, 2)", r"accepts 1 argument"),
    ],
)
def test_workflow_invalid_argument_counts_are_compile_errors(
    invocation: str,
    message: str,
) -> None:
    source = f"""
workflow needs(value):
  return value

result = {invocation}
"""
    with pytest.raises(CompileError, match=message):
        compile_flow(source)


def test_workflow_parameters_reject_defaults_until_contract_is_defined() -> None:
    with pytest.raises(CompileError, match="Invalid workflow parameter"):
        compile_flow("workflow example(value=1):\n  return value\n")


def test_all_core_examples_compile() -> None:
    examples = sorted(CORE_EXAMPLES.glob("*.flow"))
    assert examples
    assert {example.name for example in examples} == EXECUTED_CORE_EXAMPLES
    for example in examples:
        compiled = compile_flow(example.read_text(encoding="utf-8"))
        compile(compiled, str(example), "exec")


def test_all_core_examples_have_deterministic_inspection() -> None:
    for example in sorted(CORE_EXAMPLES.glob("*.flow")):
        report = inspect_file(example)
        assert report.compile_status == "ok"
        assert not report.dynamic_side_effects
        assert not report.ambiguous_bindings
        assert all("unknown operation" not in warning for warning in report.warnings)
        assert report.eligible_for_dry_run
        assert format_text(report) == format_text(inspect_file(example))
        assert format_json(report) == format_json(inspect_file(example))


def test_json_report_executes_in_temporary_directory(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    example = _copy_core_example("json_report.flow", tmp_path)
    monkeypatch.chdir(tmp_path)

    run_file(str(example))

    assert (tmp_path / "report.json").read_text(encoding="utf-8") == (
        '{\n  "status": "ok",\n  "processed": 3\n}'
    )


def test_file_inventory_executes_in_temporary_directory(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    example = _copy_core_example("file_inventory.flow", tmp_path)
    monkeypatch.chdir(tmp_path)

    run_file(str(example))

    assert (tmp_path / "workflow-files.txt").read_text(encoding="utf-8") == example.name


def test_log_report_executes_with_temporary_fixture(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    example = _copy_core_example("log_report.flow", tmp_path)
    (tmp_path / "server.log").write_text(
        "INFO boot\nERROR first\nWARNING retry\nERROR second\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)

    run_file(str(example))

    assert (tmp_path / "reports" / "errors.txt").read_text(encoding="utf-8") == (
        "ERROR first\nERROR second"
    )


def test_csv_transform_executes_with_temporary_fixture(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    example = _copy_core_example("csv_transform.flow", tmp_path)
    (tmp_path / "inventory.csv").write_text(
        "name,quantity\nalpha,2\nbeta,1\ngamma,3\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)

    run_file(str(example))

    assert (tmp_path / "selected.csv").read_text(encoding="utf-8") == (
        "name,quantity\nalpha,2\ngamma,3\n"
    )


def test_workflow_composition_executes_in_temporary_directory(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    example = _copy_core_example("workflow_composition.flow", tmp_path)
    monkeypatch.chdir(tmp_path)

    run_file(str(example))

    assert (tmp_path / "workflow-output.txt").read_text(encoding="utf-8") == (
        "item:flow-core"
    )


def test_conditional_file_executes_with_temporary_fixture(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    example = _copy_core_example("conditional_file.flow", tmp_path)
    (tmp_path / "input.txt").write_text("payload", encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    run_file(str(example), allow_destructive=True)

    assert (tmp_path / "conditional-output.txt").read_text(encoding="utf-8") == (
        "payload handled"
    )


def test_archive_roundtrip_executes_in_temporary_directory(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    example = _copy_core_example("archive_roundtrip.flow", tmp_path)
    monkeypatch.chdir(tmp_path)

    run_file(str(example))

    assert (tmp_path / "archive-result.txt").read_text(encoding="utf-8") == (
        "archive payload"
    )
    assert (tmp_path / "restored" / "payload.txt").read_text(encoding="utf-8") == (
        "archive payload"
    )
    with zipfile.ZipFile(tmp_path / "bundle.zip") as archive:
        assert archive.namelist() == ["payload.txt"]


def test_shell_report_executes_with_bounded_deterministic_command(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    example = _copy_core_example("shell_report.flow", tmp_path)
    monkeypatch.chdir(tmp_path)

    run_file(str(example))

    assert (tmp_path / "shell-output.txt").read_text(encoding="utf-8") == "flow-core\n"
