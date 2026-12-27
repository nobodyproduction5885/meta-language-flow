import textwrap
from pathlib import Path

import pytest

from flow import runtime
from flow.compiler import CompileError, compile_flow
from flow.workflows import analyze_workflows


def execute_flow(source: str) -> None:
    code = compile_flow(textwrap.dedent(source))
    exec(compile(code, "<test>", "exec"), runtime.SAFE_GLOBALS, {})  # noqa: S102


def test_compile_and_execute(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    input_path = tmp_path / "numbers.txt"
    input_path.write_text("one\ntwo\n")

    flow_source = f"""
    read "{input_path}" -> data
    data | count() -> total
    print(total)
    """
    execute_flow(flow_source)
    captured = capsys.readouterr()
    assert captured.out.strip() == "2"


def test_declarative_list_accepts_quoted_absolute_path(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    (tmp_path / "item.txt").write_text("hello")

    flow_source = f'''
    list "{tmp_path}" matching "*.txt" -> found
    found | count() -> total
    print(total)
    '''
    execute_flow(flow_source)

    captured = capsys.readouterr()
    assert captured.out.strip() == "1"


def test_declarative_print_accepts_quoted_absolute_path(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    execute_flow(f'print "{tmp_path}"')

    captured = capsys.readouterr()
    assert captured.out.strip() == str(tmp_path)


def test_compile_pipeline_contains_pipe() -> None:
    code = compile_flow("value | count()")
    assert "__pipe(" in code


def test_compiled_code_uses_runtime_allowlist_without_import() -> None:
    code = compile_flow("print('hello')")
    assert "import" not in code
    assert "__import__" not in runtime.SAFE_GLOBALS["__builtins__"]


def test_python_import_is_not_available_to_flow_code() -> None:
    with pytest.raises(CompileError, match="does not name a defined workflow"):
        compile_flow("__import__('os')")


def test_compile_error_for_bad_indent() -> None:
    with pytest.raises(CompileError):
        compile_flow("  bad indent\n   print 'oops'")


def test_declarative_run_command(tmp_path: Path) -> None:
    script = tmp_path / "script.flow"
    script.write_text("run \"echo hello\" capture -> output\n")
    execute_flow(script.read_text())


def test_pipeline_write_stage(tmp_path: Path) -> None:
    input_path = tmp_path / "input.txt"
    output_path = tmp_path / "output.txt"
    input_path.write_text("one\ntwo\n")

    flow_source = f'''
    read "{input_path}" -> data
    data | grep("two") | write("{output_path}")
    '''
    execute_flow(flow_source)

    assert output_path.read_text() == "two"


def test_declarative_http_json_uses_runtime_parameter(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, object] = {}

    def fake_http_post(url: str, json_data: object = None) -> dict[str, object]:
        captured["url"] = url
        captured["json_data"] = json_data
        return {"status": 201}

    monkeypatch.setitem(runtime.FLOW_BUILTINS, "http_post", fake_http_post)
    monkeypatch.setitem(runtime.SAFE_GLOBALS, "http_post", fake_http_post)

    execute_flow('http post "https://example.com" json {"ok": True} -> response')

    assert captured == {"url": "https://example.com", "json_data": {"ok": True}}


def test_compiler_rejects_analysis_for_different_source() -> None:
    analysis = analyze_workflows('workflow stable_workflow():\n  return "ok"\n')

    with pytest.raises(CompileError, match="does not match the source"):
        compile_flow(
            "workflow read(value):\n  return value\n",
            analysis=analysis,
        )
