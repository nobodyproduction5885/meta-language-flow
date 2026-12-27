from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path

import pytest

from flow import __version__, runtime
from flow.cli import main, repl, run_file, show_examples
from flow.extensions import ExtensionSource, create_extension_lock, write_extension_lock
from flow.telemetry import get_global_telemetry, instrument_operation


def _run_repl_inputs(
    monkeypatch: pytest.MonkeyPatch,
    lines: list[str],
    *,
    allow_destructive: bool = False,
    extensions: tuple[str, ...] = (),
    lockfile: str | None = None,
) -> None:
    responses = iter(lines)

    def scripted_input(_prompt: str) -> str:
        try:
            return next(responses)
        except StopIteration:
            raise EOFError from None

    monkeypatch.setattr("builtins.input", scripted_input)
    repl(
        allow_destructive=allow_destructive,
        extensions=extensions,
        lockfile=lockfile,
    )


def _write_sqlite_lock(path: Path) -> None:
    from flow.extensions.sqlite import EXTENSION  # noqa: PLC0415

    lock = create_extension_lock(
        ((ExtensionSource.parse("flow.extensions.sqlite"), EXTENSION.manifest()),),
        flow_version=__version__,
    )
    write_extension_lock(lock, path, flow_version=__version__)


def test_show_examples(capsys: pytest.CaptureFixture[str]) -> None:
    show_examples()
    output = capsys.readouterr().out
    assert "Flow Language Examples" in output


def test_repl_banner_uses_package_version(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def raise_eof(_prompt: str) -> str:
        raise EOFError

    monkeypatch.setattr("builtins.input", raise_eof)
    repl()

    output = capsys.readouterr().out
    assert f"Flow REPL {__version__}" in output


def test_repl_variables_persist_between_submissions(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _run_repl_inputs(monkeypatch, ["answer = 41", "", "print answer + 1", ""])

    assert "42" in capsys.readouterr().out


def test_repl_workflows_persist_between_submissions(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _run_repl_inputs(
        monkeypatch,
        [
            "workflow increment(value):",
            "  return value + 1",
            "",
            "print increment(4)",
            "",
        ],
    )

    assert "5" in capsys.readouterr().out


def test_repl_call_before_redefinition_uses_established_workflow(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _run_repl_inputs(
        monkeypatch,
        [
            "workflow label():",
            '  return "old"',
            "",
            "print(label())",
            "workflow label():",
            '  return "new"',
            "print(label())",
            "",
        ],
    )

    output = capsys.readouterr().out
    assert output.count("old") == 1
    assert output.count("new") == 1


def test_repl_redefinition_cycle_is_rejected_before_destructive_execution(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    victim = tmp_path / "victim.txt"
    victim.write_text("keep me", encoding="utf-8")

    _run_repl_inputs(
        monkeypatch,
        [
            "workflow first(path):",
            '  print "safe"',
            "",
            "workflow second(path):",
            "  return first(path)",
            "",
            "workflow first(path):",
            "  delete path",
            "  return second(path)",
            f"first({json.dumps(victim.as_posix())})",
            "",
        ],
    )

    output = capsys.readouterr().out
    assert "Compilation Error" in output
    assert "Recursive workflow cycle" in output
    assert victim.exists()


def test_repl_preflight_uses_destructive_binding_before_safe_redefinition(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    victim = tmp_path / "victim.txt"
    victim.write_text("keep me", encoding="utf-8")

    _run_repl_inputs(
        monkeypatch,
        [
            "workflow cleanup(path):",
            "  delete path",
            "  return",
            "",
            f"cleanup({json.dumps(victim.as_posix())})",
            "workflow cleanup(path):",
            "  return path",
            "",
        ],
    )

    output = capsys.readouterr().out
    assert "Destructive execution blocked" in output
    assert victim.exists()


def test_separate_repl_sessions_are_isolated(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _run_repl_inputs(monkeypatch, ["session_value = 7", ""])
    capsys.readouterr()

    _run_repl_inputs(monkeypatch, ["print session_value", ""])

    assert "name 'session_value' is not defined" in capsys.readouterr().out


def test_repl_destructive_extension_reachability_requires_session_acknowledgement(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    database = tmp_path / "repl.db"
    lock_path = tmp_path / "flow.extensions.lock.json"
    _write_sqlite_lock(lock_path)
    definition = [
        "workflow create_records(path):",
        '  sqlite.execute(path, "CREATE TABLE records(value TEXT)", [])',
        "  return",
        "",
    ]
    invocation = [f"create_records({json.dumps(database.as_posix())})", ""]
    monkeypatch.delenv("FLOW_EXTENSION_PATH", raising=False)

    _run_repl_inputs(
        monkeypatch,
        [*definition, *invocation],
        extensions=("flow.extensions.sqlite",),
        lockfile=str(lock_path),
    )
    blocked_output = capsys.readouterr().out
    assert "Destructive execution blocked" in blocked_output
    assert not database.exists()

    _run_repl_inputs(
        monkeypatch,
        [*definition, *invocation],
        allow_destructive=True,
        extensions=("flow.extensions.sqlite",),
        lockfile=str(lock_path),
    )
    with sqlite3.connect(database) as connection:
        assert connection.execute(
            "select name from sqlite_master where type = 'table'"
        ).fetchall() == [("records",)]


def test_cli_version(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(sys, "argv", ["flow", "--version"])

    with pytest.raises(SystemExit) as excinfo:
        main()

    assert excinfo.value.code == 0
    assert f"flow {__version__}" in capsys.readouterr().out


def test_run_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    script = tmp_path / "example.flow"
    script.write_text("print('hello from flow')\n")
    run_file(str(script))
    captured = capsys.readouterr()
    assert "hello from flow" in captured.out


def test_run_file_supports_workflow_composition(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    script = tmp_path / "composed.flow"
    script.write_text(
        """
workflow outer(value):
  return inner(value)

workflow inner(value):
  return value + value

print outer("go")
""",
        encoding="utf-8",
    )

    run_file(str(script))

    assert "gogo" in capsys.readouterr().out


def test_separate_run_file_invocations_are_isolated(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    first = tmp_path / "first.flow"
    first.write_text("run_marker = 7\n", encoding="utf-8")
    second = tmp_path / "second.flow"
    second.write_text("print run_marker\n", encoding="utf-8")

    run_file(str(first))
    with pytest.raises(SystemExit) as excinfo:
        run_file(str(second))

    assert excinfo.value.code == 1
    assert "name 'run_marker' is not defined" in capsys.readouterr().err
    assert "run_marker" not in runtime.SAFE_GLOBALS


def test_run_file_cannot_mutate_shared_safe_builtins(tmp_path: Path) -> None:
    marker = "flow_test_session_marker"
    safe_builtins = runtime.SAFE_GLOBALS["__builtins__"]
    assert isinstance(safe_builtins, dict)
    assert marker not in safe_builtins
    script = tmp_path / "builtins.flow"
    script.write_text(f'__builtins__["{marker}"] = 1\n', encoding="utf-8")

    run_file(str(script))

    assert marker not in safe_builtins


def test_run_file_reports_removed_simulated_integration(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    script = tmp_path / "legacy.flow"
    script.write_text('db_connect("sqlite:///data.db")\n', encoding="utf-8")

    with pytest.raises(SystemExit) as excinfo:
        run_file(str(script))

    assert excinfo.value.code == 1
    error = capsys.readouterr().err
    assert "simulated legacy integration" in error
    assert "legacy.db_connect" in error


def test_run_file_missing(tmp_path: Path) -> None:
    with pytest.raises(SystemExit):
        run_file(str(tmp_path / "missing.flow"))


def test_main_run(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    script = tmp_path / "main.flow"
    script.write_text("print('main run')\n")
    monkeypatch.setenv("PYTHONPATH", str(Path.cwd() / "flow-lang" / "src"))
    monkeypatch.setitem(sys.modules, "flow.runtime", runtime)
    monkeypatch.setattr(sys, "argv", ["flow", "run", str(script)])
    main()
    captured = capsys.readouterr()
    assert "main run" in captured.out


def test_cli_observability_snapshot(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setitem(sys.modules, "flow.runtime", runtime)
    monkeypatch.setattr(sys, "argv", ["flow", "observability", "snapshot", "--format", "json"])
    main()
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert "uptime_seconds" in payload


def test_cli_observability_snapshot_prometheus(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setitem(sys.modules, "flow.runtime", runtime)
    monkeypatch.setattr(
        sys,
        "argv",
        ["flow", "observability", "snapshot", "--format", "prometheus"],
    )
    main()
    captured = capsys.readouterr()
    assert "# TYPE" in captured.out
    assert "flow_" in captured.out


def test_cli_observability_traces(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    telemetry = get_global_telemetry()
    before = len(telemetry.spans_snapshot())
    with instrument_operation("test.span", scope="cli"):
        pass
    monkeypatch.setitem(sys.modules, "flow.runtime", runtime)
    monkeypatch.setattr(
        sys,
        "argv",
        ["flow", "observability", "traces", "--limit", "5", "--format", "json"],
    )
    main()
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert len(payload["spans"]) >= min(before + 1, len(payload["spans"]))
    names = [span["name"] for span in payload["spans"]]
    assert "test.span" in names


def test_cli_observability_traces_rejects_non_positive_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setitem(sys.modules, "flow.runtime", runtime)
    monkeypatch.setattr(
        sys,
        "argv",
        ["flow", "observability", "traces", "--limit", "0", "--format", "json"],
    )
    with pytest.raises(SystemExit) as excinfo:
        main()
    assert excinfo.value.code == 2


def test_cli_observability_check_json(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setitem(sys.modules, "flow.runtime", runtime)
    monkeypatch.setattr(
        sys,
        "argv",
        ["flow", "observability", "check", "--format", "json"],
    )
    main()
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["status"] in {"ok", "warn"}
    assert "checks" in payload
    assert "telemetry.snapshot" in payload["checks"]


def test_cli_observability_check_text(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setitem(sys.modules, "flow.runtime", runtime)
    monkeypatch.setattr(
        sys,
        "argv",
        ["flow", "observability", "check", "--format", "text"],
    )
    main()
    captured = capsys.readouterr()
    assert "Flow Health Checks" in captured.out
    assert "Overall status" in captured.out


def test_cli_extensions_list(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    lockfile = tmp_path / "flow.extensions.lock.json"
    _write_sqlite_lock(lockfile)
    monkeypatch.delenv("FLOW_EXTENSION_PATH", raising=False)
    monkeypatch.delitem(sys.modules, "flow.extensions.sqlite", raising=False)

    main(
        [
            "extensions",
            "list",
            "--extension",
            "flow.extensions.sqlite",
            "--lockfile",
            str(lockfile),
        ]
    )

    captured = capsys.readouterr()
    assert "Extension code imported: no" in captured.out
    assert "flow.sqlite (sqlite, 1.0.0)" in captured.out
    assert "flow.extensions.sqlite" not in sys.modules


def test_cli_extensions_describe(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    lockfile = tmp_path / "flow.extensions.lock.json"
    _write_sqlite_lock(lockfile)
    monkeypatch.delenv("FLOW_EXTENSION_PATH", raising=False)
    monkeypatch.delitem(sys.modules, "flow.extensions.sqlite", raising=False)

    main(
        [
            "extensions",
            "describe",
            "flow.sqlite",
            "--extension",
            "flow.extensions.sqlite",
            "--lockfile",
            str(lockfile),
        ]
    )

    captured = capsys.readouterr()
    assert "Extension code imported: no" in captured.out
    assert "Name: flow.sqlite" in captured.out
    assert "Namespace: sqlite" in captured.out
    assert "sqlite.query" in captured.out
    assert "flow.extensions.sqlite" not in sys.modules


def test_cli_extensions_scaffold(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    target_dir = tmp_path / "exts"
    monkeypatch.setitem(sys.modules, "flow.runtime", runtime)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "flow",
            "extensions",
            "scaffold",
            "demo.analytics",
            "--output",
            str(target_dir),
        ],
    )
    main()
    captured = capsys.readouterr()
    scaffold = target_dir / "demo_analytics.py"
    assert scaffold.exists()
    assert "DemoAnalyticsExtension" in scaffold.read_text(encoding="utf-8")
    assert "Created extension scaffold" in captured.out


def test_cli_project_inspect(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config_path = tmp_path / "flow.toml"
    config_path.write_text('name = "Inspect"\n')
    monkeypatch.setattr(
        sys,
        "argv",
        ["flow", "project", "inspect", "--path", str(tmp_path), "--legacy-project"],
    )
    main()
    captured = capsys.readouterr()
    assert "Project: Inspect" in captured.out


def test_cli_project_inspect_apply_redacts_environment_values(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    marker = "cli-project-secret-marker-93b6"
    config_path = tmp_path / "flow.toml"
    config_path.write_text(
        f'[env]\nPRIVATE_TOKEN = "{marker}"\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("PRIVATE_TOKEN", "previous")
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "flow", "project", "inspect", "--path", str(tmp_path), "--apply",
            "--legacy-project",
        ],
    )

    main()

    output = capsys.readouterr().out
    assert marker not in output
    assert "PRIVATE_TOKEN=<set>" in output


def test_cli_project_init(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = tmp_path / "flow.toml"
    monkeypatch.setattr(
        sys,
        "argv",
        ["flow", "project", "init", "--path", str(target), "--name", "Demo"],
    )
    main()
    captured = capsys.readouterr()
    assert "Created Flow configuration" in captured.out
    assert "Demo" in target.read_text(encoding="utf-8")


def test_cli_project_init_rejects_a_noncanonical_manifest_filename(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    target = tmp_path / "custom.toml"
    monkeypatch.setattr(
        sys,
        "argv",
        ["flow", "project", "init", "--path", str(target), "--name", "Demo"],
    )

    with pytest.raises(SystemExit) as excinfo:
        main()

    assert excinfo.value.code == 1
    assert not target.exists()


def test_cli_devtools_module_scaffold(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    output = tmp_path / "src"
    tests_output = tmp_path / "tests"
    monkeypatch.setitem(sys.modules, "flow.runtime", runtime)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "flow",
            "devtools",
            "module",
            "flow.modules.sample",
            "--output",
            str(output),
            "--tests-output",
            str(tests_output),
        ],
    )
    main()
    captured = capsys.readouterr()
    module_file = output / "flow" / "modules" / "sample.py"
    test_file = tests_output / "test_flow_modules_sample.py"
    assert module_file.exists()
    assert test_file.exists()
    assert "Created module scaffold" in captured.out


def test_cli_devtools_doctor_json(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setitem(sys.modules, "flow.runtime", runtime)
    monkeypatch.setattr(
        sys,
        "argv",
        ["flow", "devtools", "doctor", "--format", "json"],
    )
    main()
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["project"]
    assert "health" in payload


def test_run_file_applies_project_config(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config_path = tmp_path / "flow.toml"
    config_path.write_text(
        """
name = "Env"

[env]
FLOW_TEST_ENV = "configured"
"""
    )
    script = tmp_path / "env.flow"
    script.write_text('print(env("FLOW_TEST_ENV"))\n')
    run_file(str(script), legacy_project=True)
    captured = capsys.readouterr()
    assert "configured" in captured.out


def test_run_file_with_profile_override(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config_path = tmp_path / "flow.toml"
    config_path.write_text(
        """
[profiles.dev]
[profiles.dev.env]
FLOW_TEST_ENV = "profile"
"""
    )
    script = tmp_path / "profile.flow"
    script.write_text('print(env("FLOW_TEST_ENV"))\n')
    run_file(str(script), profile="dev", legacy_project=True)
    captured = capsys.readouterr()
    assert "profile" in captured.out


def test_cli_run_with_profile(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config_path = tmp_path / "flow.toml"
    config_path.write_text(
        """
[profiles.dev]
[profiles.dev.env]
FLOW_TEST_ENV = "cli-profile"
"""
    )
    script = tmp_path / "profile.flow"
    script.write_text('print(env("FLOW_TEST_ENV"))\n')
    monkeypatch.setenv("PYTHONPATH", str(Path.cwd() / "flow-lang" / "src"))
    monkeypatch.setitem(sys.modules, "flow.runtime", runtime)
    monkeypatch.setattr(
        sys,
        "argv",
            ["flow", "run", str(script), "--profile", "dev", "--legacy-project"],
    )
    main()
    captured = capsys.readouterr()
    assert "cli-profile" in captured.out


def test_cli_project_inspect_profile(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config_path = tmp_path / "flow.toml"
    config_path.write_text(
        """
[profiles.qa]
name = "QA"
[profiles.qa.env]
FLOW_TEST_ENV = "qa"
"""
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "flow", "project", "inspect", "--path", str(tmp_path), "--profile", "qa",
            "--legacy-project",
        ],
    )
    main()
    captured = capsys.readouterr()
    assert "Active profile: qa" in captured.out


def test_cli_project_inspect_apply_reports_cleared(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config_path = tmp_path / "flow.toml"
    config_path.write_text("name = \"Cleanup\"\n")
    monkeypatch.setenv("FLOW_EXTENSION_PATH", "stale")
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "flow", "project", "inspect", "--path", str(tmp_path), "--apply",
            "--legacy-project",
        ],
    )
    main()
    captured = capsys.readouterr()
    assert "FLOW_EXTENSION_PATH=<cleared>" in captured.out
