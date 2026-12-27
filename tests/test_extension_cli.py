from __future__ import annotations

import json
import os
import sqlite3
import sys
from pathlib import Path

import pytest

from flow import __version__, cli
from flow.extensions.contracts import ExtensionArgument, ExtensionHook, ExtensionManifest
from flow.extensions.lock import (
    DEFAULT_LOCK_FILENAME,
    LOCK_SCHEMA_VERSION,
    ExtensionLock,
    ExtensionSource,
    LockedExtension,
    create_extension_lock,
    write_extension_lock,
)

SQLITE_SELECTOR = "flow.extensions.sqlite"


def _manifest(
    name: str,
    namespace: str,
    hook: str,
    *,
    destructive: bool = False,
) -> ExtensionManifest:
    effects: tuple[str, ...] = (
        ("filesystem-read", "filesystem-write") if destructive else ("filesystem-read",)
    )
    return ExtensionManifest(
        name=name,
        namespace=namespace,
        version="1.0.0",
        description=f"Test extension {name}",
        flow_compatibility=">=2.2.0a1,<3.0",
        hooks=(
            ExtensionHook(
                name=hook,
                description=f"Test hook {hook}",
                capability="test.extension",
                maturity="stable",
                side_effects=effects,
                destructive=destructive,
                executes_callable=False,
            ),
        ),
    )


def _write_lock(
    path: Path,
    entries: list[tuple[str, ExtensionManifest]],
) -> Path:
    lock = create_extension_lock(
        [(ExtensionSource.parse(selector), manifest) for selector, manifest in entries],
        flow_version=__version__,
    )
    return write_extension_lock(lock, path, flow_version=__version__)


def _write_exploding_extension(
    tmp_path: Path,
    module_name: str,
    marker: Path,
) -> None:
    (tmp_path / f"{module_name}.py").write_text(
        "from pathlib import Path\n"
        f"Path({str(marker)!r}).write_text('imported', encoding='utf-8')\n"
        "raise AssertionError('EXTENSION_IMPORT_SENTINEL')\n",
        encoding="utf-8",
    )


def _lock_sqlite(
    lock_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> dict[str, object]:
    cli.main(
        [
            "extensions",
            "lock",
            "--extension",
            SQLITE_SELECTOR,
            "--lockfile",
            str(lock_path),
            "--format",
            "json",
        ]
    )
    return json.loads(capsys.readouterr().out)


def test_extension_management_is_explicit_and_writes_a_deterministic_public_lock(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    lock_path = tmp_path / DEFAULT_LOCK_FILENAME
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("FLOW_EXTENSION_PATH", raising=False)
    monkeypatch.delitem(sys.modules, SQLITE_SELECTOR, raising=False)

    cli.main(["extensions", "validate", "--format", "json"])
    default_payload = json.loads(capsys.readouterr().out)
    assert default_payload == {
        "extension_code_imported": False,
        "extensions": [],
        "result": "valid",
    }
    assert SQLITE_SELECTOR not in sys.modules

    cli.main(
        [
            "extensions",
            "validate",
            "--extension",
            SQLITE_SELECTOR,
            "--lockfile",
            str(lock_path),
            "--format",
            "json",
        ]
    )
    validate_payload = json.loads(capsys.readouterr().out)
    assert validate_payload["extension_code_imported"] is True
    assert validate_payload["result"] == "valid"
    assert validate_payload["extensions"][0]["namespace"] == "sqlite"
    assert SQLITE_SELECTOR in sys.modules

    first_payload = _lock_sqlite(lock_path, capsys)
    first_lock = lock_path.read_text(encoding="utf-8")
    second_payload = _lock_sqlite(lock_path, capsys)
    second_lock = lock_path.read_text(encoding="utf-8")

    assert first_payload["extension_code_imported"] is True
    assert first_payload["result"] == "written"
    assert second_payload == first_payload
    assert first_lock == second_lock
    assert first_lock.endswith("\n")
    assert not first_lock.endswith("\n\n")
    assert first_lock == json.dumps(json.loads(first_lock), indent=2, sort_keys=True) + "\n"

    lock_document = json.loads(first_lock)
    assert set(lock_document) == {"extensions", "flow_version", "schema_version"}
    assert lock_document["schema_version"] == LOCK_SCHEMA_VERSION == "2.0"
    entry = lock_document["extensions"][0]
    assert entry["source"] == {"kind": "module", "value": SQLITE_SELECTOR}
    assert entry["manifest"]["name"] == "flow.sqlite"
    assert entry["manifest"]["namespace"] == "sqlite"
    assert entry["manifest"]["configuration_keys"] == []
    assert "password" not in first_lock.lower()
    assert "token" not in first_lock.lower()


def test_incoherent_lock_is_rejected_before_import_namespace_or_effect(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    module_name = "extension_cli_incoherent"
    import_marker = tmp_path / "extension-imported.txt"
    namespace_marker = tmp_path / "namespace-created.txt"
    effect_marker = tmp_path / "effect-created.txt"
    lock_path = tmp_path / DEFAULT_LOCK_FILENAME
    workflow = tmp_path / "incoherent.flow"
    _write_exploding_extension(tmp_path, module_name, import_marker)
    argument = ExtensionArgument(
        "path",
        0,
        "Sensitive output path.",
        True,
        True,
        ("filesystem-write-path",),
    )
    manifest = ExtensionManifest(
        name="tests.incoherent",
        namespace="incoherent",
        version="1.0.0",
        description="An intentionally contradictory lock fixture.",
        flow_compatibility=">=2.2.0rc1,<3.0.0",
        hooks=(
            ExtensionHook(
                name="write",
                description="Write one value.",
                capability="test.extension",
                maturity="preview",
                side_effects=("none",),
                destructive=False,
                executes_callable=False,
                arguments=(argument,),
            ),
        ),
    )
    lock = ExtensionLock(
        flow_version=__version__,
        extensions=(
            LockedExtension(source=ExtensionSource.parse(module_name), manifest=manifest),
        ),
    )
    lock_path.write_text(lock.to_json(), encoding="utf-8")
    workflow.write_text(
        f'incoherent.write({json.dumps(str(effect_marker))})\n',
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.delitem(sys.modules, module_name, raising=False)

    def forbidden_namespace(*_args: object, **_kwargs: object) -> None:
        namespace_marker.write_text("created", encoding="utf-8")
        raise AssertionError("namespace creation preceded lock validation")

    monkeypatch.setattr(cli, "_new_execution_namespace", forbidden_namespace)

    with pytest.raises(SystemExit) as excinfo:
        cli.main(
            [
                "run",
                str(workflow),
                "--extension",
                module_name,
                "--lockfile",
                str(lock_path),
            ]
        )

    assert excinfo.value.code == 1
    rendered = capsys.readouterr().err
    assert "argument-role-side-effect-mismatch" in rendered
    assert "Sensitive output path" not in rendered
    assert not import_marker.exists()
    assert not namespace_marker.exists()
    assert not effect_marker.exists()
    assert module_name not in sys.modules


def test_extension_lock_bounds_display_identity_without_changing_write_target(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    private_root = tmp_path / "private-extension-lock-parent-dgf006"
    private_root.mkdir()
    lock_path = private_root / DEFAULT_LOCK_FILENAME
    monkeypatch.chdir(private_root)
    monkeypatch.delenv("FLOW_EXTENSION_PATH", raising=False)

    cli.main(
        [
            "extensions",
            "lock",
            "--extension",
            SQLITE_SELECTOR,
            "--lockfile",
            str(lock_path),
            "--format",
            "json",
        ]
    )
    json_output = capsys.readouterr().out
    assert json.loads(json_output)["lockfile"] == DEFAULT_LOCK_FILENAME
    assert lock_path.is_file()

    cli.main(
        [
            "extensions",
            "lock",
            "--extension",
            SQLITE_SELECTOR,
            "--lockfile",
            str(lock_path),
        ]
    )
    text_output = capsys.readouterr().out
    assert text_output.endswith(f"Wrote 1 extension(s) to {DEFAULT_LOCK_FILENAME}\n")
    assert str(private_root) not in json_output + text_output

    nested = private_root / "locks"
    nested.mkdir()
    relative_lock = f"locks/{DEFAULT_LOCK_FILENAME}"
    cli.main(
        [
            "extensions",
            "lock",
            "--extension",
            SQLITE_SELECTOR,
            "--lockfile",
            relative_lock,
            "--format",
            "json",
        ]
    )
    relative_output = capsys.readouterr().out
    assert json.loads(relative_output)["lockfile"] == relative_lock
    assert (private_root / relative_lock).is_file()


def test_lock_only_and_static_cli_surfaces_never_import_selected_extensions(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    module_name = "extension_cli_exploding_static"
    marker = tmp_path / "extension-imported.txt"
    lock_path = tmp_path / DEFAULT_LOCK_FILENAME
    workflow = tmp_path / "static.flow"
    _write_exploding_extension(tmp_path, module_name, marker)
    _write_lock(
        lock_path,
        [(module_name, _manifest("test.static", "sentinel", "read"))],
    )
    workflow.write_text('value = sentinel.read("ignored")\nprint value\n', encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("FLOW_EXTENSION_PATH", raising=False)
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.delitem(sys.modules, module_name, raising=False)

    cli.main(
        [
            "extensions",
            "list",
            "--lockfile",
            str(lock_path),
        ]
    )
    assert "Extension code imported: no" in capsys.readouterr().out

    cli.main(
        [
            "extensions",
            "describe",
            "test.static",
            "--lockfile",
            str(lock_path),
        ]
    )
    assert "Extension code imported: no" in capsys.readouterr().out

    static_commands = (
        [
            "inspect",
            str(workflow),
            "--lockfile",
            str(lock_path),
            "--format",
            "json",
        ],
        [
            "plan",
            str(workflow),
            "--lockfile",
            str(lock_path),
            "--format",
            "json",
        ],
        [
            "run",
            str(workflow),
            "--dry-run",
            "--lockfile",
            str(lock_path),
            "--format",
            "json",
        ],
    )
    for arguments in static_commands:
        cli.main(arguments)
        payload = json.loads(capsys.readouterr().out)
        assert payload["compile_status"] == "ok"

    assert not marker.exists()
    assert module_name not in sys.modules

    with pytest.raises(SystemExit) as missing_selection:
        cli.main(["run", str(workflow), "--lockfile", str(lock_path)])
    assert missing_selection.value.code == 1
    selection_error = capsys.readouterr().err
    assert "stage=discovery" in selection_error
    assert "category=selection-required" in selection_error
    assert not marker.exists()
    assert module_name not in sys.modules


def test_lock_backed_static_surfaces_keep_local_hooks_out_of_workflow_symbols(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Only ``sqlite`` is a binding; ``query`` stays namespace-local metadata."""

    module_name = "extension_cli_local_query"
    marker = tmp_path / "extension-imported.txt"
    lock_path = tmp_path / DEFAULT_LOCK_FILENAME
    workflow = tmp_path / "local-query.flow"
    parameter_workflow = tmp_path / "local-query-parameter.flow"
    _write_exploding_extension(tmp_path, module_name, marker)
    _write_lock(
        lock_path,
        [(module_name, _manifest("test.sqlite", "sqlite", "query"))],
    )
    workflow.write_text(
        "workflow query(value):\n"
        "  return value\n\n"
        'value = query("ok")\n'
        'rows = sqlite.query("ignored")\n',
        encoding="utf-8",
    )
    parameter_workflow.write_text(
        'workflow passthrough(query):\n  return query\n\nvalue = passthrough("ok")\n',
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("FLOW_EXTENSION_PATH", raising=False)
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.delitem(sys.modules, module_name, raising=False)

    for arguments in (
        ["inspect", str(workflow), "--lockfile", str(lock_path), "--format", "json"],
        ["plan", str(workflow), "--lockfile", str(lock_path), "--format", "json"],
        [
            "run",
            str(workflow),
            "--dry-run",
            "--lockfile",
            str(lock_path),
            "--format",
            "json",
        ],
    ):
        cli.main(arguments)
        payload = json.loads(capsys.readouterr().out)
        assert payload["compile_status"] == "ok"
        if "workflow_calls" in payload:
            workflow_call = payload["workflow_calls"][-1]
            assert workflow_call["name"] == "query"
            assert workflow_call["binding"] == "workflow"
            assert workflow_call["selected_definition_line"] == 1
            assert workflow_call["argument_bindings"][0]["parameter"] == "value"
        else:
            sqlite_step = next(
                step for step in payload["steps"] if step["invoked_as"] == "sqlite.query"
            )
            assert sqlite_step["capability"] == "test.extension"

    cli.main(
        [
            "inspect",
            str(parameter_workflow),
            "--lockfile",
            str(lock_path),
            "--format",
            "json",
        ]
    )
    parameter_payload = json.loads(capsys.readouterr().out)
    assert parameter_payload["compile_status"] == "ok"

    assert not marker.exists()
    assert module_name not in sys.modules


def test_repl_keeps_lock_local_hook_names_out_of_workflow_symbols(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    module_name = "extension_cli_repl_local_query"
    marker = tmp_path / "extension-imported.txt"
    lock_path = tmp_path / DEFAULT_LOCK_FILENAME
    _write_exploding_extension(tmp_path, module_name, marker)
    _write_lock(
        lock_path,
        [(module_name, _manifest("test.sqlite", "sqlite", "query"))],
    )
    workflow_responses = iter(
        [
            "workflow query(value):",
            "  return value",
            "",
            'print query("ok")',
            "",
        ]
    )

    def scripted_input(_prompt: str) -> str:
        try:
            return next(workflow_responses)
        except StopIteration:
            raise EOFError from None

    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("FLOW_EXTENSION_PATH", raising=False)
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.delitem(sys.modules, module_name, raising=False)
    monkeypatch.setattr("builtins.input", scripted_input)

    cli.repl(lockfile=str(lock_path))

    parameter_responses = iter(
        [
            "workflow passthrough(query):",
            "  return query",
            "",
            'print passthrough("ok")',
            "",
        ]
    )

    def parameter_input(_prompt: str) -> str:
        try:
            return next(parameter_responses)
        except StopIteration:
            raise EOFError from None

    monkeypatch.setattr("builtins.input", parameter_input)
    cli.repl(lockfile=str(lock_path))

    output = capsys.readouterr().out
    assert output.count("ok") == 2
    assert "Compilation Error" not in output
    assert not marker.exists()
    assert module_name not in sys.modules


def test_execution_preflight_uses_the_fully_qualified_extension_hook(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    alpha_module = "extension_cli_preflight_alpha"
    beta_module = "extension_cli_preflight_beta"
    alpha_marker = tmp_path / "alpha-imported.txt"
    beta_marker = tmp_path / "beta-imported.txt"
    lock_path = tmp_path / DEFAULT_LOCK_FILENAME
    alpha_source = tmp_path / "alpha.flow"
    beta_source = tmp_path / "beta.flow"
    _write_exploding_extension(tmp_path, alpha_module, alpha_marker)
    _write_exploding_extension(tmp_path, beta_module, beta_marker)
    _write_lock(
        lock_path,
        [
            (alpha_module, _manifest("test.alpha", "alpha", "apply")),
            (
                beta_module,
                _manifest("test.beta", "beta", "apply", destructive=True),
            ),
        ],
    )
    alpha_source.write_text('alpha.apply("safe")\n', encoding="utf-8")
    beta_source.write_text('beta.apply("write")\n', encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("FLOW_EXTENSION_PATH", raising=False)
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.delitem(sys.modules, alpha_module, raising=False)
    monkeypatch.delitem(sys.modules, beta_module, raising=False)

    with pytest.raises(SystemExit) as alpha_exit:
        cli.main(["run", str(alpha_source), "--lockfile", str(lock_path)])
    assert alpha_exit.value.code == 1
    alpha_error = capsys.readouterr().err
    assert "category=selection-required" in alpha_error
    assert "Destructive execution blocked" not in alpha_error

    with pytest.raises(SystemExit) as beta_exit:
        cli.main(["run", str(beta_source), "--lockfile", str(lock_path)])
    assert beta_exit.value.code == 1
    beta_error = capsys.readouterr().err
    assert "Destructive execution blocked" in beta_error
    assert "beta.apply" in beta_error
    assert not alpha_marker.exists()
    assert not beta_marker.exists()
    assert alpha_module not in sys.modules
    assert beta_module not in sys.modules


@pytest.mark.parametrize(
    ("source", "expected_code"),
    [
        ("workflow sqlite():\n  return\n", "reserved-workflow-name"),
        (
            "workflow passthrough(sqlite):\n  return sqlite\n",
            "callable-shadowing-parameter",
        ),
    ],
)
def test_lock_backed_static_surfaces_reject_actual_namespace_symbols(
    source: str,
    expected_code: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    module_name = "extension_cli_namespace_symbol"
    marker = tmp_path / "extension-imported.txt"
    lock_path = tmp_path / DEFAULT_LOCK_FILENAME
    workflow = tmp_path / "namespace-symbol.flow"
    _write_exploding_extension(tmp_path, module_name, marker)
    _write_lock(
        lock_path,
        [(module_name, _manifest("test.sqlite", "sqlite", "query"))],
    )
    workflow.write_text(source, encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("FLOW_EXTENSION_PATH", raising=False)
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.delitem(sys.modules, module_name, raising=False)

    with pytest.raises(SystemExit) as excinfo:
        cli.main(
            [
                "inspect",
                str(workflow),
                "--lockfile",
                str(lock_path),
                "--format",
                "json",
            ]
        )

    assert excinfo.value.code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["compile_status"] == "error"
    assert payload["diagnostics"][0]["code"] == expected_code
    assert not marker.exists()
    assert module_name not in sys.modules


def test_explicit_sqlite_query_executes_through_its_namespace(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    database = tmp_path / "items.db"
    lock_path = tmp_path / DEFAULT_LOCK_FILENAME
    workflow = tmp_path / "query.flow"
    with sqlite3.connect(database) as connection:
        connection.execute("create table item(id integer primary key, name text not null)")
        connection.execute("insert into item(name) values (?)", ("first",))
        connection.execute("insert into item(name) values (?)", ("second",))

    _lock_sqlite(lock_path, capsys)
    workflow.write_text(
        "rows = sqlite.query("  # noqa: S608 - the SQL is an intentional fixed Flow fixture.
        f"{json.dumps(database.as_posix())}, "
        '"select id, name from item order by id", [])\n'
        "print rows\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("FLOW_EXTENSION_PATH", raising=False)

    cli.main(
        [
            "run",
            str(workflow),
            "--extension",
            SQLITE_SELECTOR,
            "--lockfile",
            str(lock_path),
        ]
    )

    output = capsys.readouterr().out
    assert "first" in output
    assert "second" in output


def test_sqlite_execute_is_blocked_before_import_when_lock_metadata_is_destructive(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    database = tmp_path / "blocked.db"
    lock_path = tmp_path / DEFAULT_LOCK_FILENAME
    workflow = tmp_path / "blocked.flow"
    with sqlite3.connect(database) as connection:
        connection.execute("create table item(name text not null)")

    _lock_sqlite(lock_path, capsys)
    workflow.write_text(
        "sqlite.execute("  # noqa: S608 - the SQL is an intentional fixed Flow fixture.
        f"{json.dumps(database.as_posix())}, "
        '"insert into item(name) values (?)", ["blocked"])\n',
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("FLOW_EXTENSION_PATH", raising=False)
    monkeypatch.delitem(sys.modules, SQLITE_SELECTOR, raising=False)
    import_attempted = False

    def forbidden_import(*_args: object, **_kwargs: object) -> None:
        nonlocal import_attempted
        import_attempted = True
        raise AssertionError("SQLite import happened before destructive acknowledgement")

    monkeypatch.setattr(cli.ExtensionManager, "discover_selected", forbidden_import)

    with pytest.raises(SystemExit) as excinfo:
        cli.main(
            [
                "run",
                str(workflow),
                "--extension",
                SQLITE_SELECTOR,
                "--lockfile",
                str(lock_path),
            ]
        )

    assert excinfo.value.code == 1
    error = capsys.readouterr().err
    assert "sqlite.execute" in error
    assert "--allow-destructive" in error
    assert import_attempted is False
    assert SQLITE_SELECTOR not in sys.modules
    with sqlite3.connect(database) as connection:
        assert connection.execute("select count(*) from item").fetchone() == (0,)


def test_acknowledged_sqlite_execute_imports_and_runs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    database = tmp_path / "acknowledged.db"
    lock_path = tmp_path / DEFAULT_LOCK_FILENAME
    workflow = tmp_path / "acknowledged.flow"
    with sqlite3.connect(database) as connection:
        connection.execute("create table item(name text not null)")

    _lock_sqlite(lock_path, capsys)
    workflow.write_text(
        "sqlite.execute("  # noqa: S608 - the SQL is an intentional fixed Flow fixture.
        f"{json.dumps(database.as_posix())}, "
        '"insert into item(name) values (?)", ["acknowledged"])\n',
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("FLOW_EXTENSION_PATH", raising=False)

    cli.main(
        [
            "run",
            str(workflow),
            "--extension",
            SQLITE_SELECTOR,
            "--lockfile",
            str(lock_path),
            "--allow-destructive",
        ]
    )

    assert SQLITE_SELECTOR in sys.modules
    with sqlite3.connect(database) as connection:
        assert connection.execute("select name from item").fetchall() == [("acknowledged",)]


def test_stale_and_malformed_locks_have_stable_cli_diagnostics(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    stale_lock = tmp_path / "stale.lock.json"
    malformed_lock = tmp_path / "malformed.lock.json"
    _write_lock(
        stale_lock,
        [("locked_extension", _manifest("test.locked", "locked", "read"))],
    )
    malformed_lock.write_text("{not-json}\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("FLOW_EXTENSION_PATH", raising=False)

    with pytest.raises(SystemExit) as stale:
        cli.main(
            [
                "extensions",
                "list",
                "--extension",
                "selected_extension",
                "--lockfile",
                str(stale_lock),
            ]
        )
    assert stale.value.code == 1
    stale_error = capsys.readouterr().err
    assert "stage=lock" in stale_error
    assert "category=stale-lock" in stale_error

    with pytest.raises(SystemExit) as malformed:
        cli.main(
            [
                "extensions",
                "list",
                "--extension",
                "locked_extension",
                "--lockfile",
                str(malformed_lock),
            ]
        )
    assert malformed.value.code == 1
    malformed_error = capsys.readouterr().err
    assert "stage=lock" in malformed_error
    assert "category=malformed-lock" in malformed_error


def test_source_workflow_namespace_collision_uses_data_only_lock_metadata(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    module_name = "extension_cli_namespace_collision"
    marker = tmp_path / "namespace-extension-imported.txt"
    lock_path = tmp_path / DEFAULT_LOCK_FILENAME
    workflow = tmp_path / "collision.flow"
    _write_exploding_extension(tmp_path, module_name, marker)
    _write_lock(
        lock_path,
        [(module_name, _manifest("test.namespace", "sqlite", "query"))],
    )
    workflow.write_text("workflow sqlite():\n  return\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("FLOW_EXTENSION_PATH", raising=False)
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.delitem(sys.modules, module_name, raising=False)

    with pytest.raises(SystemExit) as excinfo:
        cli.main(
            [
                "inspect",
                str(workflow),
                "--extension",
                module_name,
                "--lockfile",
                str(lock_path),
                "--format",
                "json",
            ]
        )

    assert excinfo.value.code == 1
    report = json.loads(capsys.readouterr().out)
    assert report["compile_status"] == "error"
    assert any(
        issue["code"] == "reserved-workflow-name" and "extension namespace" in issue["message"]
        for issue in report["diagnostics"]
    )
    assert not marker.exists()
    assert module_name not in sys.modules


def test_project_profile_cli_and_environment_selectors_reconcile_against_lock(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    lock_path = tmp_path / DEFAULT_LOCK_FILENAME
    (tmp_path / "flow.toml").write_text(
        "[extensions]\n"
        'modules = ["base_extension"]\n\n'
        "[profiles.dev.extensions]\n"
        'modules = ["profile_extension"]\n',
        encoding="utf-8",
    )
    _write_lock(
        lock_path,
        [
            ("profile_extension", _manifest("test.profile", "profile_ns", "profile_read")),
            ("cli_extension", _manifest("test.cli", "cli_ns", "cli_read")),
            (
                "environment_one",
                _manifest("test.environment.one", "env_one", "environment_one_read"),
            ),
            (
                "environment_two",
                _manifest("test.environment.two", "env_two", "environment_two_read"),
            ),
        ],
    )
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv(
        "FLOW_EXTENSION_PATH",
        os.pathsep.join(("environment_one", "environment_two")),
    )

    cli.main(
        [
            "extensions",
            "list",
            "--path",
            str(tmp_path),
            "--profile",
            "dev",
            "--extension",
            "cli_extension",
            "--lockfile",
            str(lock_path),
            "--format",
            "json",
        ]
    )

    payload = json.loads(capsys.readouterr().out)
    assert payload["extension_code_imported"] is False
    selected_sources = {entry["source"]["value"] for entry in payload["extensions"]}
    assert selected_sources == {
        "cli_extension",
        "environment_one",
        "environment_two",
        "profile_extension",
    }
    assert "base_extension" not in selected_sources


def test_canonical_project_extension_commands_use_manifest_selection_only(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    flows = tmp_path / "flows"
    flows.mkdir()
    (flows / "main.flow").write_text('print "safe"\n', encoding="utf-8")
    (tmp_path / "flow.toml").write_text(
        """[project]
schema_version = "1.0"
name = "extension-project"
version = "0.1.0"
default_entry = "main"

[entries]
main = "flows/main.flow"

[locking]
required = false
path = "flow.project.lock.json"

[extensions]
lockfile = "flow.extensions.lock.json"
sources = ["flow.extensions.sqlite"]
""",
        encoding="utf-8",
    )
    _write_lock(
        tmp_path / DEFAULT_LOCK_FILENAME,
        [(SQLITE_SELECTOR, _manifest("test.canonical", "sqlite", "query"))],
    )
    monkeypatch.chdir(tmp_path)
    monkeypatch.delitem(sys.modules, SQLITE_SELECTOR, raising=False)

    cli.main(["extensions", "list", "--path", str(tmp_path), "--format", "json"])
    payload = json.loads(capsys.readouterr().out)
    assert payload["extension_code_imported"] is False
    assert SQLITE_SELECTOR not in sys.modules

    with pytest.raises(SystemExit) as excinfo:
        cli.main(
            [
                "extensions",
                "list",
                "--path",
                str(tmp_path),
                "--extension",
                "unapproved.extension",
            ]
        )

    assert excinfo.value.code == 1
    assert SQLITE_SELECTOR not in sys.modules
