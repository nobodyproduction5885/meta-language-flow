#!/usr/bin/env python3
"""Exercise extension loading from an installed Flow wheel without network access.

The script deliberately creates its fixture extension in a temporary directory so
that an entry-point package is tested the same way as a third-party extension.
It prints one deterministic JSON evidence record and leaves no repository files
behind. Pass ``--wheel`` to test an already-built Flow wheel; otherwise a wheel
is built locally with build isolation and dependency resolution disabled.
"""

from __future__ import annotations

import argparse
import copy
import json
import os
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import textwrap
from collections.abc import Sequence
from pathlib import Path
from typing import Any, cast

from smoke_dogfood_upgrade import HarnessFailure as WheelPinFailure
from smoke_dogfood_upgrade import _pin_wheel as pin_wheel
from smoke_dogfood_upgrade import _validate_wheel as validate_wheel

PROJECT_ROOT = Path(__file__).resolve().parents[1]
MODULE_FIXTURE = "wheel_fixture.module_extension"
ENTRY_POINT = "wheel-fixture"
COLLISION_ENTRY_POINT = "collision-fixture"
SQLITE_MODULE = "flow.extensions.sqlite"


class HarnessFailure(RuntimeError):
    """A failure represented without command output that could contain secrets."""

    def __init__(self, stage: str) -> None:
        super().__init__(stage)
        self.stage = stage


def _run(
    stage: str,
    command: Sequence[str],
    *,
    cwd: Path,
    environment: dict[str, str],
    expected_returncode: int = 0,
) -> subprocess.CompletedProcess[str]:
    completed = subprocess.run(  # noqa: S603 - commands are constructed by this harness.
        list(command),
        cwd=cwd,
        env=environment,
        check=False,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        text=True,
    )
    if completed.returncode != expected_returncode:
        raise HarnessFailure(stage)
    return completed


def _json_output(stage: str, completed: subprocess.CompletedProcess[str]) -> dict[str, Any]:
    try:
        value = json.loads(completed.stdout)
    except json.JSONDecodeError as error:
        raise HarnessFailure(stage) from error
    if not isinstance(value, dict):
        raise HarnessFailure(stage)
    return value


def _environment(
    *,
    source_checkout: bool = False,
    marker: Path | None = None,
) -> dict[str, str]:
    environment = os.environ.copy()
    environment.pop("FLOW_EXTENSION_PATH", None)
    environment.pop("FLOW_WHEEL_IMPORT_SENTINEL", None)
    environment.pop("PYTHONPATH", None)
    environment["PYTHONUTF8"] = "1"
    if source_checkout:
        source_path = str(PROJECT_ROOT / "src")
        existing = environment.get("PYTHONPATH")
        environment["PYTHONPATH"] = (
            source_path if not existing else f"{source_path}{os.pathsep}{existing}"
        )
    if marker is not None:
        environment["FLOW_WHEEL_IMPORT_SENTINEL"] = str(marker)
    return environment


def _venv_python(venv_directory: Path) -> Path:
    executable = "Scripts/python.exe" if os.name == "nt" else "bin/python"
    return venv_directory / executable


def _build_flow_wheel(dist_directory: Path, environment: dict[str, str]) -> Path:
    source_directory = dist_directory.parent / "flow-source"
    shutil.copytree(
        PROJECT_ROOT,
        source_directory,
        ignore=shutil.ignore_patterns(
            ".git",
            ".mypy_cache",
            ".pytest_cache",
            ".tmp",
            ".tmp-dist",
            "__pycache__",
            "*.egg-info",
            "build",
            "coverage.xml",
            "dist",
        ),
    )
    _run(
        "build-flow-wheel",
        [
            sys.executable,
            "-m",
            "pip",
            "wheel",
            str(source_directory),
            "--no-deps",
            "--no-build-isolation",
            "--wheel-dir",
            str(dist_directory),
        ],
        cwd=dist_directory.parent,
        environment=environment,
    )
    candidates = sorted(dist_directory.glob("flow_lang-*.whl"))
    if len(candidates) != 1:
        raise HarnessFailure("locate-flow-wheel")
    return candidates[0]


def _fixture_extension_module(namespace: str, extension_name: str) -> str:
    """Return one isolated fixture with a deliberately shared local hook name.

    The clean-wheel fixture selects one extension by module and one by entry
    point.  Both publish ``query`` to prove that hook components are scoped to
    their immutable namespace objects rather than to the global Flow mapping.
    """

    return textwrap.dedent(
        f"""
        from __future__ import annotations

        import os
        from pathlib import Path
        from typing import Any

        from flow.extensions import (
            ExtensionHook,
            ExtensionManifest,
            FlowExtension,
        )


        marker = os.environ.get("FLOW_WHEEL_IMPORT_SENTINEL")
        if marker:
            Path(marker).write_text("imported", encoding="utf-8")


        class FixtureExtension(FlowExtension):
            def manifest(self) -> ExtensionManifest:
                return ExtensionManifest(
                    name={extension_name!r},
                    namespace={namespace!r},
                    version="1.0.0",
                    description="Temporary clean-wheel fixture.",
                    flow_compatibility=">=2.2.0rc1,<3.0.0",
                    hooks=(
                        ExtensionHook(
                            name="query",
                            description="Returns its supplied value.",
                            capability="testing",
                            maturity="preview",
                            side_effects=("none",),
                            destructive=False,
                            executes_callable=False,
                        ),
                    ),
                )

            def register(self, registrar: Any, telemetry: Any) -> None:
                registrar("query", self.query)

            def query(self, value: Any) -> str:
                return {namespace!r} + ":" + str(value)


        EXTENSION = FixtureExtension()
        """
    ).lstrip()


def _write_fixture_package(package_directory: Path) -> None:
    source_directory = package_directory / "src" / "wheel_fixture"
    source_directory.mkdir(parents=True)
    (package_directory / "pyproject.toml").write_text(
        textwrap.dedent(
            """
            [build-system]
            requires = ["setuptools>=68", "wheel"]
            build-backend = "setuptools.build_meta"

            [project]
            name = "flow-wheel-fixture"
            version = "0.1.0"
            description = "Temporary Flow extension fixture"
            requires-python = ">=3.11"
            dependencies = ["flow-lang"]

            [project.entry-points."flow_lang.extensions"]
            wheel-fixture = "wheel_fixture.entrypoint_extension:EXTENSION"
            collision-fixture = "wheel_fixture.collision:EXTENSION"
            """
        ).lstrip(),
        encoding="utf-8",
    )
    (source_directory / "__init__.py").write_text("", encoding="utf-8")
    (source_directory / "module_extension.py").write_text(
        _fixture_extension_module("alpha", "fixture.module"),
        encoding="utf-8",
    )
    (source_directory / "entrypoint_extension.py").write_text(
        _fixture_extension_module("beta", "fixture.entrypoint"),
        encoding="utf-8",
    )
    (source_directory / "collision.py").write_text(
        _fixture_extension_module("alpha", "fixture.collision"),
        encoding="utf-8",
    )


def _build_fixture_wheel(
    package_directory: Path,
    dist_directory: Path,
    environment: dict[str, str],
) -> Path:
    _write_fixture_package(package_directory)
    _run(
        "build-fixture-wheel",
        [
            sys.executable,
            "-m",
            "pip",
            "wheel",
            str(package_directory),
            "--no-deps",
            "--no-build-isolation",
            "--wheel-dir",
            str(dist_directory),
        ],
        cwd=package_directory,
        environment=environment,
    )
    candidates = sorted(dist_directory.glob("flow_wheel_fixture-*.whl"))
    if len(candidates) != 1:
        raise HarnessFailure("locate-fixture-wheel")
    return candidates[0]


def _flow(
    python: Path | str,
    *arguments: str,
    stage: str,
    cwd: Path,
    environment: dict[str, str],
    expected_returncode: int = 0,
) -> subprocess.CompletedProcess[str]:
    return _run(
        stage,
        [str(python), "-m", "flow", *arguments],
        cwd=cwd,
        environment=environment,
        expected_returncode=expected_returncode,
    )


def _write_flow_sources(workspace: Path) -> tuple[Path, Path, Path]:
    workflow_source = workspace / "workflows.flow"
    workflow_source.write_text(
        textwrap.dedent(
            """
            workflow compose(left, right):
              return left + ":" + right

            value = compose("one", "two")
            print value
            """
        ).lstrip(),
        encoding="utf-8",
    )
    fixture_source = workspace / "fixture.flow"
    fixture_source.write_text(
        textwrap.dedent(
            """
            alpha_value = alpha.query("module")
            beta_value = beta.query("entrypoint")
            print alpha_value
            print beta_value
            """
        ).lstrip(),
        encoding="utf-8",
    )
    sqlite_source = workspace / "sqlite.flow"
    sqlite_source.write_text(
        textwrap.dedent(
            """
            sqlite.execute("records.sqlite", "CREATE TABLE records (value TEXT)", [])
            sqlite.execute("records.sqlite", "INSERT INTO records(value) VALUES (?)", ["ready"])
            rows = sqlite.query("records.sqlite", "SELECT value FROM records ORDER BY value", [])
            print rows
            """
        ).lstrip(),
        encoding="utf-8",
    )
    return workflow_source, fixture_source, sqlite_source


def _run_installed_active_contracts(python: Path, workspace: Path) -> dict[str, Any]:
    """Prove all active examples with imports resolved from the installed wheel."""

    example_paths = {
        tier: [str(path) for path in sorted((PROJECT_ROOT / "examples" / tier).rglob("*.flow"))]
        for tier in ("core", "preview")
    }
    if len(example_paths["core"]) != 8 or len(example_paths["preview"]) != 5:
        raise HarnessFailure("active-example-count")
    program = textwrap.dedent(
        f"""
        import json
        from pathlib import Path
        import sys

        import flow
        from flow.compiler import compile_flow
        from flow.inspection import format_json as format_inspection_json
        from flow.inspection import inspect_source
        from flow.operations import SIMULATED_OPERATION_NAMES
        from flow.planning import format_json as format_plan_json
        from flow.planning import plan_source

        examples = json.loads({json.dumps(example_paths)!r})
        flow_module = Path(flow.__file__).resolve()
        assert flow_module.is_relative_to(Path(sys.prefix).resolve()), flow_module
        checked = {{"core": 0, "preview": 0}}
        for tier, paths in examples.items():
            for raw_path in paths:
                path = Path(raw_path)
                source = path.read_text(encoding="utf-8")
                compiled = compile_flow(source)
                compile(compiled, str(path), "exec")
                first_inspection = inspect_source(source, file=str(path))
                second_inspection = inspect_source(source, file=str(path))
                assert first_inspection.compile_status == "ok", path
                assert (
                    format_inspection_json(first_inspection)
                    == format_inspection_json(second_inspection)
                ), path
                assert not [
                    operation
                    for operation in first_inspection.operations
                    if operation.name in SIMULATED_OPERATION_NAMES
                ], path
                first_plan = plan_source(source, file=str(path))
                second_plan = plan_source(source, file=str(path))
                assert format_plan_json(first_plan) == format_plan_json(second_plan), path
                network = [
                    operation
                    for operation in first_inspection.operations
                    if "network" in operation.side_effects
                ]
                assert not network or (
                    tier == "preview" and "https://preview.invalid/" in source
                ), path
                checked[tier] += 1
        checked["active"] = checked["core"] + checked["preview"]
        print(json.dumps(checked, sort_keys=True))
        """
    )
    completed = _run(
        "installed-active-contracts",
        [str(python), "-c", program],
        cwd=workspace,
        environment=_environment(),
    )
    result = _json_output("installed-active-contracts-json", completed)
    if result != {"active": 13, "core": 8, "preview": 5}:
        raise HarnessFailure("installed-active-contracts-count")
    return result


def _assert_json_matches(
    source_value: dict[str, Any],
    wheel_value: dict[str, Any],
    stage: str,
) -> None:
    source_json = json.dumps(source_value, sort_keys=True, separators=(",", ":"))
    wheel_json = json.dumps(wheel_value, sort_keys=True, separators=(",", ":"))
    if source_json != wheel_json:
        raise HarnessFailure(stage)


def _run_no_auto_extension_check(
    python: Path,
    workspace: Path,
    marker: Path,
) -> None:
    check = textwrap.dedent(
        """
        import json
        from flow.runtime import create_safe_globals

        namespace = create_safe_globals()
        prohibited = {"fixture", "sqlite", "http_capture", "http_latency"}
        assert not prohibited.intersection(namespace)
        print(json.dumps({"namespace_count": len(namespace)}, sort_keys=True))
        """
    )
    _run(
        "no-automatic-extension-namespaces",
        [str(python), "-c", check],
        cwd=workspace,
        environment=_environment(marker=marker),
    )
    if marker.exists():
        raise HarnessFailure("automatic-extension-import")


def _run_no_import_preflight_check(
    python: Path,
    workspace: Path,
    marker: Path,
    sqlite_source: Path,
    sqlite_lock: Path,
) -> None:
    plan_arguments = [
        "plan",
        str(sqlite_source),
        "--format",
        "json",
        "--extension",
        SQLITE_MODULE,
        "--lockfile",
        str(sqlite_lock),
    ]
    blocked_arguments = [
        "run",
        str(sqlite_source),
        "--extension",
        SQLITE_MODULE,
        "--lockfile",
        str(sqlite_lock),
    ]
    program = textwrap.dedent(
        f"""
        import contextlib
        import importlib.abc
        import io
        import json
        from pathlib import Path
        import sys

        marker = Path({str(marker)!r})

        class SQLiteImportGuard(importlib.abc.MetaPathFinder):
            def find_spec(self, fullname, path=None, target=None):
                if fullname == {SQLITE_MODULE!r}:
                    marker.write_text("imported", encoding="utf-8")
                return None

        sys.meta_path.insert(0, SQLiteImportGuard())
        from flow.cli import main

        def invoke(arguments):
            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                try:
                    result = main(arguments)
                except SystemExit as error:
                    result = error.code
            return result, (stdout.getvalue() + stderr.getvalue()).lower()

        planned, plan_output = invoke({plan_arguments!r})
        plan_imported = marker.exists()
        marker.unlink(missing_ok=True)
        blocked, blocked_output = invoke({blocked_arguments!r})
        print(json.dumps({{
            "blocked": blocked not in (0, None),
            "blocked_has_destructive": "destructive" in blocked_output,
            "blocked_imported": marker.exists(),
            "plan_imported": plan_imported,
            "planned": planned in (0, None),
        }}, sort_keys=True))
        """
    )
    result = _run(
        "sqlite-no-import-preflight",
        [str(python), "-c", program],
        cwd=workspace,
        environment=_environment(),
    )
    payload = _json_output("sqlite-no-import-preflight-json", result)
    expected = {
        "blocked": True,
        "blocked_has_destructive": True,
        "blocked_imported": False,
        "plan_imported": False,
        "planned": True,
    }
    if payload != expected:
        failed = next((name for name in expected if payload.get(name) != expected[name]), "state")
        raise HarnessFailure(f"sqlite-no-import-preflight-{failed}")


def _read_lock(lock_path: Path) -> dict[str, Any]:
    """Read canonical lock JSON without importing an extension module."""

    try:
        raw_lock = lock_path.read_text(encoding="utf-8")
        lock = json.loads(raw_lock)
    except (OSError, json.JSONDecodeError) as error:
        raise HarnessFailure("read-extension-lock") from error
    if not isinstance(lock, dict):
        raise HarnessFailure("extension-lock-object")
    if raw_lock != json.dumps(lock, indent=2, sort_keys=True) + "\n":
        raise HarnessFailure("extension-lock-canonical-json")
    return lock


def _assert_lock_has_extension(lock_path: Path, extension_name: str) -> None:
    lock = _read_lock(lock_path)
    serialized = json.dumps(lock, sort_keys=True, separators=(",", ":"))
    if extension_name not in serialized:
        raise HarnessFailure("extension-lock-metadata")


def _assert_sqlite_argument_lock(lock_path: Path) -> dict[str, Any]:
    """Require schema-2.0 SQLite arguments and return a legacy lock fixture."""

    lock = _read_lock(lock_path)
    if lock.get("schema_version") != "2.0":
        raise HarnessFailure("sqlite-lock-schema")
    entries = lock.get("extensions")
    if not isinstance(entries, list) or len(entries) != 1:
        raise HarnessFailure("sqlite-lock-entries")
    entry = entries[0]
    manifest = entry.get("manifest") if isinstance(entry, dict) else None
    if not isinstance(manifest, dict) or manifest.get("schema_version") != "2.0":
        raise HarnessFailure("sqlite-manifest-schema")
    hooks = manifest.get("hooks")
    if not isinstance(hooks, list):
        raise HarnessFailure("sqlite-hook-metadata")
    by_name = {
        hook.get("name"): hook
        for hook in hooks
        if isinstance(hook, dict) and isinstance(hook.get("name"), str)
    }
    expected_roles = {
        "query": ["filesystem-read-path"],
        "execute": ["filesystem-read-path", "filesystem-write-path"],
        "transaction": ["filesystem-read-path", "filesystem-write-path"],
    }
    for name, roles in expected_roles.items():
        hook = by_name.get(name)
        arguments = hook.get("arguments") if isinstance(hook, dict) else None
        if not isinstance(arguments, list) or not arguments:
            raise HarnessFailure("sqlite-argument-metadata")
        path_argument = arguments[0]
        if not isinstance(path_argument, dict) or path_argument.get("roles") != roles:
            raise HarnessFailure("sqlite-path-roles")
        for sensitive in arguments[1:]:
            if not isinstance(sensitive, dict) or sensitive.get("sensitive") is not True:
                raise HarnessFailure("sqlite-sensitive-metadata")

    legacy = copy.deepcopy(lock)
    legacy["schema_version"] = "1.0"
    legacy_manifest = legacy["extensions"][0]["manifest"]
    legacy_manifest["schema_version"] = "1.0"
    for hook in legacy_manifest["hooks"]:
        del hook["arguments"]
    return legacy


def _run_argument_coherence_contract(python: Path, workspace: Path) -> bool:
    program = textwrap.dedent(
        """
        import json

        from flow.extensions import (
            ExtensionArgument,
            ExtensionError,
            ExtensionHook,
            ExtensionLock,
            ExtensionManifest,
            ExtensionSource,
            LockedExtension,
            validate_manifest,
        )

        requirements = (
            ("filesystem-read-path", ("none",), False),
            ("filesystem-write-path", ("none",), False),
            ("filesystem-delete-path", ("filesystem-delete",), False),
            ("network-host", ("none",), False),
            ("shell-executable", ("none",), False),
        )
        categories = []
        for role, effects, destructive in requirements:
            argument = ExtensionArgument(
                "value", 0, "Sensitive fixture.", True, True, (role,)
            )
            hook = ExtensionHook(
                "invoke",
                "Invoke one fixture.",
                "testing",
                "preview",
                effects,
                destructive,
                False,
                arguments=(argument,),
            )
            manifest = ExtensionManifest(
                "tests.coherence",
                "coherence",
                "1.0.0",
                "Coherence fixture.",
                ">=2.2.0rc1,<3.0.0",
                (hook,),
            )
            try:
                validate_manifest(manifest)
            except ExtensionError as error:
                categories.append(error.category)
                if "Sensitive fixture" in str(error):
                    raise AssertionError("sensitive metadata leaked")
            else:
                raise AssertionError(f"role mismatch accepted: {role}")

            lock = ExtensionLock(
                "2.2.0rc1",
                (LockedExtension(ExtensionSource.parse("tests.coherence"), manifest),),
            )
            try:
                ExtensionLock.from_dict(lock.to_dict())
            except ExtensionError as error:
                if error.category != "argument-role-side-effect-mismatch":
                    raise
            else:
                raise AssertionError(f"lock mismatch accepted: {role}")

        valid_argument = ExtensionArgument(
            "target",
            0,
            "Public target.",
            True,
            False,
            ("filesystem-read-path", "filesystem-write-path", "network-host"),
        )
        valid_hook = ExtensionHook(
            "invoke",
            "Invoke one fixture.",
            "testing",
            "preview",
            ("filesystem-read", "filesystem-write", "network"),
            False,
            False,
            arguments=(valid_argument,),
        )
        valid_manifest = ExtensionManifest(
            "tests.coherence",
            "coherence",
            "1.0.0",
            "Coherence fixture.",
            ">=2.2.0rc1,<3.0.0",
            (valid_hook,),
        )
        validate_manifest(valid_manifest)
        print(json.dumps({"categories": categories, "valid_multi_role": True}, sort_keys=True))
        """
    )
    source = _run(
        "source-argument-coherence",
        [sys.executable, "-c", program],
        cwd=workspace,
        environment=_environment(source_checkout=True),
    ).stdout
    installed = _run(
        "installed-argument-coherence",
        [str(python), "-c", program],
        cwd=workspace,
        environment=_environment(),
    ).stdout
    if source != installed:
        raise HarnessFailure("argument-coherence-source-wheel-parity")
    payload = json.loads(installed)
    if payload != {
        "categories": ["argument-role-side-effect-mismatch"] * 5,
        "valid_multi_role": True,
    }:
        raise HarnessFailure("argument-coherence-contract")
    return True


def _write_sqlite_policy_project(workspace: Path, sqlite_lock: Path) -> Path:
    project = workspace / "sqlite-policy-project"
    flows = project / "flows"
    flows.mkdir(parents=True)
    private_sql = "M10_PRIVATE_SQL_MARKER"
    private_parameter = "M10_PRIVATE_PARAMETER_MARKER"
    query_source = (
        'print(sqlite.query("data/items.db", '
        '"SELECT value FROM items WHERE value = ?", ["__PARAMETER__"]))\n'
    ).replace("__PARAMETER__", private_parameter)
    (flows / "query.flow").write_text(
        query_source,
        encoding="utf-8",
    )
    execute_source = (
        'sqlite.execute("data/write.db", "CREATE TABLE records '
        '(value TEXT) /* __SQL__ */", [])\n'
        'sqlite.execute("data/write.db", "INSERT INTO records(value) VALUES (?)", '
        '["__PARAMETER__"])\n'
    ).replace("__SQL__", private_sql)
    execute_source = execute_source.replace("__PARAMETER__", private_parameter)
    (flows / "execute.flow").write_text(
        execute_source,
        encoding="utf-8",
    )
    (flows / "unresolved.flow").write_text(
        'sqlite.query(database_path, "SELECT 1", [])\n', encoding="utf-8"
    )
    (flows / "traversal.flow").write_text(
        'sqlite.query("../outside.db", "SELECT 1", [])\n', encoding="utf-8"
    )
    (flows / "absolute.flow").write_text(
        'sqlite.query("C:/outside.db", "SELECT 1", [])\n', encoding="utf-8"
    )
    shutil.copy2(sqlite_lock, project / "flow.extensions.lock.json")
    (project / "flow.toml").write_text(
        """[project]
schema_version = "1.0"
name = "sqlite-policy-m10"
default_entry = "query"

[entries]
absolute = "flows/absolute.flow"
execute = "flows/execute.flow"
query = "flows/query.flow"
traversal = "flows/traversal.flow"
unresolved = "flows/unresolved.flow"

[locking]
required = false
path = "flow.project.lock.json"

[extensions]
lockfile = "flow.extensions.lock.json"
sources = ["flow.extensions.sqlite"]

[policy]
path = "flow.policy.toml"

[runtime]
working_dir = "workspace"
shell_timeout = 10

[environment.M10_REQUIRED_SECRET]
from_env = "M10_REQUIRED_SECRET"
secret = true
required = true

[profiles.audit]
default_entry = "query"

[profiles.audit.runtime]
working_dir = "audit-workspace"

[profiles.audit.policy]
path = "flow.audit.policy.toml"

[profiles.denied]
default_entry = "query"

[profiles.denied.runtime]
working_dir = "denied-workspace"
""",
        encoding="utf-8",
    )
    base_policy = """[policy]
destructive = "allow-with-acknowledgement"
incomplete_plan = "deny"
schema_version = "1.0"

[extensions]
allow_namespaces = ["sqlite"]

[filesystem]
read_roots = ["workspace/data"]
write_roots = ["workspace/data"]
"""
    audit_policy = base_policy.replace("workspace/data", "audit-workspace/data")
    (project / "flow.policy.toml").write_text(base_policy, encoding="utf-8")
    (project / "flow.audit.policy.toml").write_text(audit_policy, encoding="utf-8")
    for directory in ("workspace", "audit-workspace", "denied-workspace"):
        (project / directory / "data").mkdir(parents=True)
    for directory in ("workspace", "audit-workspace"):
        database = project / directory / "data" / "items.db"
        connection = sqlite3.connect(database)
        try:
            connection.execute("CREATE TABLE items (value TEXT)")
            connection.execute("INSERT INTO items(value) VALUES (?)", (private_parameter,))
            connection.commit()
        finally:
            connection.close()
    return project


def _policy_json(  # noqa: PLR0913
    python: Path,
    project: Path,
    command: str,
    entry: str,
    *,
    stage: str,
    profile: str | None = None,
    expected_returncode: int = 0,
    source_checkout: bool = False,
) -> dict[str, Any]:
    arguments = ["policy", command, "--entry", entry, "--format", "json"]
    if profile is not None:
        arguments.extend(("--profile", profile))
    return _json_output(
        f"{stage}-json",
        _flow(
            python,
            *arguments,
            stage=stage,
            cwd=project,
            environment=_environment(source_checkout=source_checkout),
            expected_returncode=expected_returncode,
        ),
    )


def _run_repl_policy_denial(python: Path, project: Path) -> None:
    program = textwrap.dedent(
        """
        import builtins
        import contextlib
        import io
        from pathlib import Path

        import flow.cli as cli

        import_marker = Path("repl-import.marker")
        namespace_marker = Path("repl-namespace.marker")
        original_discover = cli.ExtensionManager.discover_selected
        original_namespace = cli._new_execution_namespace

        def forbidden_discover(*args, **kwargs):
            import_marker.write_text("imported", encoding="utf-8")
            raise AssertionError("extension import preceded policy denial")

        def forbidden_namespace(*args, **kwargs):
            namespace_marker.write_text("created", encoding="utf-8")
            raise AssertionError("namespace creation preceded policy denial")

        cli.ExtensionManager.discover_selected = forbidden_discover
        cli._new_execution_namespace = forbidden_namespace
        lines = iter([
            'sqlite.query("data/items.db", "M10_PRIVATE_REPL_SQL", [])',
            "",
        ])
        builtins.input = lambda _prompt="": next(lines)
        stdout = io.StringIO()
        stderr = io.StringIO()
        try:
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                cli.repl(profile="denied")
        except StopIteration:
            pass
        finally:
            cli.ExtensionManager.discover_selected = original_discover
            cli._new_execution_namespace = original_namespace
        rendered = stdout.getvalue() + stderr.getvalue()
        assert "M10_PRIVATE_REPL_SQL" not in rendered
        assert not import_marker.exists()
        assert not namespace_marker.exists()
        assert not Path("denied-workspace/data/items.db").exists()
        """
    )
    _run(
        "sqlite-repl-policy-denial",
        [str(python), "-c", program],
        cwd=project,
        environment=_environment(),
    )


def _run_policy_denial_preflight(python: Path, project: Path) -> None:
    program = textwrap.dedent(
        """
        import contextlib
        import io
        from pathlib import Path

        import flow.cli as cli

        import_marker = Path("policy-import.marker")
        namespace_marker = Path("policy-namespace.marker")

        def forbidden_discover(*args, **kwargs):
            import_marker.write_text("imported", encoding="utf-8")
            raise AssertionError("extension import preceded policy denial")

        def forbidden_namespace(*args, **kwargs):
            namespace_marker.write_text("created", encoding="utf-8")
            raise AssertionError("namespace creation preceded policy denial")

        cli.ExtensionManager.discover_selected = forbidden_discover
        cli._new_execution_namespace = forbidden_namespace

        def invoke(arguments, *, blocked):
            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                try:
                    result = cli.main(arguments)
                except SystemExit as error:
                    result = error.code
            rendered = stdout.getvalue() + stderr.getvalue()
            if blocked:
                assert result not in (0, None)
            else:
                assert result in (0, None)
            assert "M10_PRIVATE" not in rendered

        invoke(
            ["policy", "check", "--entry", "query", "--profile", "denied", "--format", "json"],
            blocked=True,
        )
        invoke(
            ["policy", "explain", "--entry", "query", "--profile", "denied", "--format", "json"],
            blocked=True,
        )
        invoke(["run", "--entry", "query", "--profile", "denied"], blocked=True)
        invoke(
            ["plan", "--entry", "query", "--profile", "denied", "--format", "json"],
            blocked=False,
        )
        invoke(
            ["run", "--entry", "query", "--profile", "denied", "--dry-run", "--format", "json"],
            blocked=False,
        )
        assert not import_marker.exists()
        assert not namespace_marker.exists()
        assert not Path("denied-workspace/data/items.db").exists()
        """
    )
    _run(
        "sqlite-policy-denial-preflight",
        [str(python), "-c", program],
        cwd=project,
        environment=_environment(),
    )


def _run_sqlite_policy_acceptance(
    python: Path,
    workspace: Path,
    sqlite_lock: Path,
) -> dict[str, bool]:
    private_markers = ("M10_PRIVATE_SQL_MARKER", "M10_PRIVATE_PARAMETER_MARKER")
    legacy_lock = _assert_sqlite_argument_lock(sqlite_lock)
    project = _write_sqlite_policy_project(workspace, sqlite_lock)
    legacy_path = project / "legacy.extensions.lock.json"
    legacy_path.write_text(
        json.dumps(legacy_lock, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    allowed = _policy_json(python, project, "check", "query", stage="sqlite-policy-base-allow")
    explained = _policy_json(python, project, "explain", "query", stage="sqlite-policy-explain")
    audit = _policy_json(
        python,
        project,
        "check",
        "query",
        profile="audit",
        stage="sqlite-policy-profile-allow",
    )
    for payload in (allowed, explained, audit):
        if payload.get("decision") != "allow":
            raise HarnessFailure("sqlite-policy-allow")
        if any(marker in json.dumps(payload, sort_keys=True) for marker in private_markers):
            raise HarnessFailure("sqlite-policy-redaction")

    for entry, profile in (
        ("query", "denied"),
        ("unresolved", None),
        ("traversal", None),
        ("absolute", None),
    ):
        denied = _policy_json(
            python,
            project,
            "check",
            entry,
            profile=profile,
            stage=f"sqlite-policy-{entry}-{profile or 'base'}",
            expected_returncode=1,
        )
        if denied.get("decision") == "allow":
            raise HarnessFailure("sqlite-policy-negative")

    configured_lock = project / "flow.extensions.lock.json"
    current_lock_bytes = configured_lock.read_bytes()
    try:
        configured_lock.write_bytes(legacy_path.read_bytes())
        legacy_result = _json_output(
            "sqlite-policy-legacy-lock-json",
            _flow(
                python,
                "policy",
                "check",
                "--entry",
                "query",
                "--format",
                "json",
                stage="sqlite-policy-legacy-lock",
                cwd=project,
                environment=_environment(),
                expected_returncode=1,
            ),
        )
    finally:
        configured_lock.write_bytes(current_lock_bytes)
    if legacy_result.get("decision") == "allow" or "uncertain" not in json.dumps(
        legacy_result, sort_keys=True
    ):
        raise HarnessFailure("sqlite-policy-legacy-uncertainty")

    source_allowed = _policy_json(
        Path(sys.executable),
        project,
        "check",
        "query",
        stage="source-sqlite-policy-allow",
        source_checkout=True,
    )
    if source_allowed != allowed:
        raise HarnessFailure("sqlite-policy-source-wheel-parity")

    plan = _json_output(
        "sqlite-policy-plan-json",
        _flow(
            python,
            "plan",
            "--entry",
            "execute",
            "--format",
            "json",
            stage="sqlite-policy-plan",
            cwd=project,
            environment=_environment(),
        ),
    )
    dry_run = _json_output(
        "sqlite-policy-dry-run-json",
        _flow(
            python,
            "run",
            "--entry",
            "execute",
            "--dry-run",
            "--format",
            "json",
            stage="sqlite-policy-dry-run",
            cwd=project,
            environment=_environment(),
        ),
    )
    for payload in (plan, dry_run):
        rendered = json.dumps(payload, sort_keys=True)
        if any(marker in rendered for marker in private_markers) or "<sensitive>" not in rendered:
            raise HarnessFailure("sqlite-plan-redaction")

    execution_environment = _environment()
    runtime_marker = secrets.token_hex(16)
    execution_environment["M10_REQUIRED_SECRET"] = runtime_marker
    receipt = project / "run.receipt.json"
    _flow(
        python,
        "run",
        "--entry",
        "execute",
        "--allow-destructive",
        "--receipt",
        str(receipt),
        stage="sqlite-policy-run",
        cwd=project,
        environment=execution_environment,
    )
    receipt_text = receipt.read_text(encoding="utf-8")
    if any(marker in receipt_text for marker in (*private_markers, runtime_marker)):
        raise HarnessFailure("sqlite-receipt-redaction")
    if not (project / "workspace" / "data" / "write.db").is_file():
        raise HarnessFailure("sqlite-policy-run-effect")
    _flow(
        python,
        "receipt",
        "verify",
        str(receipt),
        "--format",
        "json",
        stage="sqlite-receipt-verify",
        cwd=project,
        environment=_environment(),
    )
    _run_policy_denial_preflight(python, project)
    _run_repl_policy_denial(python, project)
    return {
        "allow_deny_uncertain": True,
        "argument_lock": True,
        "legacy_lock": True,
        "plan_dry_run_redaction": True,
        "profile_working_directory": True,
        "receipt_redaction": True,
        "run_denial_before_import_secret_namespace_effect": True,
        "repl_denial_before_import": True,
        "run": True,
        "source_wheel_parity": True,
    }


def _assert_fixture_lock(
    lock_path: Path,
    expected_records: tuple[tuple[str, str, str, str], ...],
) -> None:
    """Prove one deterministic lock retains both qualified ``*.query`` hooks."""

    lock = _read_lock(lock_path)
    raw_entries = lock.get("extensions")
    if not isinstance(raw_entries, list):
        raise HarnessFailure("fixture-lock-entries")
    records: list[tuple[str, str, str, str]] = []
    for entry in raw_entries:
        if not isinstance(entry, dict):
            raise HarnessFailure("fixture-lock-entry")
        manifest = entry.get("manifest")
        source = entry.get("source")
        if not isinstance(manifest, dict) or not isinstance(source, dict):
            raise HarnessFailure("fixture-lock-entry")
        name = manifest.get("name")
        namespace = manifest.get("namespace")
        kind = source.get("kind")
        value = source.get("value")
        if not all(isinstance(item, str) for item in (name, namespace, kind, value)):
            raise HarnessFailure("fixture-lock-entry")
        hooks = manifest.get("hooks")
        hook_names = (
            [hook.get("name") for hook in hooks if isinstance(hook, dict)]
            if isinstance(hooks, list)
            else []
        )
        if hook_names != ["query"]:
            raise HarnessFailure("fixture-lock-shared-hook")
        records.append(cast(tuple[str, str, str, str], (name, namespace, kind, value)))
    if records != sorted(records) or tuple(records) != tuple(sorted(expected_records)):
        raise HarnessFailure("fixture-lock-ordering")


def _assert_fixture_uninstalled(python: Path, workspace: Path) -> None:
    check = textwrap.dedent(
        """
        from importlib import metadata

        try:
            metadata.version("flow-wheel-fixture")
        except metadata.PackageNotFoundError:
            pass
        else:
            raise SystemExit(1)
        """
    )
    _run(
        "fixture-uninstall-verification",
        [str(python), "-c", check],
        cwd=workspace,
        environment=_environment(),
    )


def _validate(wheel_argument: Path | None) -> dict[str, Any]:  # noqa: PLR0912, PLR0915
    with tempfile.TemporaryDirectory(prefix="flow-extension-wheel-") as temporary_directory:
        temporary = Path(temporary_directory)
        dist_directory = temporary / "dist"
        dist_directory.mkdir()
        workspace = temporary / "workspace"
        workspace.mkdir()
        build_environment = _environment()
        if wheel_argument is None:
            flow_wheel = _build_flow_wheel(dist_directory, build_environment)
            wheel_source = "built"
        else:
            try:
                supplied = validate_wheel(wheel_argument, stage="provided-flow-wheel")
                flow_wheel = pin_wheel(
                    supplied,
                    temporary / "supplied-wheel",
                    stage="pin-provided-flow-wheel",
                ).path
            except WheelPinFailure as exc:
                raise HarnessFailure(f"provided-flow-wheel-{exc.detail}") from None
            wheel_source = "provided"

        fixture_wheel = _build_fixture_wheel(
            temporary / "fixture-package",
            dist_directory,
            build_environment,
        )
        venv_directory = temporary / "venv"
        _run(
            "create-clean-venv",
            [sys.executable, "-m", "venv", str(venv_directory)],
            cwd=workspace,
            environment=build_environment,
        )
        python = _venv_python(venv_directory)
        if not python.is_file():
            raise HarnessFailure("locate-clean-venv-python")
        _run(
            "install-local-wheels",
            [
                str(python),
                "-m",
                "pip",
                "install",
                "--no-index",
                "--no-deps",
                str(flow_wheel),
                str(fixture_wheel),
            ],
            cwd=workspace,
            environment=_environment(),
        )
        version = _flow(
            python,
            "--version",
            stage="wheel-version",
            cwd=workspace,
            environment=_environment(),
        ).stdout.strip()
        if not version:
            raise HarnessFailure("wheel-version-output")

        active_contracts = _run_installed_active_contracts(python, workspace)
        role_effect_coherence = _run_argument_coherence_contract(python, workspace)
        workflow_source, fixture_source, sqlite_source = _write_flow_sources(workspace)
        source_environment = _environment(source_checkout=True)
        wheel_environment = _environment()
        source_inspect = _json_output(
            "source-inspect-json",
            _flow(
                sys.executable,
                "inspect",
                str(workflow_source),
                "--format",
                "json",
                stage="source-inspect",
                cwd=workspace,
                environment=source_environment,
            ),
        )
        wheel_inspect = _json_output(
            "wheel-inspect-json",
            _flow(
                python,
                "inspect",
                str(workflow_source),
                "--format",
                "json",
                stage="wheel-inspect",
                cwd=workspace,
                environment=wheel_environment,
            ),
        )
        _assert_json_matches(source_inspect, wheel_inspect, "source-wheel-inspect-match")
        source_plan = _json_output(
            "source-plan-json",
            _flow(
                sys.executable,
                "plan",
                str(workflow_source),
                "--format",
                "json",
                stage="source-plan",
                cwd=workspace,
                environment=source_environment,
            ),
        )
        wheel_plan = _json_output(
            "wheel-plan-json",
            _flow(
                python,
                "plan",
                str(workflow_source),
                "--format",
                "json",
                stage="wheel-plan",
                cwd=workspace,
                environment=wheel_environment,
            ),
        )
        _assert_json_matches(source_plan, wheel_plan, "source-wheel-plan-match")
        diagnostic_source = workspace / "workflow-diagnostics.flow"
        diagnostic_source.write_text(
            'workflow cycle(value):\n  return cycle()\n\ncycle("ready")\n',
            encoding="utf-8",
        )
        source_diagnostics = _json_output(
            "source-workflow-diagnostics-json",
            _flow(
                sys.executable,
                "inspect",
                str(diagnostic_source),
                "--format",
                "json",
                stage="source-workflow-diagnostics",
                cwd=workspace,
                environment=source_environment,
                expected_returncode=1,
            ),
        )
        wheel_diagnostics = _json_output(
            "wheel-workflow-diagnostics-json",
            _flow(
                python,
                "inspect",
                str(diagnostic_source),
                "--format",
                "json",
                stage="wheel-workflow-diagnostics",
                cwd=workspace,
                environment=wheel_environment,
                expected_returncode=1,
            ),
        )
        _assert_json_matches(
            source_diagnostics,
            wheel_diagnostics,
            "source-wheel-workflow-diagnostics-match",
        )
        diagnostic_codes = {
            item.get("code")
            for item in wheel_diagnostics.get("diagnostics", [])
            if isinstance(item, dict)
        }
        if (
            "compose" not in json.dumps(wheel_inspect, sort_keys=True)
            or not {
                "missing-required-argument",
                "recursive-workflow-cycle",
            }
            <= diagnostic_codes
        ):
            raise HarnessFailure("stable-workflow-diagnostic")

        no_auto_marker = workspace / "no-auto-import.marker"
        _run_no_auto_extension_check(python, workspace, no_auto_marker)

        fixture_lock = workspace / "shared-query.extensions.lock.json"
        fixture_selectors = (
            "--extension",
            MODULE_FIXTURE,
            "--extension",
            f"entrypoint={ENTRY_POINT}",
        )
        validate_marker = workspace / "fixture-validate-import.marker"
        validate_output = _json_output(
            "fixture-validate-json",
            _flow(
                python,
                "extensions",
                "validate",
                *fixture_selectors,
                "--format",
                "json",
                stage="fixture-validate",
                cwd=workspace,
                environment=_environment(marker=validate_marker),
            ),
        )
        if not validate_marker.exists() or not validate_output.get("extension_code_imported"):
            raise HarnessFailure("fixture-validate-import")

        lock_marker = workspace / "fixture-lock-import.marker"
        lock_output = _json_output(
            "fixture-lock-json",
            _flow(
                python,
                "extensions",
                "lock",
                *fixture_selectors,
                "--lockfile",
                str(fixture_lock),
                "--format",
                "json",
                stage="fixture-lock",
                cwd=workspace,
                environment=_environment(marker=lock_marker),
            ),
        )
        if not lock_marker.exists() or not lock_output.get("extension_code_imported"):
            raise HarnessFailure("fixture-lock-import")
        expected_fixture_records = (
            ("fixture.module", "alpha", "module", MODULE_FIXTURE),
            ("fixture.entrypoint", "beta", "entry_point", ENTRY_POINT),
        )
        _assert_fixture_lock(fixture_lock, expected_fixture_records)
        first_fixture_lock = fixture_lock.read_bytes()
        repeated_lock_marker = workspace / "fixture-lock-repeat-import.marker"
        _flow(
            python,
            "extensions",
            "lock",
            *fixture_selectors,
            "--lockfile",
            str(fixture_lock),
            "--format",
            "json",
            stage="fixture-lock-repeat",
            cwd=workspace,
            environment=_environment(marker=repeated_lock_marker),
        )
        if not repeated_lock_marker.exists() or fixture_lock.read_bytes() != first_fixture_lock:
            raise HarnessFailure("fixture-lock-determinism")

        list_marker = workspace / "fixture-list-import.marker"
        list_output = _json_output(
            "fixture-list-json",
            _flow(
                python,
                "extensions",
                "list",
                *fixture_selectors,
                "--lockfile",
                str(fixture_lock),
                "--format",
                "json",
                stage="fixture-list",
                cwd=workspace,
                environment=_environment(marker=list_marker),
            ),
        )
        list_serialized = json.dumps(list_output, sort_keys=True)
        if (
            list_marker.exists()
            or list_output.get("extension_code_imported") is not False
            or "fixture.module" not in list_serialized
            or "fixture.entrypoint" not in list_serialized
        ):
            raise HarnessFailure("fixture-lock-only-list")
        describe_marker = workspace / "fixture-describe-import.marker"
        describe_output = _json_output(
            "fixture-describe-json",
            _flow(
                python,
                "extensions",
                "describe",
                "fixture.module",
                *fixture_selectors,
                "--lockfile",
                str(fixture_lock),
                "--format",
                "json",
                stage="fixture-describe",
                cwd=workspace,
                environment=_environment(marker=describe_marker),
            ),
        )
        if describe_marker.exists() or describe_output.get("extension_code_imported") is not False:
            raise HarnessFailure("fixture-lock-only-describe")

        no_import_steps = (
            ("inspect", "fixture-no-import-inspect"),
            ("plan", "fixture-no-import-plan"),
            ("run", "fixture-no-import-dry-run"),
        )
        for command, stage in no_import_steps:
            marker = workspace / f"{stage}.marker"
            arguments = [command, str(fixture_source)]
            if command == "run":
                arguments.extend(("--dry-run", "--format", "json"))
            else:
                arguments.extend(("--format", "json"))
            arguments.extend(
                (
                    *fixture_selectors,
                    "--lockfile",
                    str(fixture_lock),
                )
            )
            _flow(
                python,
                *arguments,
                stage=stage,
                cwd=workspace,
                environment=_environment(marker=marker),
            )
            if marker.exists():
                raise HarnessFailure(f"{stage}-imported")

        fixture_static_arguments = (*fixture_selectors, "--lockfile", str(fixture_lock))
        source_fixture_inspect = _json_output(
            "source-fixture-inspect-json",
            _flow(
                sys.executable,
                "inspect",
                str(fixture_source),
                "--format",
                "json",
                *fixture_static_arguments,
                stage="source-fixture-inspect",
                cwd=workspace,
                environment=source_environment,
            ),
        )
        wheel_fixture_inspect = _json_output(
            "wheel-fixture-inspect-json",
            _flow(
                python,
                "inspect",
                str(fixture_source),
                "--format",
                "json",
                *fixture_static_arguments,
                stage="wheel-fixture-inspect",
                cwd=workspace,
                environment=wheel_environment,
            ),
        )
        _assert_json_matches(
            source_fixture_inspect,
            wheel_fixture_inspect,
            "source-wheel-fixture-inspect-match",
        )
        source_fixture_plan = _json_output(
            "source-fixture-plan-json",
            _flow(
                sys.executable,
                "plan",
                str(fixture_source),
                "--format",
                "json",
                *fixture_static_arguments,
                stage="source-fixture-plan",
                cwd=workspace,
                environment=source_environment,
            ),
        )
        wheel_fixture_plan = _json_output(
            "wheel-fixture-plan-json",
            _flow(
                python,
                "plan",
                str(fixture_source),
                "--format",
                "json",
                *fixture_static_arguments,
                stage="wheel-fixture-plan",
                cwd=workspace,
                environment=wheel_environment,
            ),
        )
        _assert_json_matches(
            source_fixture_plan,
            wheel_fixture_plan,
            "source-wheel-fixture-plan-match",
        )
        fixture_plan_text = json.dumps(wheel_fixture_plan, sort_keys=True)
        if "alpha.query" not in fixture_plan_text or "beta.query" not in fixture_plan_text:
            raise HarnessFailure("fixture-static-qualified-metadata")

        execution_marker = workspace / "fixture-execution-import.marker"
        fixture_run = _flow(
            python,
            "run",
            str(fixture_source),
            *fixture_selectors,
            "--lockfile",
            str(fixture_lock),
            stage="fixture-explicit-execution",
            cwd=workspace,
            environment=_environment(marker=execution_marker),
        )
        if (
            not execution_marker.exists()
            or "alpha:module" not in fixture_run.stdout
            or "beta:entrypoint" not in fixture_run.stdout
        ):
            raise HarnessFailure("fixture-shared-hook-execution")

        collision = _flow(
            python,
            "extensions",
            "validate",
            "--extension",
            MODULE_FIXTURE,
            "--extension",
            f"entrypoint={COLLISION_ENTRY_POINT}",
            "--format",
            "json",
            stage="entry-point-collision",
            cwd=workspace,
            environment=_environment(),
            expected_returncode=1,
        )
        if "collision" not in f"{collision.stdout}\n{collision.stderr}".lower():
            raise HarnessFailure("entry-point-collision-diagnostic")

        sqlite_lock = workspace / "sqlite.extensions.lock.json"
        _flow(
            python,
            "extensions",
            "lock",
            "--extension",
            SQLITE_MODULE,
            "--lockfile",
            str(sqlite_lock),
            "--format",
            "json",
            stage="sqlite-lock",
            cwd=workspace,
            environment=_environment(),
        )
        _assert_lock_has_extension(sqlite_lock, "flow.sqlite")
        sqlite_plan = _json_output(
            "sqlite-plan-json",
            _flow(
                python,
                "plan",
                str(sqlite_source),
                "--format",
                "json",
                "--extension",
                SQLITE_MODULE,
                "--lockfile",
                str(sqlite_lock),
                stage="sqlite-static-metadata",
                cwd=workspace,
                environment=_environment(),
            ),
        )
        sqlite_plan_text = json.dumps(sqlite_plan, sort_keys=True)
        if "sqlite.execute" not in sqlite_plan_text or "destructive" not in sqlite_plan_text:
            raise HarnessFailure("sqlite-static-metadata")
        _run_no_import_preflight_check(
            python,
            workspace,
            workspace / "sqlite-preflight-import.marker",
            sqlite_source,
            sqlite_lock,
        )
        sqlite_run = _flow(
            python,
            "run",
            str(sqlite_source),
            "--allow-destructive",
            "--extension",
            SQLITE_MODULE,
            "--lockfile",
            str(sqlite_lock),
            stage="sqlite-acknowledged-execution",
            cwd=workspace,
            environment=_environment(),
        )
        if "ready" not in sqlite_run.stdout or not (workspace / "records.sqlite").is_file():
            raise HarnessFailure("sqlite-acknowledged-execution")
        sqlite_policy = _run_sqlite_policy_acceptance(python, workspace, sqlite_lock)

        _run(
            "pip-check",
            [str(python), "-m", "pip", "check"],
            cwd=workspace,
            environment=_environment(),
        )
        _run(
            "fixture-uninstall",
            [str(python), "-m", "pip", "uninstall", "-y", "flow-wheel-fixture"],
            cwd=workspace,
            environment=_environment(),
        )
        _assert_fixture_uninstalled(python, workspace)

    return {
        "active_contracts": active_contracts,
        "collision_rejected": True,
        "entry_point_execution": True,
        "fixture_uninstalled": True,
        "flow_version": version,
        "flow_wheel": wheel_source,
        "lock_metadata": {"alpha": True, "beta": True, "sqlite": True},
        "no_automatic_extensions": True,
        "no_import": {"dry_run": True, "inspect": True, "plan": True},
        "pip_check": True,
        "role_effect_coherence": role_effect_coherence,
        "sqlite": {
            "acknowledged_execution": True,
            "argument_policy": sqlite_policy,
            "destructive_preflight": True,
            "static_metadata": True,
        },
        "shared_hook_namespaces": {
            "dispatch": True,
            "entry_point": True,
            "lock_validation": True,
            "module": True,
            "static_metadata": True,
        },
        "source_wheel_json_match": {
            "inspect": True,
            "namespaced_inspect": True,
            "namespaced_plan": True,
            "plan": True,
        },
        "stable_workflow_diagnostic": True,
    }


def _parse_arguments(arguments: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--wheel",
        type=Path,
        help="Use an existing Flow wheel instead of building one from this checkout.",
    )
    return parser.parse_args(arguments)


def main(arguments: Sequence[str] | None = None) -> int:
    parsed = _parse_arguments(arguments)
    try:
        evidence = _validate(parsed.wheel)
    except HarnessFailure as error:
        print(
            json.dumps({"result": "failed", "stage": error.stage}, sort_keys=True),
            file=sys.stderr,
        )
        return 1
    print(json.dumps({"result": "passed", **evidence}, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
