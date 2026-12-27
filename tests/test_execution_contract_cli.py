from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

from flow import cli, runtime
from flow.atomic import canonical_json_bytes

PROJECT_ROOT = Path(__file__).resolve().parents[1]
FIXTURE_ROOT = PROJECT_ROOT / "tests" / "fixtures" / "execution_contract"


def _copy_fixture(name: str, destination: Path) -> Path:
    source = FIXTURE_ROOT / name
    assert source.is_file(), f"Missing execution-contract fixture: {source}"
    target = destination / name
    target.write_text(source.read_text(encoding="utf-8"), encoding="utf-8")
    return target


def test_plan_and_dry_run_are_byte_identical_and_do_not_execute(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    workflow = _copy_fixture("write.flow", tmp_path)
    monkeypatch.chdir(tmp_path)

    cli.main(["plan", str(workflow)])
    plan_text = capsys.readouterr().out
    cli.main(["run", str(workflow), "--dry-run"])
    dry_run_text = capsys.readouterr().out

    assert plan_text == dry_run_text
    assert plan_text.endswith("\n")
    assert not (tmp_path / "written.txt").exists()

    cli.main(["plan", str(workflow), "--format", "json"])
    plan_json = capsys.readouterr().out
    cli.main(["run", str(workflow), "--dry-run", "--format", "json"])
    dry_run_json = capsys.readouterr().out

    assert plan_json == dry_run_json
    payload = json.loads(plan_json)
    assert payload["file"] == "write.flow"
    assert payload["execution_performed"] is False
    assert payload["operating_system_sandbox"] is False
    assert str(tmp_path) not in plan_json
    assert not (tmp_path / "written.txt").exists()


def test_direct_file_public_identity_is_private_path_free_across_cli_surfaces(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    private_marker = "private-parent-secret-dgf001"
    private_parent = tmp_path / private_marker
    private_parent.mkdir()
    workflow = private_parent / "sentinel-private-parent.flow"
    workflow.write_text(
        (FIXTURE_ROOT / "write.flow").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    receipt = private_parent / "run.receipt.json"
    monkeypatch.chdir(private_parent)

    cli.main(["inspect", workflow.name, "--format", "json"])
    inspection_json = capsys.readouterr().out
    cli.main(["plan", workflow.name, "--format", "json"])
    plan_json = capsys.readouterr().out
    cli.main(["run", workflow.name, "--dry-run", "--format", "json"])
    dry_run_json = capsys.readouterr().out
    cli.main(["policy", "check", workflow.name, "--format", "json"])
    policy_check_json = capsys.readouterr().out
    cli.main(["policy", "explain", workflow.name, "--format", "json"])
    policy_explain_json = capsys.readouterr().out
    cli.main(["policy", "explain", workflow.name])
    policy_explain_text = capsys.readouterr().out
    cli.main(["run", workflow.name, "--receipt", receipt.name])
    execution_output = capsys.readouterr()

    inspection = json.loads(inspection_json)
    plan = json.loads(plan_json)
    receipt_payload = json.loads(receipt.read_text(encoding="utf-8"))
    assert inspection["file"] == workflow.name
    assert plan["file"] == workflow.name
    assert plan_json == dry_run_json
    assert json.loads(policy_check_json)["plan_file"] == workflow.name
    assert policy_explain_json == policy_check_json
    assert f"Plan file: {workflow.name}\n" in policy_explain_text
    assert (
        receipt_payload["identity"]["plan_sha256"]
        == hashlib.sha256(canonical_json_bytes(plan)).hexdigest()
    )
    assert (private_parent / "written.txt").read_text(encoding="utf-8") == "fixture payload"

    public_evidence = "".join(
        (
            inspection_json,
            plan_json,
            dry_run_json,
            policy_check_json,
            policy_explain_json,
            policy_explain_text,
            execution_output.out,
            execution_output.err,
            receipt.read_text(encoding="utf-8"),
        )
    )
    assert private_marker not in public_evidence
    assert str(private_parent) not in public_evidence

    monkeypatch.setattr(cli, "compile_flow", lambda *_args, **_kwargs: "if\n")
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["run", workflow.name])

    assert excinfo.value.code == 1
    execution_error = capsys.readouterr().err
    assert workflow.name in execution_error
    assert private_marker not in execution_error
    assert str(private_parent) not in execution_error


def test_canonical_project_public_surfaces_keep_project_relative_identity(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    project_root = tmp_path / "canonical-private-parent-dgf001"
    project_root.mkdir()
    monkeypatch.chdir(project_root)
    cli.main(["project", "init", "--name", "identity-regression"])
    capsys.readouterr()
    cli.main(["project", "lock"])
    capsys.readouterr()

    cli.main(["plan", "--entry", "main", "--format", "json"])
    plan_json = capsys.readouterr().out
    cli.main(["run", "--entry", "main", "--dry-run", "--format", "json"])
    dry_run_json = capsys.readouterr().out
    cli.main(["inspect", "--entry", "main", "--format", "json"])
    inspection_json = capsys.readouterr().out
    cli.main(["policy", "check", "--entry", "main", "--format", "json"])
    policy_check_json = capsys.readouterr().out
    cli.main(["policy", "explain", "--entry", "main", "--format", "json"])
    policy_explain_json = capsys.readouterr().out
    cli.main(["policy", "explain", "--entry", "main"])
    policy_explain_text = capsys.readouterr().out

    assert plan_json == dry_run_json
    assert json.loads(plan_json)["file"] == "flows/main.flow"
    assert json.loads(inspection_json)["file"] == "flows/main.flow"
    assert json.loads(policy_check_json)["plan_file"] == "flows/main.flow"
    assert policy_explain_json == policy_check_json
    assert "Plan file: flows/main.flow\n" in policy_explain_text
    public_evidence = "".join(
        (
            plan_json,
            inspection_json,
            policy_check_json,
            policy_explain_json,
            policy_explain_text,
        )
    )
    assert str(project_root) not in public_evidence


def test_plan_cli_does_not_load_a_configured_extension(tmp_path: Path) -> None:
    extension = tmp_path / "exploding_extension.py"
    extension.write_text("raise AssertionError('extension imported')\n", encoding="utf-8")
    workflow = _copy_fixture("write.flow", tmp_path)
    environment = dict(os.environ)
    environment["FLOW_EXTENSION_PATH"] = "exploding_extension"
    environment["PYTHONPATH"] = os.pathsep.join(
        [str(tmp_path), str(PROJECT_ROOT / "src"), environment.get("PYTHONPATH", "")]
    )

    result = subprocess.run(
        [sys.executable, "-m", "flow", "plan", str(workflow), "--format", "json"],
        capture_output=True,
        check=False,
        cwd=tmp_path,
        env=environment,
        text=True,
    )

    assert result.returncode == 0
    assert json.loads(result.stdout)["compile_status"] == "ok"
    assert "extension imported" not in result.stderr
    assert not (tmp_path / "written.txt").exists()


def test_run_blocks_before_namespace_or_any_earlier_side_effect(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    workflow = _copy_fixture("harmless_before_destructive.flow", tmp_path)
    victim = tmp_path / "later-destructive.txt"
    victim.write_text("preserve", encoding="utf-8")
    namespace_created = False

    def forbidden_namespace() -> dict[str, object]:
        nonlocal namespace_created
        namespace_created = True
        raise AssertionError("destructive preflight created an execution namespace")

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "_new_execution_namespace", forbidden_namespace)

    with pytest.raises(SystemExit) as excinfo:
        cli.main(["run", str(workflow)])

    assert excinfo.value.code == 1
    error = capsys.readouterr().err
    assert workflow.name in error
    assert str(tmp_path) not in error
    assert "rm" in error
    assert "line 2" in error
    assert "filesystem-delete" in error
    assert "--allow-destructive" in error
    assert "no workflow execution occurred" in error.lower()
    assert namespace_created is False
    assert not (tmp_path / "harmless.txt").exists()
    assert victim.read_text(encoding="utf-8") == "preserve"


@pytest.mark.parametrize("fixture_name", ["acknowledged_destructive.flow", "move.flow"])
def test_run_allow_destructive_executes_acknowledged_file_operations(
    fixture_name: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workflow = _copy_fixture(fixture_name, tmp_path)
    monkeypatch.chdir(tmp_path)

    if fixture_name == "acknowledged_destructive.flow":
        victim = tmp_path / "acknowledged-victim.txt"
        victim.write_text("remove me", encoding="utf-8")
    else:
        victim = tmp_path / "source.txt"
        victim.write_text("move me", encoding="utf-8")

    cli.main(["run", str(workflow), "--allow-destructive"])

    assert not victim.exists()
    if fixture_name == "move.flow":
        assert (tmp_path / "destination.txt").read_text(encoding="utf-8") == "move me"


def test_incomplete_non_destructive_execution_warns_about_static_limits(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    workflow = _copy_fixture("dynamic_callback.flow", tmp_path)
    monkeypatch.chdir(tmp_path)

    cli.main(["run", str(workflow)])

    warning = capsys.readouterr().err.lower()
    assert "static analysis is incomplete" in warning
    assert "dynamic" in warning
    assert "not a sandbox" in warning


@pytest.mark.parametrize(
    ("source", "expected_label"),
    [
        ('((rm))("victim.txt")\n', "proven destructive operation"),
        ('[rm][0]("victim.txt")\n', "possible destructive operation"),
    ],
)
def test_indirect_destructive_call_shapes_are_blocked_before_execution(
    source: str,
    expected_label: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    workflow = tmp_path / "indirect.flow"
    workflow.write_text(source, encoding="utf-8")
    victim = tmp_path / "victim.txt"
    victim.write_text("preserve", encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    with pytest.raises(SystemExit) as excinfo:
        cli.main(["run", str(workflow)])

    assert excinfo.value.code == 1
    error = capsys.readouterr().err.lower()
    assert expected_label in error
    assert "--allow-destructive" in error
    assert victim.read_text(encoding="utf-8") == "preserve"


def test_destructive_acknowledgement_is_invocation_local_and_not_environmental(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    workflow = _copy_fixture("acknowledged_destructive.flow", tmp_path)
    victim = tmp_path / "acknowledged-victim.txt"
    victim.write_text("first", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("FLOW_ALLOW_DESTRUCTIVE", "1")

    cli.main(["run", str(workflow), "--allow-destructive"])
    assert not victim.exists()

    victim.write_text("second", encoding="utf-8")
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["run", str(workflow)])

    assert excinfo.value.code == 1
    assert victim.read_text(encoding="utf-8") == "second"
    assert "--allow-destructive" in capsys.readouterr().err


def test_uncalled_destructive_workflow_allows_safe_top_level_execution(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workflow = _copy_fixture("uncalled_destructive_workflow.flow", tmp_path)
    victim = tmp_path / "victim.txt"
    victim.write_text("preserve", encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    cli.main(["run", str(workflow)])

    assert (tmp_path / "safe.txt").read_text(encoding="utf-8") == "safe"
    assert victim.read_text(encoding="utf-8") == "preserve"


def test_duplicate_workflow_definition_is_rejected_before_execution(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    workflow = tmp_path / "redefined-workflow.flow"
    workflow.write_text(
        """\
workflow cleanup():
  delete "victim.txt"

workflow cleanup():
  print "safe"

cleanup()
""",
        encoding="utf-8",
    )
    victim = tmp_path / "victim.txt"
    victim.write_text("preserve", encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    with pytest.raises(SystemExit) as excinfo:
        cli.main(["run", str(workflow)])

    assert excinfo.value.code == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "compilation error" in captured.err.lower()
    assert "duplicates the definition" in captured.err
    assert victim.read_text(encoding="utf-8") == "preserve"


def test_reachable_destructive_workflow_blocks_before_runtime_activation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    workflow = _copy_fixture("direct_destructive_workflow.flow", tmp_path)
    victim = tmp_path / "victim.txt"
    victim.write_text("preserve", encoding="utf-8")
    forbidden_calls: list[str] = []
    before_environment = dict(os.environ)
    before_safe_globals = dict(runtime.SAFE_GLOBALS)

    def forbidden(label: str) -> Callable[..., None]:
        def fail(*_args: object, **_kwargs: object) -> None:
            forbidden_calls.append(label)
            raise AssertionError(f"preflight invoked {label}")

        return fail

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "_new_execution_namespace", forbidden("namespace"))
    monkeypatch.setattr(
        cli.ExtensionManager,
        "discover_selected",
        forbidden("extension-discovery"),
    )
    monkeypatch.setattr(
        cli.ExtensionManager,
        "register_selected",
        forbidden("extension-registration"),
    )
    monkeypatch.setattr(runtime, "rm", forbidden("runtime"))

    with pytest.raises(SystemExit) as excinfo:
        cli.main(["run", str(workflow)])

    assert excinfo.value.code == 1
    error = capsys.readouterr().err.lower()
    assert "proven destructive operation" in error
    assert "rm at line 2" in error
    assert "--allow-destructive" in error
    assert forbidden_calls == []
    assert dict(os.environ) == before_environment
    assert runtime.SAFE_GLOBALS == before_safe_globals
    assert victim.read_text(encoding="utf-8") == "preserve"


def test_runtime_name_workflow_collision_is_rejected_before_execution(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    workflow = _copy_fixture("ambiguous_reachable_destructive_workflow.flow", tmp_path)
    victim = tmp_path / "victim.txt"
    victim.write_text("preserve", encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    with pytest.raises(SystemExit) as excinfo:
        cli.main(["run", str(workflow)])

    assert excinfo.value.code == 1
    error = capsys.readouterr().err.lower()
    assert "compilation error" in error
    assert "collides" in error
    assert victim.read_text(encoding="utf-8") == "preserve"
    assert not (tmp_path / "moved.txt").exists()


def test_nested_workflow_is_rejected_before_execution(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    workflow = tmp_path / "nested-reachable.flow"
    workflow.write_text(
        """\
workflow outer():
  workflow cleanup():
    delete "victim.txt"
  cleanup()

outer()
""",
        encoding="utf-8",
    )
    victim = tmp_path / "victim.txt"
    victim.write_text("preserve", encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    with pytest.raises(SystemExit) as excinfo:
        cli.main(["run", str(workflow)])

    assert excinfo.value.code == 1
    error = capsys.readouterr().err.lower()
    assert "compilation error" in error
    assert "top level" in error
    assert victim.read_text(encoding="utf-8") == "preserve"


def test_indirect_known_destructive_workflow_is_blocked(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    workflow = tmp_path / "indirect-workflow.flow"
    workflow.write_text(
        """\
workflow cleanup():
  delete "victim.txt"

[cleanup][0]()
""",
        encoding="utf-8",
    )
    victim = tmp_path / "victim.txt"
    victim.write_text("preserve", encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    with pytest.raises(SystemExit) as excinfo:
        cli.main(["run", str(workflow)])

    assert excinfo.value.code == 1
    error = capsys.readouterr().err.lower()
    assert "possible destructive operation" in error
    assert "rm at line 2" in error
    assert victim.read_text(encoding="utf-8") == "preserve"


def test_acknowledged_reachable_destructive_workflow_executes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workflow = _copy_fixture("direct_destructive_workflow.flow", tmp_path)
    victim = tmp_path / "victim.txt"
    victim.write_text("remove", encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    cli.main(["run", str(workflow), "--allow-destructive"])

    assert not victim.exists()


def test_transitively_reachable_destructive_workflow_is_blocked(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    workflow = _copy_fixture("transitive_destructive_workflow.flow", tmp_path)
    victim = tmp_path / "victim.txt"
    victim.write_text("preserve", encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    with pytest.raises(SystemExit) as excinfo:
        cli.main(["run", str(workflow)])

    assert excinfo.value.code == 1
    assert "rm at line 2" in capsys.readouterr().err.lower()
    assert victim.read_text(encoding="utf-8") == "preserve"


def test_unreachable_cycle_is_rejected_before_any_top_level_execution(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    workflow = _copy_fixture("unreachable_destructive_cycle.flow", tmp_path)
    victim = tmp_path / "victim.txt"
    victim.write_text("preserve", encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    with pytest.raises(SystemExit) as excinfo:
        cli.main(["run", str(workflow)])

    assert excinfo.value.code == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "recursive workflow cycle" in captured.err.lower()
    assert "first -> second -> first" in captured.err
    assert victim.read_text(encoding="utf-8") == "preserve"


def test_reachable_destructive_cycle_is_rejected_before_execution(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    workflow = _copy_fixture("reachable_destructive_cycle.flow", tmp_path)
    victim = tmp_path / "victim.txt"
    victim.write_text("preserve", encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    with pytest.raises(SystemExit) as excinfo:
        cli.main(["run", str(workflow)])

    assert excinfo.value.code == 1
    error = capsys.readouterr().err.lower()
    assert "compilation error" in error
    assert "recursive workflow cycle" in error
    assert "first -> second -> first" in error
    assert victim.read_text(encoding="utf-8") == "preserve"


@pytest.mark.parametrize(
    "fixture_name",
    ["simulated_destructive_direct.flow", "simulated_destructive_legacy.flow"],
)
def test_simulated_destructive_marker_reaches_existing_migration_failure(
    fixture_name: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    workflow = _copy_fixture(fixture_name, tmp_path)
    marker = tmp_path / "side-effect.txt"
    monkeypatch.chdir(tmp_path)

    with pytest.raises(SystemExit) as excinfo:
        cli.main(["run", str(workflow)])

    assert excinfo.value.code == 1
    error = capsys.readouterr().err.lower()
    assert "simulated legacy integration" in error
    assert "destructive execution blocked" not in error
    assert "--allow-destructive" not in error
    assert not marker.exists()
