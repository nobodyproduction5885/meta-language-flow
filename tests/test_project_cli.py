from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from flow import cli, runtime
from flow.extensions.contracts import ExtensionHook, ExtensionManifest
from flow.extensions.lock import ExtensionSource, create_extension_lock, write_extension_lock
from flow.project_lifecycle import ProjectStatus, project_status
from flow.project_manifest import ProjectSelection, resolve_project_selection
from flow.receipt import load_receipt, verify_receipt

_WORKING_DIR_SECRET = "_".join(("FLOW", "WORKING", "DIR", "TEST", "SECRET"))
_WORKING_DIR_SOURCE = 'write("outputs/result.txt", "visible-output")\n'


def _write_filesystem_policy(path: Path, *, write_root: str) -> None:
    path.write_text(
        "[policy]\n"
        'schema_version = "1.0"\n\n'
        "[filesystem]\n"
        f'write_roots = ["{write_root}"]\n',
        encoding="utf-8",
    )


def _write_extension_lock_for_policy_preflight(root: Path) -> None:
    """Write data-only extension metadata; the module itself must never import."""

    source = ExtensionSource.parse("working_dir_policy_extension")
    manifest = ExtensionManifest(
        name="tests.working_dir_policy",
        namespace="working_dir_policy",
        version="1.0.0",
        description="Static metadata used by a preflight-order test.",
        flow_compatibility=f"=={cli.__version__}",
        hooks=(
            ExtensionHook(
                name="noop",
                description="No-op test hook.",
                capability="testing",
                maturity="stable",
                side_effects=("none",),
                destructive=False,
                executes_callable=False,
            ),
        ),
    )
    lock = create_extension_lock(((source, manifest),), flow_version=cli.__version__)
    write_extension_lock(lock, root / "flow.extensions.lock.json", flow_version=cli.__version__)


def _initialize_profile_working_dir_project(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    source: str = _WORKING_DIR_SOURCE,
    with_extension: bool = False,
) -> tuple[Path, Path]:
    """Create a locked project whose audit profile runs from ``workspace``."""

    (tmp_path / "flows").mkdir()
    (tmp_path / "workspace").mkdir()
    (tmp_path / "alternate").mkdir()
    entry = tmp_path / "flows" / "main.flow"
    entry.write_text(source, encoding="utf-8")
    policy = tmp_path / "flow.policy.toml"
    _write_filesystem_policy(policy, write_root="outputs")
    extension_sources = '["working_dir_policy_extension"]' if with_extension else "[]"
    (tmp_path / "flow.toml").write_text(
        "[project]\n"
        'schema_version = "1.0"\n'
        'name = "working-dir-lifecycle"\n'
        'version = "0.1.0"\n'
        'default_entry = "main"\n\n'
        "[entries]\n"
        'main = "flows/main.flow"\n\n'
        "[locking]\n"
        "required = true\n"
        'path = "flow.project.lock.json"\n\n'
        "[extensions]\n"
        'lockfile = "flow.extensions.lock.json"\n'
        f"sources = {extension_sources}\n\n"
        "[policy]\n"
        'path = "flow.policy.toml"\n\n'
        "[runtime]\n"
        'working_dir = "."\n'
        "shell_timeout = 10\n\n"
        "[profiles.audit.runtime]\n"
        'working_dir = "workspace"\n\n'
        "[environment.WORKING_DIR_SECRET]\n"
        f'from_env = "{_WORKING_DIR_SECRET}"\n'
        "secret = true\n"
        "required = true\n",
        encoding="utf-8",
    )
    if with_extension:
        _write_extension_lock_for_policy_preflight(tmp_path)
    monkeypatch.chdir(tmp_path)
    cli.main(["project", "lock"])
    return entry, policy


def _filesystem_finding(payload: dict[str, object], code: str) -> dict[str, object]:
    findings = payload["findings"]
    assert isinstance(findings, list)
    finding = next(
        item for item in findings if isinstance(item, dict) and item.get("code") == code
    )
    assert isinstance(finding, dict)
    return finding


def _effective_path_evidence(*, project_path: str, working_dir: str) -> list[str]:
    return [
        f"project_path={project_path}",
        "source_path=outputs/result.txt",
        f"working_dir={working_dir}",
    ]


def _assert_base_working_dir_policy_evidence(capsys: pytest.CaptureFixture[str]) -> None:
    cli.main(["policy", "check", "--entry", "main", "--format", "json"])
    first_check = capsys.readouterr().out
    cli.main(["policy", "check", "--entry", "main", "--format", "json"])
    assert capsys.readouterr().out == first_check
    payload = json.loads(first_check)
    assert payload["decision"] == "allow"
    assert _filesystem_finding(payload, "filesystem-write-path-allowed")["evidence"] == (
        _effective_path_evidence(project_path="outputs/result.txt", working_dir=".")
    )

    cli.main(["policy", "explain", "--entry", "main"])
    first_explain = capsys.readouterr().out
    cli.main(["policy", "explain", "--entry", "main"])
    assert capsys.readouterr().out == first_explain
    assert (
        "Evidence: project_path=outputs/result.txt, source_path=outputs/result.txt, "
        "working_dir=."
    ) in first_explain


def _assert_profile_working_dir_denial(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    private_secret: str,
) -> None:
    with pytest.raises(SystemExit) as policy_exit:
        cli.main(
            ["policy", "check", "--entry", "main", "--profile", "audit", "--format", "json"]
        )
    assert policy_exit.value.code == 1
    policy_payload = json.loads(capsys.readouterr().out)
    assert policy_payload["decision"] == "deny"
    assert _filesystem_finding(policy_payload, "filesystem-write-path-denied")["evidence"] == (
        _effective_path_evidence(
            project_path="workspace/outputs/result.txt",
            working_dir="workspace",
        )
    )
    with pytest.raises(SystemExit) as text_check_exit:
        cli.main(["policy", "check", "--entry", "main", "--profile", "audit"])
    assert text_check_exit.value.code == 1
    assert capsys.readouterr().out == "decision=deny\n"
    with pytest.raises(SystemExit) as text_explain_exit:
        cli.main(["policy", "explain", "--entry", "main", "--profile", "audit"])
    assert text_explain_exit.value.code == 1
    assert (
        "Evidence: project_path=workspace/outputs/result.txt, "
        "source_path=outputs/result.txt, working_dir=workspace"
    ) in capsys.readouterr().out
    with pytest.raises(SystemExit) as explain_exit:
        cli.main(
            ["policy", "explain", "--entry", "main", "--profile", "audit", "--format", "json"]
        )
    assert explain_exit.value.code == 1
    assert json.loads(capsys.readouterr().out) == policy_payload

    with pytest.raises(SystemExit) as validation_exit:
        cli.main(["project", "validate", "--profile", "audit", "--format", "json"])
    assert validation_exit.value.code == 1
    assert json.loads(capsys.readouterr().out)["result"] == "invalid"

    receipt_path = tmp_path / "profile-policy-denied.json"
    with pytest.raises(SystemExit) as run_exit:
        cli.main(
            [
                "run",
                "--entry",
                "main",
                "--profile",
                "audit",
                "--receipt",
                str(receipt_path),
            ]
        )
    assert run_exit.value.code == 1
    assert not (tmp_path / "workspace" / "outputs" / "result.txt").exists()
    receipt = load_receipt(receipt_path)
    assert verify_receipt(receipt).valid is True
    assert receipt.execution.exit_category == "policy-denied"
    assert receipt.execution.started is False
    assert receipt.execution.completed is False
    receipt_json = receipt.to_json()
    assert str(tmp_path) not in receipt_json
    assert _WORKING_DIR_SECRET not in receipt_json
    assert private_secret not in receipt_json
    assert "visible-output" not in receipt_json
    assert "outputs/result.txt" not in receipt_json


def _assert_profile_runtime_change_makes_lock_stale(
    manifest_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    original_manifest = manifest_path.read_text(encoding="utf-8")
    manifest_path.write_text(
        original_manifest.replace('working_dir = "workspace"', 'working_dir = "alternate"'),
        encoding="utf-8",
    )
    with pytest.raises(SystemExit) as stale_exit:
        cli.main(["project", "lock", "--check", "--format", "json"])
    assert stale_exit.value.code == 1
    stale_payload = json.loads(capsys.readouterr().out)
    assert stale_payload["lock"] == {"reasons": ["manifest"], "status": "stale"}
    manifest_path.write_text(original_manifest, encoding="utf-8")


def _allow_profile_working_dir(
    tmp_path: Path,
    policy_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _write_filesystem_policy(policy_path, write_root="workspace/outputs")
    cli.main(["project", "lock"])
    capsys.readouterr()
    cli.main(["policy", "check", "--entry", "main", "--profile", "audit", "--format", "json"])
    payload = json.loads(capsys.readouterr().out)
    assert payload["decision"] == "allow"
    assert _filesystem_finding(payload, "filesystem-write-path-allowed")["evidence"] == (
        _effective_path_evidence(
            project_path="workspace/outputs/result.txt",
            working_dir="workspace",
        )
    )
    cli.main(["policy", "explain", "--entry", "main", "--profile", "audit", "--format", "json"])
    assert json.loads(capsys.readouterr().out) == payload
    cli.main(["project", "validate", "--profile", "audit", "--format", "json"])
    assert json.loads(capsys.readouterr().out)["result"] == "valid"

    monkeypatch.setenv(_WORKING_DIR_SECRET, "profile-secret-value")
    cli.main(["run", "--entry", "main", "--profile", "audit"])
    assert (
        tmp_path / "workspace" / "outputs" / "result.txt"
    ).read_text(encoding="utf-8") == "visible-output"


def _initialize_locked_project(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    name: str,
    source: str,
    policy: str | None = None,
) -> Path:
    """Create a canonical project whose lock commits to the supplied source."""

    monkeypatch.chdir(tmp_path)
    cli.main(["project", "init", "--name", name])
    entry = tmp_path / "flows" / "main.flow"
    entry.write_text(source, encoding="utf-8")
    if policy is not None:
        (tmp_path / "flow.policy.toml").write_text(policy, encoding="utf-8")
        manifest = tmp_path / "flow.toml"
        manifest.write_text(
            manifest.read_text(encoding="utf-8")
            + '\n[policy]\npath = "flow.policy.toml"\n',
            encoding="utf-8",
        )
    cli.main(["project", "lock"])
    return entry


def test_canonical_project_lifecycle_commands(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    manifest = tmp_path / "flow.toml"
    receipt = tmp_path / "run.json"
    bundle = tmp_path / "demo.flowbundle"

    cli.main(["project", "init", "--path", str(manifest), "--name", "demo"])
    cli.main(["project", "lock"])
    cli.main(["project", "lock", "--check"])
    cli.main(["project", "status", "--format", "json"])
    cli.main(["project", "validate"])
    cli.main(["plan", "--entry", "main", "--format", "json"])
    cli.main(["inspect", "--entry", "main", "--format", "json"])
    cli.main(["policy", "check", "--entry", "main"])
    cli.main(["project", "bundle", "--output", str(bundle)])
    cli.main(["project", "verify", str(bundle)])
    cli.main(["project", "inspect-bundle", str(bundle), "--format", "json"])
    cli.main(["run", "--entry", "main", "--receipt", str(receipt)])
    cli.main(["receipt", "verify", str(receipt)])
    cli.main(["receipt", "compare", str(receipt), str(receipt)])

    assert manifest.is_file()
    assert (tmp_path / "flow.project.lock.json").is_file()
    assert bundle.is_file()
    assert receipt.is_file()


def test_declared_direct_file_cannot_bypass_fresh_project_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    manifest = tmp_path / "flow.toml"
    cli.main(["project", "init", "--path", str(manifest), "--name", "demo"])
    cli.main(["project", "lock"])
    entry = tmp_path / "flows" / "main.flow"
    entry.write_text('print "changed"\n', encoding="utf-8")

    with pytest.raises(SystemExit) as excinfo:
        cli.main(["run", str(entry)])

    assert excinfo.value.code == 1


def test_stale_lock_run_writes_a_truthful_requested_receipt_before_static_analysis(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    cli.main(["project", "init", "--name", "stale-receipt"])
    cli.main(["project", "lock"])
    (tmp_path / "flows" / "main.flow").write_text(
        'print "changed after lock"\n',
        encoding="utf-8",
    )
    receipt_path = tmp_path / "stale-lock.json"

    with pytest.raises(SystemExit) as excinfo:
        cli.main(["run", "--entry", "main", "--receipt", str(receipt_path)])

    assert excinfo.value.code == 1
    receipt = load_receipt(receipt_path)
    assert receipt.execution.exit_category == "stale-lock"
    assert receipt.execution.started is False
    assert receipt.identity.source_sha256 is not None


def test_policy_denial_writes_a_pre_execution_receipt_and_never_runs_the_sentinel(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _initialize_locked_project(
        tmp_path,
        monkeypatch,
        name="policy-denied-receipt",
        source=(
            'write("policy-sentinel.txt", "must-not-run")\n'
            'http_get("https://blocked.example.invalid/")\n'
        ),
        policy=(
            "[policy]\n"
            'schema_version = "1.0"\n\n'
            "[capabilities]\n"
            'deny = ["http"]\n'
        ),
    )
    receipt_path = tmp_path / "policy-denied.json"

    with pytest.raises(SystemExit) as excinfo:
        cli.main(["run", "--entry", "main", "--receipt", str(receipt_path)])

    assert excinfo.value.code == 1
    assert not (tmp_path / "policy-sentinel.txt").exists()
    receipt = load_receipt(receipt_path)
    assert verify_receipt(receipt).valid is True
    assert receipt.execution.exit_category == "policy-denied"
    assert receipt.execution.started is False
    assert receipt.execution.completed is False
    assert receipt.execution.error is not None
    assert receipt.execution.error.stage == "policy"
    assert receipt.execution.error.exception_type is None
    assert "blocked.example.invalid" not in receipt.to_json()


def test_destructive_acknowledgement_denial_writes_a_pre_execution_receipt(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _initialize_locked_project(
        tmp_path,
        monkeypatch,
        name="destructive-ack-receipt",
        source=(
            'write("ack-sentinel.txt", "must-not-run")\n'
            'rm("ack-victim.txt")\n'
        ),
    )
    victim = tmp_path / "ack-victim.txt"
    victim.write_text("preserve", encoding="utf-8")
    receipt_path = tmp_path / "destructive-ack.json"

    with pytest.raises(SystemExit) as excinfo:
        cli.main(["run", "--entry", "main", "--receipt", str(receipt_path)])

    assert excinfo.value.code == 1
    assert not (tmp_path / "ack-sentinel.txt").exists()
    assert victim.read_text(encoding="utf-8") == "preserve"
    receipt = load_receipt(receipt_path)
    assert verify_receipt(receipt).valid is True
    assert receipt.execution.exit_category == "destructive-acknowledgement-denied"
    assert receipt.execution.started is False
    assert receipt.execution.completed is False
    assert receipt.plan.destructive_acknowledgement is False
    assert receipt.execution.error is not None
    assert receipt.execution.error.stage == "destructive-acknowledgement"


def test_compile_and_runtime_failures_write_truthful_bounded_receipts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    compile_project = tmp_path / "compile"
    compile_project.mkdir()
    _initialize_locked_project(
        compile_project,
        monkeypatch,
        name="compile-failure-receipt",
        source="value = (1 + )\n",
    )
    compile_receipt_path = compile_project / "compile.json"

    with pytest.raises(SystemExit) as compile_exit:
        cli.main(["run", "--entry", "main", "--receipt", str(compile_receipt_path)])

    assert compile_exit.value.code == 1
    compile_receipt = load_receipt(compile_receipt_path)
    assert verify_receipt(compile_receipt).valid is True
    assert compile_receipt.execution.exit_category == "compile-failed"
    assert compile_receipt.execution.started is False
    assert compile_receipt.execution.completed is False
    assert compile_receipt.execution.error is not None
    assert compile_receipt.execution.error.stage == "compile"
    assert "value = (1 + )" not in compile_receipt.to_json()

    runtime_project = tmp_path / "runtime"
    runtime_project.mkdir()
    _initialize_locked_project(
        runtime_project,
        monkeypatch,
        name="runtime-failure-receipt",
        source="value = 1 / 0\n",
    )
    runtime_receipt_path = runtime_project / "runtime.json"

    with pytest.raises(SystemExit) as runtime_exit:
        cli.main(["run", "--entry", "main", "--receipt", str(runtime_receipt_path)])

    assert runtime_exit.value.code == 1
    runtime_receipt = load_receipt(runtime_receipt_path)
    assert verify_receipt(runtime_receipt).valid is True
    assert runtime_receipt.execution.exit_category == "runtime-failed"
    assert runtime_receipt.execution.started is True
    assert runtime_receipt.execution.completed is False
    assert runtime_receipt.execution.error is not None
    assert runtime_receipt.execution.error.stage == "runtime"
    assert runtime_receipt.execution.error.exception_type == "ZeroDivisionError"
    assert "division by zero" not in runtime_receipt.to_json()


def test_named_entry_and_positional_file_are_rejected_together(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    manifest = tmp_path / "flow.toml"
    cli.main(["project", "init", "--path", str(manifest), "--name", "demo"])

    with pytest.raises(SystemExit) as excinfo:
        cli.main(["plan", "flows/main.flow", "--entry", "main"])

    assert excinfo.value.code == 1


def test_one_project_lock_covers_base_and_profile_policy_artifacts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Writing with one profile must not leave another profile permanently stale."""

    monkeypatch.chdir(tmp_path)
    flows = tmp_path / "flows"
    flows.mkdir()
    (flows / "main.flow").write_text('print "main"\n', encoding="utf-8")
    (tmp_path / "flow.policy.toml").write_text(
        '[policy]\nschema_version = "1.0"\n', encoding="utf-8"
    )
    (tmp_path / "flow.alt.policy.toml").write_text(
        '[policy]\nschema_version = "1.0"\nincomplete_plan = "allow"\n', encoding="utf-8"
    )
    (tmp_path / "flow.toml").write_text(
        """[project]
schema_version = "1.0"
name = "profile-lock"
version = "0.1.0"
default_entry = "main"

[entries]
main = "flows/main.flow"

[locking]
required = true
path = "flow.project.lock.json"

[policy]
path = "flow.policy.toml"

[profiles.alt.policy]
path = "flow.alt.policy.toml"
""",
        encoding="utf-8",
    )

    cli.main(["project", "lock"])
    lock_path = tmp_path / "flow.project.lock.json"
    initial_bytes = lock_path.read_bytes()
    cli.main(["project", "lock", "--profile", "alt", "--check"])
    cli.main(["project", "lock", "--profile", "alt"])
    assert lock_path.read_bytes() == initial_bytes
    cli.main(["project", "lock", "--check"])


def test_bundle_refuses_a_stale_unselected_profile_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A default bundle cannot silently omit drift in another declared profile."""

    monkeypatch.chdir(tmp_path)
    cli.main(["project", "init", "--name", "all-profile-bundle"])
    (tmp_path / "flow.alt.policy.toml").write_text(
        '[policy]\nschema_version = "1.0"\n', encoding="utf-8"
    )
    manifest_path = tmp_path / "flow.toml"
    manifest_path.write_text(
        manifest_path.read_text(encoding="utf-8")
        + '\n[profiles.alt.policy]\npath = "flow.alt.policy.toml"\n',
        encoding="utf-8",
    )
    cli.main(["project", "lock"])
    (tmp_path / "flow.alt.policy.toml").write_text(
        '[policy]\nschema_version = "1.0"\nincomplete_plan = "allow"\n',
        encoding="utf-8",
    )
    output = tmp_path / "default.flowbundle"

    with pytest.raises(SystemExit) as excinfo:
        cli.main(["project", "bundle", "--output", str(output)])

    assert excinfo.value.code == 1
    assert not output.exists()


def test_canonical_run_rejects_an_execution_plan_that_differs_from_preflight(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The receipt and policy preflight must describe the exact executed plan."""

    monkeypatch.chdir(tmp_path)
    cli.main(["project", "init", "--name", "plan-parity"])
    cli.main(["project", "lock"])
    original_plan_source = cli.plan_source
    calls = 0

    def inconsistent_plan_source(*args: object, **kwargs: object) -> object:
        nonlocal calls
        calls += 1
        report = original_plan_source(*args, **kwargs)
        if calls == 2:
            return replace(report, warnings=("post-import-plan-mismatch",))
        return report

    monkeypatch.setattr(cli, "plan_source", inconsistent_plan_source)
    receipt_path = tmp_path / "plan-parity.json"

    with pytest.raises(SystemExit) as excinfo:
        cli.main(["run", "--entry", "main", "--receipt", str(receipt_path)])

    assert excinfo.value.code == 1
    receipt = load_receipt(receipt_path)
    assert receipt.execution.exit_category == "extension-failed"
    output = capsys.readouterr()
    assert "preflight-plan-mismatch" in output.err
    assert "Hello from Flow" not in output.out


def test_project_status_public_model_round_trips_without_absolute_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    cli.main(["project", "init", "--name", "status-demo"])
    cli.main(["project", "lock"])

    status = project_status(
        resolve_project_selection(require_project=True),
        flow_version=cli.__version__,
    )
    restored = ProjectStatus.from_dict(status.to_dict())

    assert restored.to_dict() == status.to_dict()
    assert str(tmp_path) not in restored.to_json()


def test_project_validate_path_uses_the_selected_project_not_the_current_one(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    current = tmp_path / "current"
    selected = tmp_path / "selected"
    cli.project_init(str(current / "flow.toml"), "current", False)
    cli.project_init(str(selected / "flow.toml"), "selected", False)
    (current / "flows" / "main.flow").write_text("value = (1 + )\n", encoding="utf-8")
    monkeypatch.chdir(current)
    capsys.readouterr()

    cli.main(["project", "validate", "--path", str(selected), "--format", "json"])

    output = capsys.readouterr().out
    payload = json.loads(output)
    assert payload["result"] == "valid"
    assert payload["entries"][0]["policy"]["plan_file"] == "flows/main.flow"
    assert str(selected) not in output


def test_profile_working_dir_governs_policy_plan_run_receipt_and_lock(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Profile runtime CWD must be part of project-relative policy evaluation."""

    _entry, policy_path = _initialize_profile_working_dir_project(tmp_path, monkeypatch)
    manifest_path = tmp_path / "flow.toml"
    capsys.readouterr()

    _assert_base_working_dir_policy_evidence(capsys)

    cli.main(["plan", "--entry", "main", "--format", "json"])
    assert json.loads(capsys.readouterr().out)["compile_status"] == "ok"
    cli.main(["plan", "--entry", "main", "--profile", "audit", "--format", "json"])
    assert json.loads(capsys.readouterr().out)["compile_status"] == "ok"
    assert not (tmp_path / "outputs" / "result.txt").exists()

    monkeypatch.setenv(_WORKING_DIR_SECRET, "base-secret-value")
    cli.main(["run", "--entry", "main"])
    assert (tmp_path / "outputs" / "result.txt").read_text(encoding="utf-8") == "visible-output"
    assert not (tmp_path / "workspace" / "outputs" / "result.txt").exists()
    monkeypatch.delenv(_WORKING_DIR_SECRET)
    capsys.readouterr()

    denied_secret = "-".join(("profile", "denied", "secret", "marker"))
    monkeypatch.setenv(_WORKING_DIR_SECRET, denied_secret)
    _assert_profile_working_dir_denial(tmp_path, capsys, denied_secret)
    monkeypatch.delenv(_WORKING_DIR_SECRET)
    _assert_profile_runtime_change_makes_lock_stale(manifest_path, capsys)
    _allow_profile_working_dir(tmp_path, policy_path, monkeypatch, capsys)


def test_non_dot_profile_plan_and_dry_run_outputs_are_deterministic(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Plan and dry-run retain matching stable output under an active profile CWD."""

    _initialize_profile_working_dir_project(tmp_path, monkeypatch)
    capsys.readouterr()

    plan_text_args = ["plan", "--entry", "main", "--profile", "audit"]
    cli.main(plan_text_args)
    plan_text = capsys.readouterr().out
    cli.main(plan_text_args)
    assert capsys.readouterr().out == plan_text
    cli.main(["run", "--entry", "main", "--profile", "audit", "--dry-run"])
    assert capsys.readouterr().out == plan_text

    plan_json_args = [*plan_text_args, "--format", "json"]
    cli.main(plan_json_args)
    plan_json = capsys.readouterr().out
    cli.main(plan_json_args)
    assert capsys.readouterr().out == plan_json
    cli.main(
        ["run", "--entry", "main", "--profile", "audit", "--dry-run", "--format", "json"]
    )
    assert capsys.readouterr().out == plan_json


def test_non_dot_policy_denial_precedes_import_activation_namespace_and_effects(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An effective-path denial stops every executable boundary before it starts."""

    source = (
        'write("outputs/result.txt", "visible-output")\n'
        'rm("outputs/victim.txt")\n'
        'mv("outputs/source.txt", "outputs/moved.txt")\n'
        'sh("echo subprocess-sentinel")\n'
        'http_get("https://network-sentinel.invalid/")\n'
    )
    _initialize_profile_working_dir_project(
        tmp_path,
        monkeypatch,
        source=source,
        with_extension=True,
    )
    workspace_outputs = tmp_path / "workspace" / "outputs"
    workspace_outputs.mkdir()
    victim = workspace_outputs / "victim.txt"
    source_file = workspace_outputs / "source.txt"
    victim.write_text("preserve", encoding="utf-8")
    source_file.write_text("preserve", encoding="utf-8")
    forbidden_calls: list[str] = []

    def forbidden(label: str):  # type: ignore[no-untyped-def]
        def fail(*_args: object, **_kwargs: object) -> object:
            forbidden_calls.append(label)
            raise AssertionError(f"policy denial invoked {label}")

        return fail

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
    monkeypatch.setattr(cli, "_new_execution_namespace", forbidden("namespace"))
    monkeypatch.setattr(ProjectSelection, "resolve_environment", forbidden("secret-resolution"))
    monkeypatch.setattr(ProjectSelection, "activation", forbidden("activation"))
    monkeypatch.setattr(runtime, "write", forbidden("write"))
    monkeypatch.setattr(runtime, "rm", forbidden("delete"))
    monkeypatch.setattr(runtime, "mv", forbidden("move"))
    monkeypatch.setattr(runtime, "sh", forbidden("shell"))
    monkeypatch.setattr(runtime.subprocess, "check_output", forbidden("subprocess"))
    monkeypatch.setattr(runtime, "http_get", forbidden("network"))

    receipt_path = tmp_path / "denied-before-effects.json"
    with pytest.raises(SystemExit) as run_exit:
        cli.main(
            [
                "run",
                "--entry",
                "main",
                "--profile",
                "audit",
                "--receipt",
                str(receipt_path),
            ]
        )

    assert run_exit.value.code == 1
    assert forbidden_calls == []
    assert not (workspace_outputs / "result.txt").exists()
    assert victim.read_text(encoding="utf-8") == "preserve"
    assert source_file.read_text(encoding="utf-8") == "preserve"
    assert not (workspace_outputs / "moved.txt").exists()
    receipt = load_receipt(receipt_path)
    assert receipt.execution.exit_category == "policy-denied"
    assert receipt.execution.started is False
    assert verify_receipt(receipt).valid is True


def test_canonical_repl_profile_working_dir_denies_then_allows_submission(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Canonical REPL submissions use the selected profile CWD before activation."""

    _entry, policy_path = _initialize_profile_working_dir_project(tmp_path, monkeypatch)
    capsys.readouterr()
    denied_inputs = iter(['write("outputs/repl-denied.txt", "denied")', "", None])

    def denied_input(_: str) -> str:
        item = next(denied_inputs)
        if item is None:
            raise EOFError
        return item

    monkeypatch.setattr("builtins.input", denied_input)
    cli.repl(profile="audit")
    denied_output = capsys.readouterr()
    assert "Execution policy blocked" in denied_output.err
    assert _WORKING_DIR_SECRET not in denied_output.out + denied_output.err
    assert not (tmp_path / "workspace" / "outputs" / "repl-denied.txt").exists()

    _write_filesystem_policy(policy_path, write_root="workspace/outputs")
    cli.main(["project", "lock"])
    capsys.readouterr()
    monkeypatch.setenv(_WORKING_DIR_SECRET, "repl-secret-value")
    allowed_inputs = iter(['write("outputs/repl-allowed.txt", "allowed")', "", None])

    def allowed_input(_: str) -> str:
        item = next(allowed_inputs)
        if item is None:
            raise EOFError
        return item

    monkeypatch.setattr("builtins.input", allowed_input)
    cli.repl(profile="audit")
    allowed_output = capsys.readouterr()
    assert "Execution policy blocked" not in allowed_output.err
    assert (
        tmp_path / "workspace" / "outputs" / "repl-allowed.txt"
    ).read_text(encoding="utf-8") == "allowed"


def test_canonical_repl_policy_denial_precedes_secret_resolution_and_execution(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    flows = tmp_path / "flows"
    flows.mkdir()
    (flows / "main.flow").write_text('print "safe"\n', encoding="utf-8")
    (tmp_path / "flow.policy.toml").write_text(
        """[policy]
schema_version = "1.0"

[capabilities]
deny = ["filesystem"]
""",
        encoding="utf-8",
    )
    (tmp_path / "flow.toml").write_text(
        """[project]
schema_version = "1.0"
name = "repl-policy"
version = "0.1.0"
default_entry = "main"

[entries]
main = "flows/main.flow"

[locking]
required = true
path = "flow.project.lock.json"

[policy]
path = "flow.policy.toml"

[environment.REQUIRED_REPL_SECRET]
from_env = "MISSING_REPL_SECRET"
secret = true
required = true
""",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    cli.main(["project", "lock"])
    inputs = iter(['write "denied" to "repl-sentinel.txt"', "", None])

    def read_submission(_: str) -> str:
        item = next(inputs)
        if item is None:
            raise EOFError
        return item

    monkeypatch.setattr("builtins.input", read_submission)

    cli.repl()

    captured = capsys.readouterr()
    assert "Execution policy blocked" in captured.err
    assert "MISSING_REPL_SECRET" not in captured.out + captured.err
    assert not (tmp_path / "repl-sentinel.txt").exists()


def test_project_validate_bounds_entry_read_failures(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A selected entry may disappear after resolution without leaking a traceback."""

    monkeypatch.chdir(tmp_path)
    cli.main(["project", "init", "--name", "entry-read-failure"])

    def missing_entry(*_args: object, **_kwargs: object) -> object:
        raise FileNotFoundError("entry disappeared after selection")

    monkeypatch.setattr(cli, "plan_file", missing_entry)

    with pytest.raises(SystemExit) as excinfo:
        cli.main(["project", "validate"])

    assert excinfo.value.code == 1
    error = capsys.readouterr().err
    assert "Project Validation Error" in error
    assert "entry disappeared after selection" in error
    assert "Traceback" not in error


@pytest.mark.parametrize("action", ("check", "explain"))
def test_policy_commands_bound_entry_read_failures(
    action: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Both policy surfaces must keep post-resolution read failures public and bounded."""

    monkeypatch.chdir(tmp_path)
    cli.main(["project", "init", "--name", "policy-read-failure"])

    def missing_entry(*_args: object, **_kwargs: object) -> object:
        raise FileNotFoundError("entry disappeared after selection")

    monkeypatch.setattr(cli, "plan_file", missing_entry)

    with pytest.raises(SystemExit) as excinfo:
        cli.main(["policy", action, "--entry", "main"])

    assert excinfo.value.code == 1
    error = capsys.readouterr().err
    assert "Policy Error" in error
    assert "entry disappeared after selection" in error
    assert "Traceback" not in error
