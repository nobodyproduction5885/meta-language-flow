"""Focused tests for schema-1.0 static execution policies."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from flow.extensions.contracts import (
    LEGACY_MANIFEST_SCHEMA_VERSION,
    ExtensionArgument,
    ExtensionHook,
    ExtensionManifest,
    extension_operation_metadata,
)
from flow.extensions.sqlite import SQLiteExtension
from flow.planning import plan_source
from flow.policy import (
    POLICY_SCHEMA_VERSION,
    ExecutionPolicy,
    PolicyError,
    PolicyEvaluation,
    effective_project_path,
    evaluate_policy,
    load_policy,
)
from flow.workflows import WorkflowAnalysisContext


def _finding_codes(evaluation: PolicyEvaluation) -> set[str]:
    return {finding.code for finding in evaluation.findings}


def _path_evidence(*, source_path: str, working_dir: str) -> tuple[str, ...]:
    project_path = (
        source_path
        if working_dir == "."
        else working_dir
        if source_path == "."
        else f"{working_dir}/{source_path}"
    )
    return (
        f"project_path={project_path}",
        f"source_path={source_path}",
        f"working_dir={working_dir}",
    )


def _filesystem_evidence(
    evaluation: PolicyEvaluation,
    *,
    operation: str,
    code: str,
) -> set[tuple[str, ...]]:
    return {
        finding.evidence
        for finding in evaluation.findings
        if finding.operation == operation and finding.code == code
    }


def _sqlite_context(*, legacy: bool = False) -> WorkflowAnalysisContext:
    manifest = SQLiteExtension().manifest()
    if legacy:
        payload = manifest.to_dict()
        payload["schema_version"] = LEGACY_MANIFEST_SCHEMA_VERSION
        payload["hooks"] = [
            {key: value for key, value in hook.items() if key != "arguments"}
            for hook in payload["hooks"]  # type: ignore[union-attr]
        ]
        manifest = ExtensionManifest.from_dict(payload)
    operations = {
        f"{manifest.namespace}.{hook.name}": extension_operation_metadata(manifest, hook)
        for hook in manifest.hooks
    }
    return WorkflowAnalysisContext.with_extensions(
        operations,
        namespaces=frozenset({manifest.namespace}),
    )


def test_policy_round_trips_canonical_json_and_toml(tmp_path: Path) -> None:
    policy = ExecutionPolicy(
        incomplete_plan="uncertain",
        capabilities_allow=("shell", "filesystem", "http"),
        capabilities_deny=("network-admin",),
        side_effects_allow=("network", "filesystem-read", "filesystem-write"),
        extension_allow_namespaces=("sqlite",),
        network_allow_hosts=("API.EXAMPLE.COM",),
        shell_allow_executables=("python", "git"),
        filesystem_read_roots=("inputs", "data"),
        filesystem_write_roots=("outputs", "data"),
    )

    json_text = policy.to_json()
    assert json_text == policy.to_json()
    assert json_text.endswith("\n")
    assert not json_text.endswith("\n\n")
    assert json.loads(json_text) == policy.to_dict()
    assert ExecutionPolicy.from_json(json_text) == policy
    assert ExecutionPolicy.from_toml(policy.to_toml()) == policy

    toml_path = tmp_path / "flow.policy.toml"
    json_path = tmp_path / "flow.policy.json"
    toml_path.write_text(policy.to_toml(), encoding="utf-8")
    json_path.write_text(json_text, encoding="utf-8")
    assert load_policy(toml_path) == policy
    assert load_policy(json_path) == policy


def test_policy_schema_rejects_unknown_data_and_duplicate_json_keys() -> None:
    with pytest.raises(PolicyError, match="invalid-policy-section"):
        ExecutionPolicy.from_dict(
            {
                "policy": {
                    "schema_version": POLICY_SCHEMA_VERSION,
                    "unexpected": "value",
                }
            }
        )

    with pytest.raises(PolicyError, match="conflicting-capability-rules"):
        ExecutionPolicy.from_dict(
            {
                "policy": {"schema_version": POLICY_SCHEMA_VERSION},
                "capabilities": {"allow": ["filesystem"], "deny": ["filesystem"]},
            }
        )

    duplicate_key_json = '{"policy":{"schema_version":"1.0"},"policy":{"schema_version":"1.0"}}'
    with pytest.raises(PolicyError, match="duplicate-policy-json-key"):
        ExecutionPolicy.from_json(duplicate_key_json)


def test_policy_allows_known_literal_network_shell_and_filesystem_evidence() -> None:
    report = plan_source(
        "\n".join(
            (
                'read("inputs/source.txt")',
                'write("outputs/result.txt", "done")',
                'http_get("https://api.example.com/v1")',
                'sh("git status")',
            )
        )
        + "\n",
        file="safe.flow",
    )
    policy = ExecutionPolicy(
        capabilities_allow=("filesystem", "http", "shell"),
        side_effects_allow=(
            "environment-read",
            "filesystem-read",
            "filesystem-write",
            "network",
            "process",
        ),
        network_allow_hosts=("api.example.com",),
        shell_allow_executables=("git",),
        filesystem_read_roots=("inputs",),
        filesystem_write_roots=("outputs",),
    )

    evaluation = evaluate_policy(policy, report)

    assert report.plan_complete is True
    assert evaluation.decision == "allow"
    assert {
        "network-host-allowed",
        "shell-executable-allowed",
        "filesystem-read-path-allowed",
        "filesystem-write-path-allowed",
    } <= _finding_codes(evaluation)
    assert PolicyEvaluation.from_json(evaluation.to_json()) == evaluation


def test_policy_denies_capability_side_effect_destructive_namespace_and_literals() -> None:
    extension_context = WorkflowAnalysisContext.with_extensions(
        {
            "sqlite.query": ExtensionHook(
                name="query",
                description="Run a static query.",
                capability="sqlite",
                maturity="stable",
                side_effects=("none",),
                destructive=False,
                executes_callable=False,
            )
        },
        namespaces=frozenset({"sqlite"}),
    )
    report = plan_source(
        "\n".join(
            (
                'rm("data/victim.txt")',
                'http_get("https://blocked.example.com/v1")',
                'sh("python -V")',
                'write("../outside.txt", "no")',
                'sqlite.query("select 1")',
            )
        )
        + "\n",
        file="denied.flow",
        context=extension_context,
    )
    policy = ExecutionPolicy(
        capabilities_deny=("http",),
        side_effects_deny=("filesystem-delete",),
        destructive="deny",
        extension_allow_namespaces=("other",),
        network_allow_hosts=("api.example.com",),
        shell_allow_executables=("git",),
        filesystem_write_roots=("outputs",),
    )

    evaluation = evaluate_policy(policy, report)

    assert evaluation.decision == "deny"
    assert evaluation.destructive_acknowledgement_required is True
    assert {
        "capability-denied",
        "side-effect-denied",
        "destructive-operation-denied",
        "extension-namespace-denied",
        "network-host-denied",
        "shell-executable-denied",
        "filesystem-write-path-denied",
    } <= _finding_codes(evaluation)


@pytest.mark.parametrize(
    ("incomplete_plan", "expected"),
    (("deny", "deny"), ("uncertain", "uncertain"), ("allow", "allow")),
)
def test_policy_never_guesses_an_unresolved_host(
    incomplete_plan: str,
    expected: str,
) -> None:
    report = plan_source("http_get(secret_url)\n", file="unresolved.flow")
    policy = ExecutionPolicy(
        incomplete_plan=incomplete_plan,  # type: ignore[arg-type]
        network_allow_hosts=("api.example.com",),
    )

    evaluation = evaluate_policy(policy, report)

    assert evaluation.decision == expected
    assert "network-host-uncertain" in _finding_codes(evaluation)
    assert "secret_url" not in evaluation.to_json()


@pytest.mark.parametrize(
    ("destructive", "expected_decision", "expected_finding"),
    (
        ("allow-with-acknowledgement", "allow", "destructive-acknowledgement-required"),
        ("allow", "allow", "destructive-operation-allowed"),
        ("deny", "deny", "destructive-operation-denied"),
    ),
)
def test_policy_destructive_modes_preserve_the_independent_acknowledgement_gate(
    destructive: str,
    expected_decision: str,
    expected_finding: str,
) -> None:
    report = plan_source('rm("data/victim.txt")\n', file="destructive.flow")

    evaluation = evaluate_policy(
        ExecutionPolicy(destructive=destructive),  # type: ignore[arg-type]
        report,
    )

    assert evaluation.decision == expected_decision
    assert evaluation.destructive_acknowledgement_required is True
    assert expected_finding in _finding_codes(evaluation)


def test_policy_distinguishes_literal_and_unresolved_shell_and_filesystem_arguments() -> None:
    policy = ExecutionPolicy(
        incomplete_plan="uncertain",
        filesystem_write_roots=("outputs",),
        shell_allow_executables=("git",),
    )
    literal_report = plan_source(
        'sh("git status")\nwrite("outputs/result.txt", "done")\n',
        file="literal.flow",
    )
    literal = evaluate_policy(policy, literal_report)

    assert literal.decision == "allow"
    assert {
        "shell-executable-allowed",
        "filesystem-write-path-allowed",
    } <= _finding_codes(literal)

    unresolved_report = plan_source(
        "sh(private_shell_marker_7f)\nwrite(private_path_marker_7f, private_payload_marker_7f)\n",
        file="unresolved.flow",
    )
    unresolved = evaluate_policy(policy, unresolved_report)

    assert unresolved.decision == "uncertain"
    assert {
        "shell-executable-uncertain",
        "filesystem-write-path-uncertain",
    } <= _finding_codes(unresolved)
    serialized = unresolved.to_json()
    assert "private_shell_marker_7f" not in serialized
    assert "private_path_marker_7f" not in serialized
    assert "private_payload_marker_7f" not in serialized


@pytest.mark.parametrize(
    ("working_dir", "source_path", "project_path"),
    (
        (".", "outputs/result.txt", "outputs/result.txt"),
        ("workspace", "outputs/result.txt", "workspace/outputs/result.txt"),
        (
            "workspace/nested",
            "outputs/result.txt",
            "workspace/nested/outputs/result.txt",
        ),
        ("workspace/nested", ".", "workspace/nested"),
    ),
)
def test_effective_project_path_combines_static_project_identities(
    working_dir: str,
    source_path: str,
    project_path: str,
) -> None:
    result = effective_project_path(working_dir, source_path)

    assert result.failure is None
    assert result.source_path == source_path
    assert result.working_dir == working_dir
    assert result.project_path == project_path


@pytest.mark.parametrize(
    ("working_dir", "write_root", "expected_decision", "expected_code"),
    (
        ("workspace", "outputs", "deny", "filesystem-write-path-denied"),
        ("workspace", "workspace/outputs", "allow", "filesystem-write-path-allowed"),
        (
            "workspace/nested",
            "workspace/nested/outputs",
            "allow",
            "filesystem-write-path-allowed",
        ),
    ),
)
def test_policy_compares_paths_against_effective_project_working_directory(
    working_dir: str,
    write_root: str,
    expected_decision: str,
    expected_code: str,
) -> None:
    report = plan_source('write("outputs/result.txt", "done")\n', file="working-dir.flow")
    evaluation = evaluate_policy(
        ExecutionPolicy(filesystem_write_roots=(write_root,)),
        report,
        project_working_dir=working_dir,
    )

    assert evaluation.decision == expected_decision
    assert _filesystem_evidence(
        evaluation,
        operation="write",
        code=expected_code,
    ) == {_path_evidence(source_path="outputs/result.txt", working_dir=working_dir)}


def test_policy_keeps_unresolved_effective_filesystem_paths_uncertain() -> None:
    report = plan_source(
        'write(private_effective_path_marker, "done")\n',
        file="unresolved-effective-path.flow",
    )
    evaluation = evaluate_policy(
        ExecutionPolicy(
            incomplete_plan="uncertain",
            filesystem_write_roots=("workspace/outputs",),
        ),
        report,
        project_working_dir="workspace",
    )

    assert evaluation.decision == "uncertain"
    assert _filesystem_evidence(
        evaluation,
        operation="write",
        code="filesystem-write-path-uncertain",
    ) == {()}
    assert "private_effective_path_marker" not in evaluation.to_json()


def test_policy_does_not_guess_namespaced_extension_path_roles() -> None:
    context = WorkflowAnalysisContext.with_extensions(
        {
            "storage.persist": ExtensionHook(
                name="persist",
                description="Persist extension-owned data.",
                capability="storage",
                maturity="stable",
                side_effects=("filesystem-write",),
                destructive=False,
                executes_callable=False,
            )
        },
        namespaces=frozenset({"storage"}),
    )
    report = plan_source('storage.persist("outputs/result.txt")\n', context=context)
    evaluation = evaluate_policy(
        ExecutionPolicy(
            incomplete_plan="uncertain",
            filesystem_write_roots=("workspace/outputs",),
        ),
        report,
        project_working_dir="workspace",
    )

    assert evaluation.decision == "uncertain"
    assert _filesystem_evidence(
        evaluation,
        operation="storage.persist",
        code="filesystem-write-path-uncertain",
    ) == {()}


@pytest.mark.parametrize(
    "literal_path",
    (
        "/outside.txt",
        "C:/outside.txt",
        r"\rooted.txt",
        r"outputs\ambiguous.txt",
        "../outside.txt",
        "outputs//empty-component.txt",
        "nul\x00path",
        "",
    ),
    ids=(
        "posix-absolute",
        "windows-drive",
        "rooted-backslash",
        "ambiguous-backslash",
        "traversal",
        "empty-component",
        "nul",
        "empty",
    ),
)
def test_policy_denies_malformed_effective_source_paths(literal_path: str) -> None:
    report = plan_source(
        f"write({literal_path!r}, 'done')\n",
        file="malformed-effective-path.flow",
    )
    evaluation = evaluate_policy(
        ExecutionPolicy(filesystem_write_roots=("workspace/outputs",)),
        report,
        project_working_dir="workspace",
    )

    assert evaluation.decision == "deny"
    assert _filesystem_evidence(
        evaluation,
        operation="write",
        code="filesystem-write-path-denied",
    ) == {()}


@pytest.mark.parametrize(
    ("operation", "source", "read_paths", "write_paths"),
    (
        ("read", 'read("inputs/read.txt")\n', ("inputs/read.txt",), ()),
        ("exists", 'exists("inputs/exists.txt")\n', ("inputs/exists.txt",), ()),
        ("files", 'files("*.txt", "inputs")\n', ("inputs",), ()),
        ("write", 'write("outputs/write.txt", "done")\n', (), ("outputs/write.txt",)),
        ("append", 'append("outputs/append.txt", "done")\n', (), ("outputs/append.txt",)),
        ("mkdir", 'mkdir("outputs/directory")\n', (), ("outputs/directory",)),
        ("rm", 'rm("outputs/remove.txt")\n', (), ("outputs/remove.txt",)),
        (
            "cp",
            'cp("inputs/copy.txt", "outputs/copy.txt")\n',
            ("inputs/copy.txt",),
            ("outputs/copy.txt",),
        ),
        (
            "mv",
            'mv("inputs/move.txt", "outputs/move.txt")\n',
            ("inputs/move.txt",),
            ("inputs/move.txt", "outputs/move.txt"),
        ),
        ("csv_read", 'csv_read("inputs/data.csv")\n', ("inputs/data.csv",), ()),
        ("csv_write", 'csv_write("outputs/data.csv", [])\n', (), ("outputs/data.csv",)),
        (
            "template_file",
            'template_file("inputs/template.txt")\n',
            ("inputs/template.txt",),
            (),
        ),
        (
            "zip_create",
            'zip_create("outputs/archive.zip", "inputs/archive-source")\n',
            ("inputs/archive-source",),
            ("outputs/archive.zip",),
        ),
        (
            "zip_extract",
            'zip_extract("inputs/archive.zip", "outputs/unzipped")\n',
            ("inputs/archive.zip",),
            ("outputs/unzipped",),
        ),
        (
            "tar_create",
            'tar_create("outputs/archive.tar.gz", "inputs/archive-source", "gz")\n',
            ("inputs/archive-source",),
            ("outputs/archive.tar.gz",),
        ),
        (
            "tar_extract",
            'tar_extract("inputs/archive.tar.gz", "outputs/untarred")\n',
            ("inputs/archive.tar.gz",),
            ("outputs/untarred",),
        ),
    ),
)
def test_policy_applies_effective_paths_to_all_core_filesystem_roles(
    operation: str,
    source: str,
    read_paths: tuple[str, ...],
    write_paths: tuple[str, ...],
) -> None:
    working_dir = "workspace/nested"
    report = plan_source(source, file=f"{operation}.flow")
    evaluation = evaluate_policy(
        ExecutionPolicy(
            destructive="allow",
            filesystem_read_roots=("workspace/nested/inputs",),
            filesystem_write_roots=("workspace/nested/inputs", "workspace/nested/outputs"),
        ),
        report,
        project_working_dir=working_dir,
    )

    assert report.plan_complete is True
    assert evaluation.decision == "allow"
    assert _filesystem_evidence(
        evaluation,
        operation=operation,
        code="filesystem-read-path-allowed",
    ) == {_path_evidence(source_path=path, working_dir=working_dir) for path in read_paths}
    assert _filesystem_evidence(
        evaluation,
        operation=operation,
        code="filesystem-write-path-allowed",
    ) == {_path_evidence(source_path=path, working_dir=working_dir) for path in write_paths}


def test_sqlite_argument_roles_are_profile_aware_and_sensitive_values_are_redacted() -> None:
    sql_marker = "select-secret-marker-m10"
    parameter_marker = "parameter-secret-marker-m10"
    report = plan_source(
        "\n".join(
            (
                f'sqlite.query("data/items.db", "{sql_marker}", ["{parameter_marker}"])',
                f'sqlite.execute("data/items.db", "{sql_marker}", ["{parameter_marker}"])',
            )
        )
        + "\n",
        file="sqlite-policy.flow",
        context=_sqlite_context(),
    )
    evaluation = evaluate_policy(
        ExecutionPolicy(
            destructive="allow",
            filesystem_read_roots=("workspace/data",),
            filesystem_write_roots=("workspace/data",),
        ),
        report,
        project_working_dir="workspace",
    )

    public_plan = json.dumps(report.to_dict(), sort_keys=True)
    public_policy = evaluation.to_json()
    assert report.plan_complete is True
    assert evaluation.decision == "allow"
    assert sql_marker not in public_plan + public_policy
    assert parameter_marker not in public_plan + public_policy
    assert public_plan.count("<sensitive>") == 4
    assert _filesystem_evidence(
        evaluation,
        operation="sqlite.query",
        code="filesystem-read-path-allowed",
    ) == {_path_evidence(source_path="data/items.db", working_dir="workspace")}
    assert _filesystem_evidence(
        evaluation,
        operation="sqlite.execute",
        code="filesystem-write-path-allowed",
    ) == {_path_evidence(source_path="data/items.db", working_dir="workspace")}


@pytest.mark.parametrize(
    ("path_source", "expected_decision", "expected_code"),
    [
        ("database_path", "uncertain", "filesystem-read-path-uncertain"),
        ('"../outside.db"', "deny", "filesystem-read-path-denied"),
        ('"C:/outside.db"', "deny", "filesystem-read-path-denied"),
        ('"denied/items.db"', "deny", "filesystem-read-path-denied"),
    ],
)
def test_sqlite_path_policy_denies_or_preserves_uncertainty(
    path_source: str,
    expected_decision: str,
    expected_code: str,
) -> None:
    report = plan_source(
        f'sqlite.query({path_source}, "select 1", [])\n',
        context=_sqlite_context(),
    )
    evaluation = evaluate_policy(
        ExecutionPolicy(
            incomplete_plan="uncertain",
            filesystem_read_roots=("allowed",),
        ),
        report,
    )

    assert evaluation.decision == expected_decision
    assert expected_code in _finding_codes(evaluation)


def test_legacy_extension_metadata_is_readable_but_argument_policy_is_uncertain() -> None:
    report = plan_source(
        'sqlite.query("allowed/items.db", "select 1", [])\n',
        context=_sqlite_context(legacy=True),
    )
    evaluation = evaluate_policy(
        ExecutionPolicy(
            incomplete_plan="uncertain",
            filesystem_read_roots=("allowed",),
        ),
        report,
    )

    assert report.steps[0].extension_argument_schema_version == "1.0"
    assert report.steps[0].argument_metadata == ()
    assert evaluation.decision == "uncertain"
    assert "filesystem-read-path-uncertain" in _finding_codes(evaluation)


def test_extension_network_and_shell_roles_drive_existing_allowlists() -> None:
    hook = ExtensionHook(
        "invoke",
        "Invoke one remote executable.",
        "integration",
        "preview",
        ("network", "process"),
        False,
        False,
        arguments=(
            ExtensionArgument(
                "host", 0, "Remote host.", True, False, ("network-host",)
            ),
            ExtensionArgument(
                "executable",
                1,
                "Executable name.",
                True,
                False,
                ("shell-executable",),
            ),
        ),
    )
    manifest = ExtensionManifest(
        "tests.remote",
        "remote",
        "1.0.0",
        "Static remote test metadata.",
        ">=2.2.0rc1,<3.0",
        (hook,),
    )
    context = WorkflowAnalysisContext.with_extensions(
        {"remote.invoke": extension_operation_metadata(manifest, hook)},
        namespaces=frozenset({"remote"}),
    )
    policy = ExecutionPolicy(
        network_allow_hosts=("api.example",),
        shell_allow_executables=("python",),
    )

    allowed = evaluate_policy(
        policy,
        plan_source('remote.invoke("api.example", "python")\n', context=context),
    )
    denied = evaluate_policy(
        policy,
        plan_source('remote.invoke("other.example", "bash")\n', context=context),
    )

    assert allowed.decision == "allow"
    assert {"network-host-allowed", "shell-executable-allowed"} <= _finding_codes(allowed)
    assert denied.decision == "deny"
    assert {"network-host-denied", "shell-executable-denied"} <= _finding_codes(denied)

    uncertain = evaluate_policy(
        policy,
        plan_source(
            'remote.invoke(dynamic_host, "python")\n',
            file="extension-uncertain.flow",
            context=context,
        ),
    )
    network_finding = next(
        finding for finding in uncertain.findings if finding.code == "network-host-uncertain"
    )
    assert network_finding.remediation == (
        "Use a literal host whose value is in network.allow_hosts."
    )
    assert "HTTP" not in network_finding.remediation


def test_extension_delete_path_role_uses_existing_write_roots() -> None:
    hook = ExtensionHook(
        "remove",
        "Remove one local artifact.",
        "filesystem",
        "preview",
        ("filesystem-delete",),
        True,
        False,
        arguments=(
            ExtensionArgument(
                "path",
                0,
                "Project-relative artifact path.",
                True,
                False,
                ("filesystem-delete-path",),
            ),
        ),
    )
    manifest = ExtensionManifest(
        "tests.cleanup",
        "cleanup",
        "1.0.0",
        "Static cleanup test metadata.",
        ">=2.2.0rc1,<3.0",
        (hook,),
    )
    context = WorkflowAnalysisContext.with_extensions(
        {"cleanup.remove": extension_operation_metadata(manifest, hook)},
        namespaces=frozenset({"cleanup"}),
    )
    evaluation = evaluate_policy(
        ExecutionPolicy(
            destructive="allow",
            filesystem_write_roots=("outputs",),
        ),
        plan_source('cleanup.remove("outputs/result.txt")\n', context=context),
    )

    assert evaluation.decision == "allow"
    assert "filesystem-write-path-allowed" in _finding_codes(evaluation)
