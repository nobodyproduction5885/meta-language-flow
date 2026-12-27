#!/usr/bin/env python3
"""Exercise the canonical Flow project lifecycle from an installed clean wheel.

The harness builds a wheel without network resolution unless ``--wheel`` points
at an existing artifact. It installs the wheel into an isolated virtual
environment, copies the audited preview project into a temporary workspace, and
performs only local static and safe runtime lifecycle actions. It leaves no
repository evidence behind and prints one compact public JSON result.
"""

from __future__ import annotations

import argparse
import copy
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import zipfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from smoke_dogfood_upgrade import HarnessFailure as WheelPinFailure
from smoke_dogfood_upgrade import _pin_wheel as pin_wheel
from smoke_dogfood_upgrade import _validate_wheel as validate_wheel

PROJECT_ROOT = Path(__file__).resolve().parents[1]
EXAMPLE_ROOT = PROJECT_ROOT / "examples" / "preview" / "project_lifecycle"


class HarnessFailure(RuntimeError):
    """A safe failure category that intentionally excludes captured command output."""

    def __init__(self, stage: str) -> None:
        super().__init__(stage)
        self.stage = stage


def _environment(*, secret_marker: str | None = None) -> dict[str, str]:
    """Return a controlled environment for isolated wheel commands."""

    environment = os.environ.copy()
    environment.pop("PYTHONPATH", None)
    # Never allow an unrelated caller-supplied project secret into the clean
    # environment.  A unique synthetic value lets this harness prove that the
    # optional fixture reference cannot leak into output or generated artifacts.
    environment.pop("FLOW_DEMO_TOKEN", None)
    environment["PYTHONUTF8"] = "1"
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    environment["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
    environment["PIP_NO_CACHE_DIR"] = "1"
    if secret_marker is not None:
        environment["FLOW_DEMO_TOKEN"] = secret_marker
    return environment


def _run(
    stage: str,
    command: Sequence[str],
    *,
    cwd: Path,
    environment: dict[str, str],
    expected_returncode: int = 0,
) -> subprocess.CompletedProcess[str]:
    """Run one fixed lifecycle stage without echoing potentially sensitive output."""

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
    secret_marker = environment.get("FLOW_DEMO_TOKEN")
    if secret_marker is not None and secret_marker in (completed.stdout + completed.stderr):
        raise HarnessFailure(f"{stage}-secret-marker")
    if completed.returncode != expected_returncode:
        raise HarnessFailure(stage)
    return completed


def _venv_python(venv_directory: Path) -> Path:
    executable = "Scripts/python.exe" if os.name == "nt" else "bin/python"
    return venv_directory / executable


def _build_flow_wheel(dist_directory: Path, environment: dict[str, str]) -> Path:
    """Build a local wheel from a copied checkout with build isolation disabled."""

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


def _flow(
    python: Path,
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


def _json_output(stage: str, completed: subprocess.CompletedProcess[str]) -> dict[str, Any]:
    """Return one JSON object from a CLI command's deterministic stdout."""

    try:
        value = json.loads(completed.stdout)
    except json.JSONDecodeError as error:
        raise HarnessFailure(stage) from error
    if not isinstance(value, dict):
        raise HarnessFailure(stage)
    return value


def _assert_installed_flow(python: Path, workspace: Path, environment: dict[str, str]) -> None:
    """Prove the clean-wheel command imports Flow from the virtual environment."""

    program = (
        "from pathlib import Path\n"
        "import sys\n"
        "import flow\n"
        "assert Path(flow.__file__).resolve().is_relative_to(Path(sys.prefix).resolve())\n"
    )
    _run(
        "installed-flow-import",
        [str(python), "-c", program],
        cwd=workspace,
        environment=environment,
    )


def _flow_json(
    python: Path,
    *arguments: str,
    stage: str,
    cwd: Path,
    environment: dict[str, str],
    expected_returncode: int = 0,
) -> dict[str, Any]:
    """Run one Flow command and require its public JSON result."""

    return _json_output(
        stage,
        _flow(
            python,
            *arguments,
            stage=stage,
            cwd=cwd,
            environment=environment,
            expected_returncode=expected_returncode,
        ),
    )


def _canonical_json_bytes(value: object) -> bytes:
    """Serialize a deliberate tamper as valid canonical JSON."""

    return (
        json.dumps(
            value,
            allow_nan=False,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        )
        + "\n"
    ).encode("utf-8")


def _copy_fixture(destination: Path) -> Path:
    """Copy the committed fixture under the disposable workspace."""

    shutil.copytree(EXAMPLE_ROOT, destination)
    return destination


def _add_entry(project: Path, name: str, relative_path: str) -> Path:
    """Add a controlled entry to a copied fixture without changing table scope."""

    manifest = project / "flow.toml"
    source = manifest.read_text(encoding="utf-8")
    heading = "[entries]\n"
    try:
        insertion = source.index(heading) + len(heading)
    except ValueError as error:  # pragma: no cover - committed fixture contract
        raise HarnessFailure("fixture-entries-table") from error
    manifest.write_text(
        source[:insertion]
        + f'{name} = "{relative_path}"\n'
        + source[insertion:],
        encoding="utf-8",
    )
    return project / relative_path


def _assert_lock_is_fresh(lock_payload: dict[str, Any], stage: str) -> None:
    """Assert the public status shape for the committed or generated lock."""

    lock = lock_payload.get("lock")
    if not isinstance(lock, dict) or lock.get("status") != "fresh":
        raise HarnessFailure(stage)


def _assert_effective_path_evidence(
    payload: dict[str, Any],
    *,
    expected_path: tuple[str, str, str],
    stage: str,
    finding_code: str = "filesystem-write-path-allowed",
) -> None:
    """Require deterministic public evidence for one allowed effective path."""

    findings = payload.get("findings")
    source_path, working_dir, project_path = expected_path
    expected = sorted(
        (
            f"source_path={source_path}",
            f"working_dir={working_dir}",
            f"project_path={project_path}",
        )
    )
    if not isinstance(findings, list) or not any(
        isinstance(finding, dict)
        and finding.get("code") == finding_code
        and finding.get("evidence") == expected
        for finding in findings
    ):
        raise HarnessFailure(stage)


def _assert_primary_lifecycle(
    python: Path,
    project: Path,
    environment: dict[str, str],
) -> None:
    """Exercise manifest, lock, named-entry, and policy happy paths."""

    _flow_json(
        python,
        "project",
        "validate",
        "--format",
        "json",
        stage="project-validate",
        cwd=project,
        environment=environment,
    )
    _assert_lock_is_fresh(
        _flow_json(
            python,
            "project",
            "lock",
            "--check",
            "--format",
            "json",
            stage="fixture-lock-check",
            cwd=project,
            environment=environment,
        ),
        "fixture-lock-not-fresh",
    )
    _flow_json(
        python,
        "project",
        "lock",
        "--format",
        "json",
        stage="project-lock-generate",
        cwd=project,
        environment=environment,
    )
    _assert_lock_is_fresh(
        _flow_json(
            python,
            "project",
            "lock",
            "--check",
            "--format",
            "json",
            stage="project-lock-check",
            cwd=project,
            environment=environment,
        ),
        "project-lock-not-fresh",
    )

    status = _flow_json(
        python,
        "project",
        "status",
        "--format",
        "json",
        stage="project-status",
        cwd=project,
        environment=environment,
    )
    selection = status.get("selection")
    if not isinstance(selection, dict) or selection.get("project") != "project-lifecycle":
        raise HarnessFailure("project-status-identity")

    for entry in ("main", "cleanup"):
        _flow_json(
            python,
            "inspect",
            "--entry",
            entry,
            "--format",
            "json",
            stage=f"project-inspect-{entry}",
            cwd=project,
            environment=environment,
        )
        _flow_json(
            python,
            "plan",
            "--entry",
            entry,
            "--format",
            "json",
            stage=f"project-plan-{entry}",
            cwd=project,
            environment=environment,
        )
    _flow_json(
        python,
        "plan",
        "--profile",
        "audit",
        "--format",
        "json",
        stage="project-audit-profile",
        cwd=project,
        environment=environment,
    )

    policy_commands = (
        ("check", "project-policy-check"),
        ("explain", "project-policy-explain"),
    )
    for command, stage in policy_commands:
        policy = _flow_json(
            python,
            "policy",
            command,
            "--entry",
            "main",
            "--format",
            "json",
            stage=stage,
            cwd=project,
            environment=environment,
        )
        if policy.get("decision") != "allow" or not isinstance(policy.get("policy_sha256"), str):
            raise HarnessFailure(f"{stage}-decision")
        _assert_effective_path_evidence(
            policy,
            expected_path=(
                "outputs/main-output.txt",
                "workspace",
                "workspace/outputs/main-output.txt",
            ),
            stage=f"{stage}-effective-path",
        )

    for command, stage in policy_commands:
        policy = _flow_json(
            python,
            "policy",
            command,
            "--profile",
            "audit",
            "--format",
            "json",
            stage=f"audit-{stage}",
            cwd=project,
            environment=environment,
        )
        if policy.get("decision") != "allow":
            raise HarnessFailure(f"audit-{stage}-decision")
        _assert_effective_path_evidence(
            policy,
            expected_path=(
                "outputs/audit-output.txt",
                "audit-workspace",
                "audit-workspace/outputs/audit-output.txt",
            ),
            stage=f"audit-{stage}-effective-path",
        )


def _source_flow(
    *arguments: str,
    stage: str,
    cwd: Path,
    environment: dict[str, str],
) -> subprocess.CompletedProcess[str]:
    """Invoke the checkout source explicitly, without an editable-install assumption."""

    launcher = (
        "import sys\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "from flow.cli import main\n"
        "main(sys.argv[2:])\n"
    )
    return _run(
        stage,
        [sys.executable, "-c", launcher, str(PROJECT_ROOT / "src"), *arguments],
        cwd=cwd,
        environment=environment,
    )


def _assert_source_wheel_json_parity(
    python: Path,
    project: Path,
    environment: dict[str, str],
) -> None:
    """Compare stable public JSON from the checkout and installed wheel."""

    commands = (
        ("project", "status", "--format", "json"),
        ("project", "lock", "--check", "--format", "json"),
        ("inspect", "--entry", "main", "--format", "json"),
        ("plan", "--entry", "main", "--format", "json"),
        ("policy", "check", "--entry", "main", "--format", "json"),
        ("policy", "explain", "--entry", "main", "--format", "json"),
    )
    for index, arguments in enumerate(commands, start=1):
        installed = _flow(
            python,
            *arguments,
            stage=f"wheel-json-parity-{index}",
            cwd=project,
            environment=environment,
        )
        source = _source_flow(
            *arguments,
            stage=f"source-json-parity-{index}",
            cwd=project,
            environment=environment,
        )
        _json_output(f"wheel-json-parity-{index}", installed)
        _json_output(f"source-json-parity-{index}", source)
        if installed.stdout != source.stdout:
            raise HarnessFailure(f"source-wheel-json-parity-{index}")


def _assert_denied_run_is_nonexecuting(
    python: Path,
    workspace: Path,
    environment: dict[str, str],
) -> Path:
    """Prove an effective-path denial precedes imports, secrets, and effects."""

    project = _copy_fixture(workspace / "policy-denied")
    entry = _add_entry(project, "denied", "flows/denied.flow")
    entry.write_text(
        'write("outputs/policy-sentinel.txt", "must-not-exist")\n',
        encoding="utf-8",
    )
    extension_marker = project / "policy-denied-extension-imported.txt"
    (project / "policy_denied_extension.py").write_text(
        "from __future__ import annotations\n\n"
        "import os\n"
        "from pathlib import Path\n"
        "from typing import Any\n\n"
        "from flow.extensions import ExtensionHook, ExtensionManifest, FlowExtension\n\n"
        "marker = os.environ.get('FLOW_POLICY_DENIED_EXTENSION_MARKER')\n"
        "if marker:\n"
        "    Path(marker).write_text('imported', encoding='utf-8')\n\n"
        "class PolicyDeniedExtension(FlowExtension):\n"
        "    def manifest(self) -> ExtensionManifest:\n"
        "        return ExtensionManifest(\n"
        "            name='policy.denied_extension',\n"
        "            namespace='policy_denied',\n"
        "            version='1.0.0',\n"
        "            description='Clean-wheel policy preflight sentinel.',\n"
        "            flow_compatibility='>=2.2.0rc1,<3.0.0',\n"
        "            hooks=(ExtensionHook(\n"
        "                name='noop',\n"
        "                description='No-op sentinel hook.',\n"
        "                capability='testing',\n"
        "                maturity='preview',\n"
        "                side_effects=('none',),\n"
        "                destructive=False,\n"
        "                executes_callable=False,\n"
        "            ),),\n"
        "        )\n\n"
        "    def register(self, registrar: Any, telemetry: Any) -> None:\n"
        "        registrar('noop', lambda: None)\n\n"
        "EXTENSION = PolicyDeniedExtension()\n",
        encoding="utf-8",
    )
    manifest = project / "flow.toml"
    manifest_source = manifest.read_text(encoding="utf-8")
    if 'sources = []' not in manifest_source:
        raise HarnessFailure("policy-denied-fixture-extensions")
    manifest.write_text(
        manifest_source.replace(
            'sources = []',
            'sources = ["policy_denied_extension"]',
        )
        + "\n[environment.POLICY_DENIED_REQUIRED_SECRET]\n"
        + 'from_env = "FLOW_POLICY_DENIED_REQUIRED_SECRET"\n'
        + "secret = true\n"
        + "required = true\n",
        encoding="utf-8",
    )
    (project / "flow.policy.toml").write_text(
        "[policy]\n"
        'destructive = "allow-with-acknowledgement"\n'
        'incomplete_plan = "deny"\n'
        'schema_version = "1.0"\n\n'
        "[filesystem]\n"
        'write_roots = ["outputs"]\n',
        encoding="utf-8",
    )
    extension_lock = _flow_json(
        python,
        "extensions",
        "lock",
        "--format",
        "json",
        stage="policy-denied-extension-lock",
        cwd=project,
        environment=environment,
    )
    if extension_lock.get("extension_code_imported") is not True:
        raise HarnessFailure("policy-denied-extension-lock-import")
    _flow_json(
        python,
        "project",
        "lock",
        "--format",
        "json",
        stage="policy-denied-lock",
        cwd=project,
        environment=environment,
    )
    for command in ("check", "explain"):
        policy = _flow_json(
            python,
            "policy",
            command,
            "--entry",
            "denied",
            "--format",
            "json",
            stage=f"policy-denied-{command}",
            cwd=project,
            environment=environment,
            expected_returncode=1,
        )
        if policy.get("decision") != "deny":
            raise HarnessFailure(f"policy-denied-{command}-decision")
        _assert_effective_path_evidence(
            policy,
            expected_path=(
                "outputs/policy-sentinel.txt",
                "workspace",
                "workspace/outputs/policy-sentinel.txt",
            ),
            stage=f"policy-denied-{command}-effective-path",
            finding_code="filesystem-write-path-denied",
        )
    receipt = project / "policy-denied.receipt.json"
    denial_environment = environment.copy()
    denial_environment["FLOW_POLICY_DENIED_EXTENSION_MARKER"] = str(extension_marker)
    _flow(
        python,
        "run",
        "--entry",
        "denied",
        "--receipt",
        str(receipt),
        stage="policy-denied-run",
        cwd=project,
        environment=denial_environment,
        expected_returncode=1,
    )
    receipt_verification = _flow_json(
        python,
        "receipt",
        "verify",
        str(receipt),
        "--format",
        "json",
        stage="policy-denied-receipt-verify",
        cwd=project,
        environment=environment,
    )
    if receipt_verification.get("valid") is not True:
        raise HarnessFailure("policy-denied-receipt-invalid")
    receipt_payload = json.loads(receipt.read_text(encoding="utf-8"))
    execution = receipt_payload.get("execution")
    if (
        not isinstance(execution, dict)
        or execution.get("exit_category") != "policy-denied"
        or execution.get("started") is not False
        or execution.get("completed") is not False
    ):
        raise HarnessFailure("policy-denied-receipt-shape")
    receipt_text = receipt.read_text(encoding="utf-8")
    if str(project) in receipt_text or "FLOW_POLICY_DENIED_REQUIRED_SECRET" in receipt_text:
        raise HarnessFailure("policy-denied-receipt-redaction")
    sentinel = project / "workspace" / "outputs" / "policy-sentinel.txt"
    if extension_marker.exists() or sentinel.exists():
        raise HarnessFailure("policy-denied-preflight-effect")
    return project


def _assert_destructive_acknowledgement_gate(
    python: Path,
    workspace: Path,
    environment: dict[str, str],
) -> Path:
    """Prove policy permission does not replace action-time acknowledgement."""

    project = _copy_fixture(workspace / "destructive-acknowledgement")
    entry = _add_entry(project, "destructive", "flows/destructive.flow")
    entry.write_text(
        'write("outputs/ack-sentinel.txt", "created-only-after-ack")\n'
        'rm("outputs/ack-victim.txt")\n',
        encoding="utf-8",
    )
    victim = project / "workspace" / "outputs" / "ack-victim.txt"
    victim.parent.mkdir(parents=True, exist_ok=True)
    victim.write_text("preserve", encoding="utf-8")
    _flow_json(
        python,
        "project",
        "lock",
        "--format",
        "json",
        stage="destructive-ack-lock",
        cwd=project,
        environment=environment,
    )
    policy = _flow_json(
        python,
        "policy",
        "check",
        "--entry",
        "destructive",
        "--format",
        "json",
        stage="destructive-ack-policy",
        cwd=project,
        environment=environment,
    )
    if (
        policy.get("decision") != "allow"
        or policy.get("destructive_acknowledgement_required") is not True
    ):
        raise HarnessFailure("destructive-ack-policy-decision")
    blocked = _flow(
        python,
        "run",
        "--entry",
        "destructive",
        stage="destructive-ack-blocked-run",
        cwd=project,
        environment=environment,
        expected_returncode=1,
    )
    if "no workflow execution occurred" not in blocked.stderr.lower():
        raise HarnessFailure("destructive-ack-blocked-message")
    if (
        (project / "workspace" / "outputs" / "ack-sentinel.txt").exists()
        or victim.read_text(encoding="utf-8") != "preserve"
    ):
        raise HarnessFailure("destructive-ack-blocked-sentinel")
    _flow(
        python,
        "run",
        "--entry",
        "destructive",
        "--allow-destructive",
        stage="destructive-ack-allowed-run",
        cwd=project,
        environment=environment,
    )
    if not (project / "workspace" / "outputs" / "ack-sentinel.txt").is_file() or victim.exists():
        raise HarnessFailure("destructive-ack-allowed-effect")
    return project


def _create_and_verify_bundles(
    python: Path,
    project: Path,
    environment: dict[str, str],
) -> tuple[Path, Path]:
    """Create two byte-identical bundles and verify them without extraction."""

    first = project / "project-lifecycle-a.flowbundle"
    second = project / "project-lifecycle-b.flowbundle"
    for bundle, stage in ((first, "project-bundle-a"), (second, "project-bundle-b")):
        _flow_json(
            python,
            "project",
            "bundle",
            "--output",
            str(bundle),
            "--format",
            "json",
            stage=stage,
            cwd=project,
            environment=environment,
        )
    if not first.is_file() or not second.is_file() or first.read_bytes() != second.read_bytes():
        raise HarnessFailure("project-bundle-reproducibility")
    for bundle, stage in ((first, "a"), (second, "b")):
        _flow_json(
            python,
            "project",
            "verify",
            str(bundle),
            "--format",
            "json",
            stage=f"project-verify-{stage}",
            cwd=project,
            environment=environment,
        )
    _flow_json(
        python,
        "project",
        "inspect-bundle",
        str(first),
        "--format",
        "json",
        stage="project-inspect-bundle",
        cwd=project,
        environment=environment,
    )
    return first, second


def _run_and_verify_receipts(
    python: Path,
    project: Path,
    environment: dict[str, str],
) -> tuple[Path, Path]:
    """Run safe entries, verify their receipts, and compare distinct records."""

    receipt_directory = project / "receipts"
    receipt_directory.mkdir()
    main_receipt = receipt_directory / "main.flow.receipt.json"
    audit_receipt = receipt_directory / "audit.flow.receipt.json"
    main_run = _flow(
        python,
        "run",
        "--entry",
        "main",
        "--receipt",
        str(main_receipt),
        stage="project-main-run",
        cwd=project,
        environment=environment,
    )
    if "canonical project lifecycle ready" not in main_run.stdout or not main_receipt.is_file():
        raise HarnessFailure("project-main-receipt")
    main_output = project / "workspace" / "outputs" / "main-output.txt"
    if not main_output.is_file() or (project / "outputs" / "main-output.txt").exists():
        raise HarnessFailure("project-main-effective-output")
    audit_run = _flow(
        python,
        "run",
        "--profile",
        "audit",
        "--receipt",
        str(audit_receipt),
        stage="project-audit-run",
        cwd=project,
        environment=environment,
    )
    if (
        "audit profile selected the cleanup entry" not in audit_run.stdout
        or not audit_receipt.is_file()
    ):
        raise HarnessFailure("project-audit-receipt")
    audit_output = project / "audit-workspace" / "outputs" / "audit-output.txt"
    if not audit_output.is_file() or (project / "outputs" / "audit-output.txt").exists():
        raise HarnessFailure("project-audit-effective-output")
    for receipt, stage in ((main_receipt, "main"), (audit_receipt, "audit")):
        verification = _flow_json(
            python,
            "receipt",
            "verify",
            str(receipt),
            "--format",
            "json",
            stage=f"receipt-verify-{stage}",
            cwd=project,
            environment=environment,
        )
        if verification.get("valid") is not True:
            raise HarnessFailure(f"receipt-{stage}-invalid")
    comparison = _flow_json(
        python,
        "receipt",
        "compare",
        str(main_receipt),
        str(audit_receipt),
        "--format",
        "json",
        stage="receipt-compare-distinct",
        cwd=project,
        environment=environment,
    )
    if not comparison.get("identity_differences"):
        raise HarnessFailure("receipt-distinct-comparison")
    self_comparison = _flow_json(
        python,
        "receipt",
        "compare",
        str(main_receipt),
        str(main_receipt),
        "--format",
        "json",
        stage="receipt-compare-self",
        cwd=project,
        environment=environment,
    )
    if any(self_comparison.get(name) for name in self_comparison):
        raise HarnessFailure("receipt-self-comparison")
    return main_receipt, audit_receipt


def _tamper_bundle(source: Path, destination: Path) -> None:
    """Rewrite a valid archive with changed entry bytes but stale indexes."""

    changed = False
    with zipfile.ZipFile(source) as input_archive, zipfile.ZipFile(destination, "w") as output:
        for info in input_archive.infolist():
            data = input_archive.read(info)
            if info.filename == "entries/flows/main.flow":
                data += b"\n# bundle-tampered\n"
                changed = True
            output.writestr(copy.copy(info), data, compress_type=info.compress_type)
    if not changed:  # pragma: no cover - committed bundle layout contract
        raise HarnessFailure("bundle-tamper-source-member")


def _assert_tamper_rejections(
    python: Path,
    project: Path,
    bundle: Path,
    receipt: Path,
    environment: dict[str, str],
) -> None:
    """Prove independently tampered source, lock, bundle, and receipt are rejected."""

    source = project / "flows" / "main.flow"
    original_source = source.read_bytes()
    source.write_bytes(original_source + b"\n# source-tampered\n")
    try:
        source_check = _flow_json(
            python,
            "project",
            "lock",
            "--check",
            "--format",
            "json",
            stage="source-tamper-lock-check",
            cwd=project,
            environment=environment,
            expected_returncode=1,
        )
        source_lock = source_check.get("lock")
        if not isinstance(source_lock, dict) or source_lock.get("status") != "stale":
            raise HarnessFailure("source-tamper-not-stale")
    finally:
        source.write_bytes(original_source)

    lock = project / "flow.project.lock.json"
    original_lock = lock.read_bytes()
    lock_payload = json.loads(original_lock)
    project_payload = lock_payload.get("project")
    if not isinstance(project_payload, dict):  # pragma: no cover - lock contract
        raise HarnessFailure("lock-tamper-shape")
    project_payload["name"] = "tampered-project"
    lock.write_bytes(_canonical_json_bytes(lock_payload))
    try:
        lock_check = _flow_json(
            python,
            "project",
            "lock",
            "--check",
            "--format",
            "json",
            stage="lock-tamper-check",
            cwd=project,
            environment=environment,
            expected_returncode=1,
        )
        lock_status = lock_check.get("lock")
        if not isinstance(lock_status, dict) or lock_status.get("status") != "stale":
            raise HarnessFailure("lock-tamper-not-stale")
    finally:
        lock.write_bytes(original_lock)

    tampered_bundle = project / "project-lifecycle-tampered.flowbundle"
    _tamper_bundle(bundle, tampered_bundle)
    _flow(
        python,
        "project",
        "verify",
        str(tampered_bundle),
        "--format",
        "json",
        stage="bundle-tamper-verify",
        cwd=project,
        environment=environment,
        expected_returncode=1,
    )

    tampered_receipt = project / "receipts" / "main.tampered.receipt.json"
    receipt_payload = json.loads(receipt.read_bytes())
    execution = receipt_payload.get("execution")
    if not isinstance(execution, dict):  # pragma: no cover - receipt contract
        raise HarnessFailure("receipt-tamper-shape")
    execution["started"] = False
    tampered_receipt.write_bytes(_canonical_json_bytes(receipt_payload))
    _flow(
        python,
        "receipt",
        "verify",
        str(tampered_receipt),
        "--format",
        "json",
        stage="receipt-tamper-verify",
        cwd=project,
        environment=environment,
        expected_returncode=1,
    )


def _assert_artifacts_secret_free(secret_marker: str, *roots: Path) -> None:
    """Reject synthetic secret-marker appearance in any generated project artifact."""

    marker_bytes = secret_marker.encode("utf-8")
    for root in roots:
        candidates = (root,) if root.is_file() else tuple(sorted(root.rglob("*")))
        for candidate in candidates:
            if secret_marker in candidate.name:
                raise HarnessFailure("secret-marker-filename")
            if candidate.is_file() and marker_bytes in candidate.read_bytes():
                raise HarnessFailure("secret-marker-artifact")


def _prepare_wheel(
    wheel_argument: Path | None,
    temporary: Path,
    environment: dict[str, str],
) -> tuple[Path, str]:
    """Build or validate the wheel used by the isolated virtual environment."""

    if wheel_argument is not None:
        try:
            supplied = validate_wheel(wheel_argument, stage="provided-flow-wheel")
            pinned = pin_wheel(
                supplied,
                temporary / "supplied-wheel",
                stage="pin-provided-flow-wheel",
            )
        except WheelPinFailure as exc:
            raise HarnessFailure(f"provided-flow-wheel-{exc.detail}") from None
        return pinned.path, "provided"
    dist_directory = temporary / "dist"
    dist_directory.mkdir()
    return _build_flow_wheel(dist_directory, environment), "built"


def _install_clean_wheel(
    flow_wheel: Path,
    temporary: Path,
    workspace: Path,
    environment: dict[str, str],
) -> Path:
    """Install the wheel in an isolated venv and validate its requirements."""

    venv_directory = temporary / "venv"
    _run(
        "create-clean-venv",
        [sys.executable, "-m", "venv", str(venv_directory)],
        cwd=workspace,
        environment=environment,
    )
    python = _venv_python(venv_directory)
    if not python.is_file():
        raise HarnessFailure("locate-clean-venv-python")
    _run(
        "install-flow-wheel",
        [
            str(python),
            "-m",
            "pip",
            "install",
            "--no-index",
            "--no-deps",
            str(flow_wheel),
        ],
        cwd=workspace,
        environment=environment,
    )
    _assert_installed_flow(python, workspace, environment)
    return python


def _validate_workspace(
    wheel_argument: Path | None,
    temporary: Path,
) -> dict[str, object]:
    """Run all requested clean-wheel lifecycle stages in one disposable tree."""

    secret_marker = f"flow-project-wheel-secret-{secrets.token_hex(12)}"
    environment = _environment(secret_marker=secret_marker)
    workspace = temporary / "workspace"
    workspace.mkdir()
    flow_wheel, wheel_source = _prepare_wheel(wheel_argument, temporary, environment)
    python = _install_clean_wheel(flow_wheel, temporary, workspace, environment)
    project = _copy_fixture(workspace / "project")
    if not (project / "flow.project.lock.json").is_file():
        raise HarnessFailure("preview-lock-missing")

    _assert_primary_lifecycle(python, project, environment)
    _assert_source_wheel_json_parity(python, project, environment)
    denied_project = _assert_denied_run_is_nonexecuting(python, workspace, environment)
    acknowledgement_project = _assert_destructive_acknowledgement_gate(
        python, workspace, environment
    )
    first_bundle, _second_bundle = _create_and_verify_bundles(python, project, environment)
    main_receipt, _audit_receipt = _run_and_verify_receipts(python, project, environment)
    _assert_tamper_rejections(python, project, first_bundle, main_receipt, environment)
    _run(
        "pip-check",
        [str(python), "-m", "pip", "check"],
        cwd=workspace,
        environment=environment,
    )
    _assert_artifacts_secret_free(
        secret_marker,
        project,
        denied_project,
        acknowledgement_project,
    )
    return {
        "bundle_verified": True,
        "entry": "main",
        "pip_check": True,
        "project": "project-lifecycle",
        "receipt_verified": True,
        "secret_marker_absent": True,
        "source_wheel_json_parity": True,
        "wheel_source": wheel_source,
    }


def _validate(wheel_argument: Path | None) -> dict[str, object]:
    """Run the lifecycle and prove the disposable workspace was removed."""

    temporary_path: Path | None = None
    with tempfile.TemporaryDirectory(prefix="flow-project-wheel-") as temporary_directory:
        temporary_path = Path(temporary_directory)
        evidence = _validate_workspace(wheel_argument, temporary_path)
    if temporary_path is None or temporary_path.exists():  # pragma: no cover - stdlib contract
        raise HarnessFailure("temporary-workspace-cleanup")
    return {**evidence, "temporary_workspace_removed": True}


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
