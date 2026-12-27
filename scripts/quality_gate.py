"""Aggregate quality checks for Flow into a single deterministic pipeline."""

from __future__ import annotations

import argparse
import subprocess
import sys
import time
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]


@dataclass
class TaskResult:
    name: str
    command: list[str]
    returncode: int
    duration: float

    @property
    def ok(self) -> bool:
        return self.returncode == 0


def _run_command(command: Iterable[str]) -> tuple[int, float]:
    start = time.perf_counter()
    process = subprocess.run(  # noqa: S603 - commands are defined below
        list(command), cwd=PROJECT_ROOT, check=False
    )
    duration = time.perf_counter() - start
    return process.returncode, duration


def run_quality_gate(coverage_threshold: float) -> list[TaskResult]:
    python = sys.executable
    commands: list[tuple[str, list[str]]] = [
        ("project-ruleset", [python, "scripts/check_project_ruleset.py"]),
        ("contract-registry", [python, "scripts/check_contract_registry.py"]),
        ("markdown-links", [python, "scripts/check_markdown_links.py"]),
        ("lint", [python, "-m", "ruff", "check", "src", "tests", "scripts"]),
        ("typecheck", [python, "-m", "mypy", "src"]),
        ("core-contract", [python, "scripts/check_core_contract.py"]),
        ("example-contract", [python, "scripts/check_example_contract.py"]),
        ("dogfood-contract", [python, "-m", "pytest", "-q", "tests/test_dogfood.py"]),
        ("m11-corpus-contract", [python, "-m", "pytest", "-q", "tests/test_m11_corpus.py"]),
        (
            "authoring-diagnostic",
            [python, "-m", "pytest", "-q", "tests/test_authoring.py"],
        ),
        (
            "formatter-contract",
            [python, "-m", "pytest", "-q", "tests/test_formatter.py"],
        ),
        (
            "language-service",
            [
                python,
                "-m",
                "pytest",
                "-q",
                "tests/test_language_positions.py",
                "tests/test_language_service.py",
            ],
        ),
        ("lsp-contract", [python, "-m", "pytest", "-q", "tests/test_lsp.py"]),
        ("editor-metadata", [python, "scripts/check_editor_contract.py"]),
        ("editor-node", [python, "scripts/check_editor_node.py"]),
        (
            "authoring-scale",
            [python, "-m", "pytest", "-q", "tests/test_authoring_scale.py"],
        ),
        (
            "workflow-contract",
            [python, "-m", "pytest", "-q", "tests/test_workflow_contract.py"],
        ),
        (
            "extension-contract",
            [
                python,
                "-m",
                "pytest",
                "-q",
                "tests/test_extensions.py",
                "tests/test_extension_contract.py",
                "tests/test_extensions_loader.py",
            ],
        ),
        (
            "sqlite-contract",
            [python, "-m", "pytest", "-q", "tests/test_sqlite_extension.py"],
        ),
        (
            "extension-cli-contract",
            [python, "-m", "pytest", "-q", "tests/test_extension_cli.py"],
        ),
        (
            "migration-contract",
            [python, "-m", "pytest", "-q", "tests/test_migration.py"],
        ),
        (
            "archive-contract",
            [python, "-m", "pytest", "-q", "tests/test_archives.py"],
        ),
        (
            "privacy-contract",
            [
                python,
                "-m",
                "pytest",
                "-q",
                "tests/test_extensions.py::test_staged_errors_do_not_retain_raw_invocation_markers",
                "tests/test_extensions_loader.py::test_failed_hook_registration_is_atomic_and_redacts_extension_failure",
                "tests/test_extensions_loader.py::test_failed_hook_invocation_records_only_safe_metadata",
                "tests/test_telemetry.py::test_exporter_failure_logging_redacts_repr_and_exception_text",
                "tests/test_project.py::test_project_logging_and_summary_do_not_disclose_environment_values",
                "tests/test_cli.py::test_cli_project_inspect_apply_redacts_environment_values",
                "tests/test_execution_contract_cli.py::test_direct_file_public_identity_is_private_path_free_across_cli_surfaces",
                "tests/test_http_preview.py::test_http_telemetry_excludes_secrets_and_bodies",
            ],
        ),
        (
            "project-manifest-contract",
            [python, "-m", "pytest", "-q", "tests/test_project_manifest.py"],
        ),
        (
            "project-lock-contract",
            [python, "-m", "pytest", "-q", "tests/test_project_lock.py"],
        ),
        (
            "project-policy-contract",
            [python, "-m", "pytest", "-q", "tests/test_policy.py"],
        ),
        (
            "project-bundle-contract",
            [python, "-m", "pytest", "-q", "tests/test_bundle.py"],
        ),
        (
            "receipt-contract",
            [python, "-m", "pytest", "-q", "tests/test_receipt.py"],
        ),
        (
            "project-cli-contract",
            [python, "-m", "pytest", "-q", "tests/test_project_cli.py"],
        ),
        (
            "private-beta-contract",
            [
                python,
                "-m",
                "pytest",
                "-q",
                "tests/test_contract_registry.py",
                "tests/test_portability.py",
                "tests/test_symlink_portability.py",
                "tests/test_atomic.py",
                "tests/test_private_beta_scale.py",
            ],
        ),
        (
            "tests",
            [
                python,
                "scripts/run_tests.py",
                "--coverage-threshold",
                f"{coverage_threshold:.2f}",
            ],
        ),
        ("extension-wheel-contract", [python, "scripts/smoke_extension_wheel.py"]),
        ("project-wheel-contract", [python, "scripts/smoke_project_wheel.py"]),
        ("private-beta-wheel", [python, "scripts/smoke_private_beta_wheel.py"]),
        ("authoring-wheel", [python, "scripts/smoke_authoring_wheel.py"]),
        ("security", [python, "scripts/security_check.py"]),
        ("policy", [python, "scripts/check_no_binaries.py"]),
    ]
    results: list[TaskResult] = []
    for name, command in commands:
        returncode, duration = _run_command(command)
        results.append(
            TaskResult(
                name=name,
                command=command,
                returncode=returncode,
                duration=duration,
            )
        )
        if returncode != 0:
            break
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--coverage-threshold",
        type=float,
        default=0.70,
        help="Minimum acceptable coverage percentage (0-1).",
    )
    args = parser.parse_args(argv)

    results = run_quality_gate(args.coverage_threshold)

    print("Quality Gate Summary")
    print("====================")
    for result in results:
        status = "PASS" if result.ok else "FAIL"
        print(f"{status:<4} {result.name:<13} ({result.duration:.2f}s)")
    if all(result.ok for result in results):
        print("All checks passed.")
        return 0
    print("Quality gate failed.")
    for result in results:
        if not result.ok:
            print("Failed command:", " ".join(result.command))
            break
    return 1


if __name__ == "__main__":  # pragma: no cover - CLI wrapper
    sys.exit(main())
