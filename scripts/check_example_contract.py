#!/usr/bin/env python3
"""Validate active example tiers without executing workflow side effects."""

from __future__ import annotations

import contextlib
import io
import re
import sys
from pathlib import Path
from urllib.parse import unquote

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from flow import cli  # noqa: E402
from flow.compiler import compile_flow  # noqa: E402
from flow.inspection import format_json as format_inspection_json  # noqa: E402
from flow.inspection import format_text as format_inspection_text  # noqa: E402
from flow.inspection import inspect_source  # noqa: E402
from flow.operations import SIMULATED_OPERATION_NAMES  # noqa: E402
from flow.planning import format_json as format_plan_json  # noqa: E402
from flow.planning import format_text as format_plan_text  # noqa: E402
from flow.planning import plan_source  # noqa: E402

EXAMPLES_ROOT = PROJECT_ROOT / "examples"
ACTIVE_TIERS = ("core", "preview")
ALL_TIERS = (*ACTIVE_TIERS, "history")
MOVED_EXAMPLE_NAMES = frozenset(
    {
        "advanced_templating.flow",
        "config_deploy.flow",
        "data_migration.flow",
        "database_operations.flow",
        "devops_analysis.flow",
        "error_handling.flow",
        "hello.flow",
        "parallel_processing.flow",
        "scheduling_queues.flow",
        "system_health.flow",
        "web_scraping.flow",
    }
)
_MARKDOWN_LINK = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
_ACTIVE_EXAMPLE_PATH = re.compile(r"examples/(?:core|preview)/[A-Za-z0-9_./-]+\.flow")


def active_examples() -> tuple[Path, ...]:
    """Return every active workflow in stable path order."""

    return tuple(
        sorted(
            path
            for tier in ACTIVE_TIERS
            for path in (EXAMPLES_ROOT / tier).rglob("*.flow")
        )
    )


def _capture_cli(arguments: list[str]) -> bytes:
    stdout = io.StringIO()
    stderr = io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        try:
            cli.main(arguments)
        except SystemExit as exc:
            if exc.code not in (None, 0):
                raise RuntimeError(
                    f"flow {' '.join(arguments)} failed with exit code {exc.code}: "
                    f"{stderr.getvalue()}"
                ) from exc
    if stderr.getvalue():
        raise RuntimeError(f"flow {' '.join(arguments)} wrote stderr: {stderr.getvalue()}")
    return stdout.getvalue().encode("utf-8")


def validate_tier_layout() -> tuple[Path, ...]:
    """Require every example to live under core, preview, or history."""

    loose = sorted(EXAMPLES_ROOT.glob("*.flow"))
    if loose:
        names = ", ".join(path.relative_to(PROJECT_ROOT).as_posix() for path in loose)
        raise RuntimeError(f"Loose examples are not explicitly tiered: {names}")

    workflows = tuple(sorted(EXAMPLES_ROOT.rglob("*.flow")))
    invalid = [
        path
        for path in workflows
        if path.relative_to(EXAMPLES_ROOT).parts[0] not in ALL_TIERS
    ]
    if invalid:
        names = ", ".join(path.relative_to(PROJECT_ROOT).as_posix() for path in invalid)
        raise RuntimeError(f"Examples use an unknown tier: {names}")
    return workflows


def validate_no_simulated_operations(path: Path, source: str) -> None:
    """Reject direct and legacy-qualified calls from the authoritative inventory."""

    label = path.relative_to(PROJECT_ROOT).as_posix() if path.is_absolute() else path.as_posix()
    report = inspect_source(source, file=label)
    simulated = sorted(
        operation.invoked_as
        for operation in report.operations
        if operation.name in SIMULATED_OPERATION_NAMES
    )
    if simulated:
        raise RuntimeError(f"Active example {label} uses simulated calls: {', '.join(simulated)}")


def validate_active_examples() -> tuple[Path, ...]:
    """Compile and prove deterministic inspection/planning for active workflows."""

    examples = active_examples()
    if not examples:
        raise RuntimeError("No active examples found")

    for path in examples:
        label = path.relative_to(PROJECT_ROOT).as_posix()
        source = path.read_text(encoding="utf-8")
        compiled = compile_flow(source)
        compile(compiled, label, "exec")
        validate_no_simulated_operations(path, source)

        first_inspection = inspect_source(source, file=label)
        second_inspection = inspect_source(source, file=label)
        if first_inspection.compile_status != "ok":
            raise RuntimeError(f"Inspection failed for {label}")
        inspection_outputs = (
            format_inspection_text(first_inspection).encode("utf-8"),
            format_inspection_json(first_inspection).encode("utf-8"),
        )
        repeated_inspection_outputs = (
            format_inspection_text(second_inspection).encode("utf-8"),
            format_inspection_json(second_inspection).encode("utf-8"),
        )
        if inspection_outputs != repeated_inspection_outputs:
            raise RuntimeError(f"Inspection output is unstable for {label}")

        first_plan = plan_source(source, file=label)
        second_plan = plan_source(source, file=label)
        plan_outputs = (
            format_plan_text(first_plan).encode("utf-8"),
            format_plan_json(first_plan).encode("utf-8"),
        )
        repeated_plan_outputs = (
            format_plan_text(second_plan).encode("utf-8"),
            format_plan_json(second_plan).encode("utf-8"),
        )
        if plan_outputs != repeated_plan_outputs:
            raise RuntimeError(f"Planning output is unstable for {label}")

        network_operations = [
            operation
            for operation in first_inspection.operations
            if "network" in operation.side_effects
        ]
        if network_operations:
            if path.relative_to(EXAMPLES_ROOT).parts[0] != "preview":
                raise RuntimeError(f"Network operation outside preview tier: {label}")
            if "https://preview.invalid/" not in source:
                raise RuntimeError(f"Preview network route is not an offline fake route: {label}")

        for output_format in ("text", "json"):
            format_args = [] if output_format == "text" else ["--format", "json"]
            plan_cli = _capture_cli(["plan", str(path), *format_args])
            repeated_plan_cli = _capture_cli(["plan", str(path), *format_args])
            dry_run_cli = _capture_cli(["run", str(path), "--dry-run", *format_args])
            if plan_cli != repeated_plan_cli:
                raise RuntimeError(f"CLI plan output is unstable for {label} ({output_format})")
            if plan_cli != dry_run_cli:
                raise RuntimeError(
                    f"flow plan and flow run --dry-run differ for {label} ({output_format})"
                )
    return examples


def _active_document_paths() -> tuple[Path, ...]:
    root_documents = [
        PROJECT_ROOT / "README.md",
        PROJECT_ROOT / "CONTRIBUTING.md",
        PROJECT_ROOT / "CHANGELOG.md",
    ]
    docs = [
        path
        for path in (PROJECT_ROOT / "docs").rglob("*.md")
        if "history" not in path.relative_to(PROJECT_ROOT / "docs").parts
    ]
    example_docs = list(EXAMPLES_ROOT.rglob("*.md"))
    return tuple(sorted({*root_documents, *docs, *example_docs}))


def validate_active_documentation_links() -> int:
    """Resolve active example links and reject stale pre-tier paths."""

    checked_links = 0
    stale_paths = {f"examples/{name}" for name in MOVED_EXAMPLE_NAMES}
    for document in _active_document_paths():
        text = document.read_text(encoding="utf-8")
        for stale_path in stale_paths:
            if stale_path in text:
                label = document.relative_to(PROJECT_ROOT).as_posix()
                raise RuntimeError(f"Stale moved example path in {label}: {stale_path}")
        if re.search(r"examples/history/[A-Za-z0-9_./-]+\.flow", text):
            label = document.relative_to(PROJECT_ROOT).as_posix()
            raise RuntimeError(f"Active documentation points to a historical workflow: {label}")

        for match in _MARKDOWN_LINK.finditer(text):
            raw_target = match.group(1).strip().split(maxsplit=1)[0].strip("<>")
            target = unquote(raw_target.split("#", maxsplit=1)[0])
            if not target or "://" in target or not ("example" in target or ".flow" in target):
                continue
            resolved = (document.parent / target).resolve()
            if not resolved.exists():
                label = document.relative_to(PROJECT_ROOT).as_posix()
                raise RuntimeError(f"Broken active example link in {label}: {raw_target}")
            checked_links += 1

        for match in _ACTIVE_EXAMPLE_PATH.finditer(text):
            target = PROJECT_ROOT / match.group(0)
            if not target.is_file():
                label = document.relative_to(PROJECT_ROOT).as_posix()
                raise RuntimeError(f"Missing active example path in {label}: {match.group(0)}")
            checked_links += 1
    return checked_links


def main() -> int:
    """Run the active-example contract without executing examples."""

    workflows = validate_tier_layout()
    active = validate_active_examples()
    history = tuple(sorted((EXAMPLES_ROOT / "history").rglob("*.flow")))
    if set(active) & set(history):
        raise RuntimeError("Historical examples leaked into the active gate")
    links = validate_active_documentation_links()

    print("Flow Active Example Contract")
    print("============================")
    print(f"PASS tiered workflows: {len(workflows)}")
    print(f"PASS active workflows: {len(active)}")
    print(f"PASS core workflows: {sum('core' in path.parts for path in active)}")
    print(f"PASS preview workflows: {sum('preview' in path.parts for path in active)}")
    print(f"PASS historical workflows excluded: {len(history)}")
    print(f"PASS active documentation links: {links}")
    print("Active example contract passed without workflow execution.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
