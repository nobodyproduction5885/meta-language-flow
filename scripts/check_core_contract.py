#!/usr/bin/env python3
"""Validate the small Flow Core contract without external services."""

from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from flow.capabilities import list_capabilities, validate_manifest  # noqa: E402
from flow.compiler import compile_flow  # noqa: E402
from flow.inspection import format_json, inspect_source  # noqa: E402
from flow.operations import validate_operation_metadata  # noqa: E402

CORE_EXAMPLES = PROJECT_ROOT / "examples" / "core"


def validate_core_examples() -> list[Path]:
    """Compile every canonical example to valid Python source."""

    examples = sorted(CORE_EXAMPLES.glob("*.flow"))
    if len(examples) != 8:
        raise RuntimeError(
            f"Flow Core requires exactly 8 canonical examples; found {len(examples)}"
        )

    for example in examples:
        source = example.read_text(encoding="utf-8")
        compiled = compile_flow(source)
        compile(compiled, str(example), "exec")
        file_label = example.relative_to(PROJECT_ROOT).as_posix()
        first = inspect_source(source, file=file_label)
        second = inspect_source(source, file=file_label)
        if first.compile_status != "ok":
            raise RuntimeError(f"Inspection failed for {file_label}")
        if format_json(first) != format_json(second):
            raise RuntimeError(f"Inspection output is unstable for {file_label}")
    return examples


def main() -> int:
    """Run the deterministic Flow Core contract checks."""

    validate_manifest()
    validate_operation_metadata()
    stable_core = list_capabilities(status="stable", core=True)
    if not stable_core:
        raise RuntimeError("Flow Core does not contain any stable capabilities")

    examples = validate_core_examples()

    print("Flow Core Contract")
    print("==================")
    print(f"Stable core capabilities: {len(stable_core)}")
    for capability in stable_core:
        print(f"PASS capability {capability.name}")
    for example in examples:
        print(f"PASS example {example.relative_to(PROJECT_ROOT).as_posix()}")
    print("Core contract passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
