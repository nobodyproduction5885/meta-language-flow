#!/usr/bin/env python3
"""Collect health metrics for the Flow codebase."""
from __future__ import annotations

import argparse
import ast
import json
import xml.etree.ElementTree as ET
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = PROJECT_ROOT / "src" / "flow"
COVERAGE_FILE = PROJECT_ROOT / "coverage.xml"

CORE_MODULES = [
    SRC_ROOT / "runtime.py",
    SRC_ROOT / "compiler.py",
    SRC_ROOT / "telemetry.py",
    SRC_ROOT / "observability.py",
    SRC_ROOT / "extensions" / "loader.py",
]


BRANCH_NODES = (
    ast.If,
    ast.For,
    ast.AsyncFor,
    ast.While,
    ast.IfExp,
    ast.Try,
    ast.With,
    ast.AsyncWith,
)


@dataclass
class ModuleMetrics:
    name: str
    function_count: int
    complexity_total: int

    @property
    def average_complexity(self) -> float:
        if self.function_count == 0:
            return 0.0
        return self.complexity_total / self.function_count


def _read_coverage() -> float | None:
    if not COVERAGE_FILE.exists():
        return None
    root = ET.parse(COVERAGE_FILE).getroot()  # noqa: S314 - generated locally by trace runner
    try:
        return float(root.attrib.get("line-rate", "nan"))
    except (TypeError, ValueError):
        return None


def _function_complexity(func: ast.AST) -> int:
    complexity = 1
    for node in ast.walk(func):
        if isinstance(node, BRANCH_NODES):
            complexity += 1
        elif isinstance(node, ast.BoolOp):
            complexity += max(1, len(node.values) - 1)
        elif isinstance(node, (ast.comprehension, ast.ExceptHandler)):
            complexity += 1
    return complexity


def _module_metrics(path: Path) -> ModuleMetrics:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    complexities = [
        _function_complexity(node)
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]
    return ModuleMetrics(
        name=".".join(path.relative_to(SRC_ROOT).with_suffix("").parts),
        function_count=len(complexities),
        complexity_total=sum(complexities),
    )


def _iter_modules() -> Iterable[Path]:
    yield from SRC_ROOT.rglob("*.py")


def _resolve_module_name(path: Path) -> str:
    return "flow." + ".".join(path.relative_to(SRC_ROOT).with_suffix("").parts)


def _resolve_from(module: str, node: ast.ImportFrom) -> str | None:
    base_parts = module.split(".")[:-node.level] if node.level else module.split(".")
    if node.module:
        base_parts += node.module.split(".")
    target = ".".join(part for part in base_parts if part)
    return target or None


def _dependency_metrics() -> tuple[int, float]:
    graph: dict[str, set[str]] = {}
    internal_edges = 0
    total_edges = 0

    for path in _iter_modules():
        module_name = _resolve_module_name(path)
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        targets: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    total_edges += 1
                    if alias.name.startswith("flow"):
                        internal_edges += 1
                        targets.add(alias.name)
            elif isinstance(node, ast.ImportFrom):
                total_edges += 1
                if node.level == 0 and not (node.module or "").startswith("flow"):
                    continue
                target = _resolve_from(module_name, node)
                if target and target.startswith("flow"):
                    internal_edges += 1
                    targets.add(target)
        if targets:
            graph.setdefault(module_name, set()).update(targets)
        else:
            graph.setdefault(module_name, set())

    memo: dict[str, int] = {}

    def depth(node: str, trail: set[str]) -> int:
        if node in memo:
            return memo[node]
        trail.add(node)
        max_child = 0
        for neighbor in graph.get(node, ()):  # pragma: no branch - small loops
            if neighbor in trail:
                continue
            if neighbor not in graph:
                continue
            max_child = max(max_child, depth(neighbor, trail))
        trail.remove(node)
        memo[node] = 1 + max_child
        return memo[node]

    max_depth = max((depth(node, set()) for node in graph), default=1)
    cohesion = internal_edges / total_edges if total_edges else 1.0
    return max_depth, cohesion


def _bundle_size() -> int:
    return sum(path.stat().st_size for path in SRC_ROOT.rglob("*.py"))


def collect() -> dict[str, object]:
    coverage = _read_coverage()
    module_stats = [_module_metrics(path) for path in CORE_MODULES if path.exists()]
    average_complexity = sum(metric.average_complexity for metric in module_stats) / (
        len(module_stats) or 1
    )
    depth, cohesion = _dependency_metrics()

    return {
        "coverage": coverage,
        "core_module_complexity": {
            metric.name: metric.average_complexity for metric in module_stats
        },
        "average_core_complexity": average_complexity,
        "dependency_graph_depth": depth,
        "internal_cohesion_ratio": cohesion,
        "source_bundle_bytes": _bundle_size(),
        "python_files": len(list(_iter_modules())),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="Emit JSON for downstream tooling")
    args = parser.parse_args()

    metrics = collect()
    if args.json:
        print(json.dumps(metrics, indent=2, sort_keys=True))
        return

    print("Flow Steward Metrics")
    print("====================")
    for key, value in metrics.items():
        print(f"{key}: {value}")


if __name__ == "__main__":
    # agent-safe-task: metrics collection reads repository state without side effects.
    main()
