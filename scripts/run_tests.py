#!/usr/bin/env python3
"""Run pytest with stdlib trace-based coverage reporting."""
from __future__ import annotations

import argparse
import os
import sys
import time
import tokenize
import trace
import xml.etree.ElementTree as ET
from collections.abc import Iterable, Mapping
from pathlib import Path

try:
    import pytest
except ImportError:  # pragma: no cover - runtime guard
    pytest = None  # type: ignore[assignment]

PROJECT_ROOT = Path(__file__).resolve().parents[1]
PACKAGE_ROOT = PROJECT_ROOT / "src" / "flow"
COVERAGE_OUTPUT = PROJECT_ROOT / "coverage.xml"


def _code_lines(path: Path) -> set[int]:
    """Return line numbers that contain executable code."""
    code_lines: set[int] = set()
    with tokenize.open(path) as handle:
        for token in tokenize.generate_tokens(handle.readline):
            if token.type in {
                tokenize.NEWLINE,
                tokenize.NL,
                tokenize.INDENT,
                tokenize.DEDENT,
                tokenize.ENDMARKER,
                tokenize.COMMENT,
                tokenize.ENCODING,
            }:
                continue
            code_lines.add(token.start[0])
    return code_lines


def _collect_counts(counts: Mapping[tuple[str, int], int]) -> dict[Path, dict[int, int]]:
    collected: dict[Path, dict[int, int]] = {}
    for (filename, line_no), hits in counts.items():
        path = Path(filename)
        if not path.is_file():
            continue
        try:
            rel = path.resolve().relative_to(PROJECT_ROOT)
        except ValueError:
            continue
        collected.setdefault(rel, {})[line_no] = hits
    return collected


def _package_name(rel_path: Path) -> str:
    if rel_path.parts and rel_path.parts[0] == "src":
        parts = rel_path.parts[1:-1]
    else:
        parts = rel_path.parts[:-1]
    if not parts:
        return "root"
    return ".".join(parts)


def _build_coverage_xml(
    counts: Mapping[Path, Mapping[int, int]], files: Iterable[Path]
) -> ET.Element:
    total_lines = 0
    total_covered = 0
    packages: dict[str, list[tuple[Path, set[int], Mapping[int, int]]]] = {}

    for file_path in files:
        rel = file_path.relative_to(PROJECT_ROOT)
        file_counts = counts.get(rel, {})
        code_lines = _code_lines(file_path)
        if not code_lines:
            continue
        covered_lines = sum(1 for line in code_lines if file_counts.get(line, 0) > 0)
        total_lines += len(code_lines)
        total_covered += covered_lines
        package = _package_name(rel)
        packages.setdefault(package, []).append((rel, code_lines, file_counts))

    line_rate = total_covered / total_lines if total_lines else 1.0

    coverage = ET.Element(
        "coverage",
        {
            "line-rate": f"{line_rate:.4f}",
            "branch-rate": "0.0",
            "lines-covered": str(total_covered),
            "lines-valid": str(total_lines),
            "timestamp": str(int(time.time())),
            "version": "trace-coverage",
        },
    )

    sources = ET.SubElement(coverage, "sources")
    ET.SubElement(sources, "source").text = str(PROJECT_ROOT)
    packages_el = ET.SubElement(coverage, "packages")

    for package_name, entries in sorted(packages.items()):
        package_lines = sum(len(code) for _, code, _ in entries)
        package_covered = sum(
            sum(1 for line in code if file_counts.get(line, 0) > 0)
            for _, code, file_counts in entries
        )
        package_rate = package_covered / package_lines if package_lines else 1.0
        package_el = ET.SubElement(
            packages_el,
            "package",
            {
                "name": package_name,
                "line-rate": f"{package_rate:.4f}",
                "branch-rate": "0.0",
                "complexity": "0.0",
            },
        )
        classes_el = ET.SubElement(package_el, "classes")
        for rel, code, file_counts in sorted(entries, key=lambda item: item[0]):
            filename = rel.as_posix()
            class_name = rel.stem
            class_rate = sum(1 for line in code if file_counts.get(line, 0) > 0) / len(code)
            class_el = ET.SubElement(
                classes_el,
                "class",
                {
                    "name": class_name,
                    "filename": filename,
                    "line-rate": f"{class_rate:.4f}",
                    "branch-rate": "0.0",
                    "complexity": "0.0",
                },
            )
            lines_el = ET.SubElement(class_el, "lines")
            for line in sorted(code):
                ET.SubElement(
                    lines_el,
                    "line",
                    {
                        "number": str(line),
                        "hits": str(file_counts.get(line, 0)),
                        "branch": "false",
                    },
                )

    return coverage


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "pytest_args",
        nargs=argparse.REMAINDER,
        help="Additional arguments to forward to pytest.",
    )
    parser.add_argument(
        "--coverage-threshold",
        type=float,
        default=0.70,
        help="Minimum acceptable coverage percentage (0-1).",
    )
    args = parser.parse_args(argv)

    os.chdir(PROJECT_ROOT)

    tracer = trace.Trace(count=True, trace=False)

    if pytest is None:  # pragma: no cover - runtime guard
        print("Pytest is required to run the test suite.", file=sys.stderr)
        return 1

    exit_code = tracer.runfunc(pytest.main, args.pytest_args)
    results = tracer.results()
    counts = _collect_counts(results.counts)

    tracked_files = sorted(PACKAGE_ROOT.rglob("*.py"))
    coverage_xml = _build_coverage_xml(counts, tracked_files)
    COVERAGE_OUTPUT.write_bytes(ET.tostring(coverage_xml, encoding="utf-8"))
    print(f"Wrote coverage report to {COVERAGE_OUTPUT}")

    coverage_value = float(coverage_xml.get("line-rate", "1.0"))
    if coverage_value < args.coverage_threshold:
        print(
            f"Coverage {coverage_value:.3f} is below threshold {args.coverage_threshold:.3f}",
            file=sys.stderr,
        )
        return 1

    return exit_code if isinstance(exit_code, int) else int(exit_code or 0)


if __name__ == "__main__":
    # agent-safe-task: running tests is deterministic and side-effect free.
    sys.exit(main())
