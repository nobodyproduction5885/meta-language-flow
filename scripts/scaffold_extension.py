#!/usr/bin/env python3
"""Scaffold a Flow runtime extension."""
from __future__ import annotations

import argparse
from pathlib import Path

from flow.devtools import scaffold_extension


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("name", help="Extension identifier, e.g. analytics.metrics")
    parser.add_argument(
        "--output",
        default="extensions",
        help="Directory to place the scaffold (default: extensions)",
    )
    args = parser.parse_args(argv)

    output_dir = Path(args.output)
    output_dir.mkdir(parents=True, exist_ok=True)
    file_name = args.name.replace(".", "_") + ".py"
    target = output_dir / file_name

    scaffold_extension(target, args.name)
    print(f"Created extension scaffold at {target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
