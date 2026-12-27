"""Run M13 and emit only the validated separate-session lifecycle evidence."""

from __future__ import annotations

import argparse
import json
from collections.abc import Sequence
from pathlib import Path

from smoke_dogfood_upgrade import HarnessFailure
from smoke_m13_owner_pilots import DEFAULT_PORTFOLIO, run_portfolio


def _parse(arguments: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wheel", type=Path)
    parser.add_argument("--portfolio", type=Path, default=DEFAULT_PORTFOLIO)
    return parser.parse_args(arguments)


def main(arguments: Sequence[str] | None = None) -> int:
    parsed = _parse(arguments)
    try:
        evidence = run_portfolio(parsed.wheel.resolve(), parsed.portfolio.resolve())
        lifecycle = evidence["longitudinal_lifecycle"]
    except HarnessFailure as error:
        lifecycle = {
            "detail": error.detail,
            "result": "failed",
            "stage": error.stage,
        }
        print(json.dumps(lifecycle, sort_keys=True, separators=(",", ":")))
        return 1
    print(json.dumps(lifecycle, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
