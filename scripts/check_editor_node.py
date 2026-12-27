"""Run the complete frozen Node validation for the private VS Code client."""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EDITOR = ROOT / "editors" / "vscode"


def _run(npm: str, arguments: list[str]) -> int:
    return subprocess.run(  # noqa: S603 - npm path and reviewed scripts are fixed
        [npm, *arguments],
        cwd=EDITOR,
        check=False,
    ).returncode


def main() -> int:
    npm = shutil.which("npm")
    if npm is None:
        print("Editor Node contract failed: npm is unavailable.", file=sys.stderr)
        return 1
    commands = [
        ["ci", "--ignore-scripts"],
        ["test"],
        ["run", "lint"],
        ["run", "typecheck"],
        ["run", "build"],
        ["audit", "--audit-level=high"],
    ]
    result = 0
    try:
        for arguments in commands:
            result = _run(npm, arguments)
            if result != 0:
                print(
                    f"Editor Node contract failed: npm {' '.join(arguments)}.",
                    file=sys.stderr,
                )
                break
    finally:
        clean_result = _run(npm, ["run", "clean"])
        if clean_result != 0:
            print("Editor Node contract failed: npm run clean.", file=sys.stderr)
            result = clean_result
        dependency_tree = EDITOR / "node_modules"
        if dependency_tree.is_dir():
            shutil.rmtree(dependency_tree)
    if result == 0:
        print("Editor Node contract passed: frozen install, tests, lint, types, build, audit.")
    return result


if __name__ == "__main__":
    raise SystemExit(main())
