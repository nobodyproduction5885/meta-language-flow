"""
Guardrail script that fails if binary assets are detected in the repo.

The scan covers both tracked files and untracked, unignored files so that
developers catch issues before they are committed.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

# Allow a handful of textual-but-not-UTF8 defaults (e.g. SVG).
ALLOWED_EXTENSIONS = {".svg"}
# Percentage of non-printable bytes that triggers a binary classification.
NON_PRINTABLE_THRESHOLD = 0.30


def repo_root() -> Path:
    return Path(__file__).resolve().parents[1]


_GIT_EXECUTABLE = shutil.which("git")
if _GIT_EXECUTABLE is None:  # pragma: no cover - execution environment guard
    raise RuntimeError("Git executable not found; unable to scan repository")

_ALLOWED_GIT_ARGUMENTS: set[tuple[str, ...]] = {
    ("ls-files",),
    ("ls-files", "--others", "--exclude-standard"),
}


def git_list(args: Sequence[str]) -> list[Path]:
    tuple_args = tuple(args)
    if tuple_args not in _ALLOWED_GIT_ARGUMENTS:
        raise ValueError(f"Unsupported git arguments: {tuple_args}")

    result = subprocess.run(  # noqa: S603 - arguments restricted to an allowlist
        [_GIT_EXECUTABLE, *tuple_args],
        cwd=repo_root(),
        check=True,
        capture_output=True,
        text=True,
    )
    return [
        repo_root() / Path(line.strip())
        for line in result.stdout.splitlines()
        if line.strip()
    ]


def looks_binary(chunk: bytes, threshold: float = NON_PRINTABLE_THRESHOLD) -> bool:
    if not chunk:
        return False
    # Null bytes are a strong signal of binary content.
    if b"\0" in chunk:
        return True
    printable = set(range(32, 127)) | {9, 10, 12, 13}
    non_printable = sum(1 for byte in chunk if byte not in printable)
    return (non_printable / len(chunk)) > threshold


def find_binary_files() -> list[Path]:
    candidates = git_list(["ls-files"]) + git_list(["ls-files", "--others", "--exclude-standard"])
    offenders: list[Path] = []
    for path in candidates:
        # ``git ls-files`` reports index entries that may be intentionally
        # deleted in the current worktree. There is no content left to classify.
        if not path.is_file():
            continue
        if path.suffix.lower() in ALLOWED_EXTENSIONS:
            continue
        try:
            with path.open("rb") as handle:
                chunk = handle.read(8192)
        except OSError as exc:
            raise RuntimeError(f"Failed to read {path}") from exc
        if looks_binary(chunk):
            offenders.append(path)
    return offenders


def main() -> int:
    offenders = find_binary_files()
    if offenders:
        print("Binary files detected (add to .gitignore or remove):", file=sys.stderr)
        for path in offenders:
            print(f"  - {path.relative_to(repo_root())}", file=sys.stderr)
        return 1
    print("No binary artifacts detected.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
