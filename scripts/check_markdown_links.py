"""Audit repository-local Markdown links in active documentation."""

from __future__ import annotations

import re
import sys
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[1]
SKIP_PARTS = {".git", ".tmp-dist", "build", "dist", "history"}
LINK = re.compile(r"(?<!!)\[[^]]+\]\(([^)\s]+)(?:\s+['\"][^)]*['\"])?\)")


def markdown_files() -> list[Path]:
    return sorted(
        path
        for path in ROOT.rglob("*.md")
        if not SKIP_PARTS.intersection(path.relative_to(ROOT).parts)
    )


def main() -> int:
    errors: list[str] = []
    for source in markdown_files():
        text = source.read_text(encoding="utf-8")
        text = re.sub(r"```.*?```", "", text, flags=re.DOTALL)
        for raw_target in LINK.findall(text):
            if raw_target.startswith(("#", "http://", "https://", "mailto:")):
                continue
            target_text = unquote(raw_target.split("#", 1)[0])
            relative_target = ROOT / target_text.lstrip("/")
            source_target = source.parent / target_text
            if (
                target_text
                and not source_target.resolve().exists()
                and not relative_target.exists()
            ):
                errors.append(f"{source.relative_to(ROOT).as_posix()}: {raw_target}")
    if errors:
        for error in errors:
            print(f"FAIL unresolved Markdown link: {error}")
        return 1
    print(f"Markdown link audit passed: {len(markdown_files())} active files.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
