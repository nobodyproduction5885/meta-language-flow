"""Exact zero-based UTF-16 positions over the original document text."""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from typing import Final


class PositionError(ValueError):
    """A bounded invalid document-position category."""

    def __init__(self, category: str) -> None:
        self.category = category
        super().__init__(category)


@dataclass(frozen=True, order=True)
class LspPosition:
    """One zero-based LSP position measured in UTF-16 code units."""

    line: int
    character: int

    def __post_init__(self) -> None:
        if isinstance(self.line, bool) or isinstance(self.character, bool):
            raise PositionError("boolean-position")
        if not isinstance(self.line, int) or not isinstance(self.character, int):
            raise PositionError("position-type")
        if self.line < 0 or self.character < 0:
            raise PositionError("negative-position")

    def to_dict(self) -> dict[str, int]:
        return {"character": self.character, "line": self.line}


@dataclass(frozen=True, order=True)
class LspRange:
    """One ordered UTF-16 LSP range."""

    start: LspPosition
    end: LspPosition

    def __post_init__(self) -> None:
        if not isinstance(self.start, LspPosition) or not isinstance(self.end, LspPosition):
            raise PositionError("range-type")
        if self.end < self.start:
            raise PositionError("range-order")

    def to_dict(self) -> dict[str, object]:
        return {"end": self.end.to_dict(), "start": self.start.to_dict()}


_UTF16_ENCODING: Final = "utf-16-le"


def utf16_units(text: str) -> int:
    """Return the exact UTF-16 code-unit length of valid Unicode text."""

    if not isinstance(text, str):
        raise PositionError("text-type")
    try:
        return len(text.encode(_UTF16_ENCODING)) // 2
    except UnicodeEncodeError:
        raise PositionError("invalid-unicode") from None


@lru_cache(maxsize=4)
def _line_spans(text: str) -> tuple[tuple[int, int, int], ...]:
    """Return ``(start, content_end, separator_end)`` for every physical line."""

    if not isinstance(text, str):
        raise PositionError("text-type")
    utf16_units(text)
    spans: list[tuple[int, int, int]] = []
    start = 0
    index = 0
    while index < len(text):
        if text[index] == "\r":
            separator_end = index + 1
            if separator_end < len(text) and text[separator_end] == "\n":
                separator_end += 1
            spans.append((start, index, separator_end))
            start = separator_end
            index = separator_end
        elif text[index] == "\n":
            spans.append((start, index, index + 1))
            index += 1
            start = index
        else:
            index += 1
    spans.append((start, len(text), len(text)))
    return tuple(spans)


def line_count(text: str) -> int:
    """Return the exact CR/LF-aware physical line count."""

    return len(_line_spans(text))


def line_bounds(text: str, line: int) -> tuple[int, int]:
    """Return Python indexes delimiting one line's content, excluding its newline."""

    if isinstance(line, bool) or not isinstance(line, int):
        raise PositionError("line-type")
    spans = _line_spans(text)
    if line < 0 or line >= len(spans):
        raise PositionError("line-range")
    start, end, _separator_end = spans[line]
    return start, end


def index_to_position(text: str, index: int) -> LspPosition:
    """Convert an original-text Python index to an exact LSP position.

    The index at the beginning of a newline is the preceding line's end.  No LSP
    position exists between the CR and LF of a CRLF pair, so that interior index
    is rejected instead of being rounded to either line.
    """

    if isinstance(index, bool) or not isinstance(index, int) or index < 0 or index > len(text):
        raise PositionError("index-range")
    for line, (start, end, separator_end) in enumerate(_line_spans(text)):
        if start <= index <= end:
            return LspPosition(line, utf16_units(text[start:index]))
        if end < index < separator_end:
            raise PositionError("index-newline")
    raise PositionError("index-range")


def position_to_index(text: str, position: LspPosition) -> int:
    """Convert an exact LSP position to an original-text Python index."""

    if not isinstance(position, LspPosition):
        raise PositionError("position-type")
    start, end = line_bounds(text, position.line)
    units = 0
    for index in range(start, end):
        if units == position.character:
            return index
        units += utf16_units(text[index])
        if units > position.character:
            raise PositionError("character-surrogate")
    if units == position.character:
        return end
    raise PositionError("character-range")


def range_from_indices(text: str, start: int, end: int) -> LspRange:
    """Return an ordered LSP range for two original-text Python indexes."""

    if (
        isinstance(start, bool)
        or isinstance(end, bool)
        or not isinstance(start, int)
        or not isinstance(end, int)
    ):
        raise PositionError("index-type")
    if end < start:
        raise PositionError("index-order")
    return LspRange(index_to_position(text, start), index_to_position(text, end))


__all__ = [
    "LspPosition",
    "LspRange",
    "PositionError",
    "index_to_position",
    "line_bounds",
    "line_count",
    "position_to_index",
    "range_from_indices",
    "utf16_units",
]
