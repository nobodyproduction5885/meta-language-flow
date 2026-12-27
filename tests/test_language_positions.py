from __future__ import annotations

import pytest

from flow.language_positions import (
    LspPosition,
    LspRange,
    PositionError,
    index_to_position,
    line_bounds,
    position_to_index,
    range_from_indices,
    utf16_units,
)


def test_utf16_positions_cover_ascii_bmp_supplementary_and_combining_text() -> None:
    source = "aé😀e\u0301\n"

    assert utf16_units("aé😀e\u0301") == 6
    assert index_to_position(source, source.index("é")) == LspPosition(0, 1)
    assert index_to_position(source, source.index("😀") + 1) == LspPosition(0, 4)
    assert position_to_index(source, LspPosition(0, 4)) == source.index("😀") + 1
    assert position_to_index(source, LspPosition(0, 6)) == source.index("\n")

    with pytest.raises(PositionError, match="character-surrogate"):
        position_to_index(source, LspPosition(0, 3))


def test_original_newline_indexes_are_exact_for_lf_crlf_and_lone_cr() -> None:
    source = "a\r\nb\rc\nd"

    assert line_bounds(source, 0) == (0, 1)
    assert line_bounds(source, 1) == (3, 4)
    assert line_bounds(source, 2) == (5, 6)
    assert line_bounds(source, 3) == (7, 8)
    assert index_to_position(source, 1) == LspPosition(0, 1)
    assert index_to_position(source, 3) == LspPosition(1, 0)
    assert index_to_position(source, 4) == LspPosition(1, 1)

    with pytest.raises(PositionError, match="index-newline"):
        index_to_position(source, 2)


def test_bom_and_missing_final_newline_round_trip_without_normalization() -> None:
    source = "\ufeffvalue\r\nlast"

    for index in (0, 1, 6, 8, len(source)):
        position = index_to_position(source, index)
        assert position_to_index(source, position) == index
    assert index_to_position(source, len(source)) == LspPosition(1, 4)


def test_invalid_positions_and_unicode_fail_with_bounded_categories() -> None:
    with pytest.raises(PositionError, match="invalid-unicode"):
        utf16_units("\ud800")
    with pytest.raises(PositionError, match="invalid-unicode"):
        index_to_position("a\ud800", 0)
    with pytest.raises(PositionError, match="line-range"):
        position_to_index("one", LspPosition(1, 0))
    with pytest.raises(PositionError, match="character-range"):
        position_to_index("one", LspPosition(0, 4))
    with pytest.raises(PositionError, match="index-range"):
        index_to_position("one", 4)
    with pytest.raises(PositionError, match="boolean-position"):
        LspPosition(True, 0)  # type: ignore[arg-type]
    with pytest.raises(PositionError, match="range-order"):
        LspRange(LspPosition(1, 0), LspPosition(0, 0))
    with pytest.raises(PositionError, match="index-order"):
        range_from_indices("one", 2, 1)
