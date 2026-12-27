from __future__ import annotations

from pathlib import Path

import pytest

from flow import formatter
from flow.formatter import FormatError, format_source, physical_lines

ROOT = Path(__file__).resolve().parents[1]
ACTIVE_EXAMPLES = tuple(
    sorted(
        (*ROOT.glob("examples/core/*.flow"), *ROOT.glob("examples/preview/**/*.flow")),
        key=lambda path: path.as_posix(),
    )
)


def test_physical_lines_are_lossless_across_newline_kinds() -> None:
    source = '  print "# inside"  # outside\r\n\t# tabbed\rprint "tail"'

    lines = physical_lines(source)

    assert "".join(line.text + line.newline for line in lines) == source
    assert all(line.indentation + line.code + line.comment == line.text for line in lines)
    assert tuple(line.newline for line in lines) == ("\r\n", "\r", "")
    assert lines[0].code == 'print "# inside"  '
    assert lines[0].comment == "# outside"
    assert lines[1].indentation == "\t"


@pytest.mark.parametrize(
    ("source", "code", "comment"),
    [
        (
            r'print "quoted \" # still string" # outside',
            r'print "quoted \" # still string" ',
            "# outside",
        ),
        (r'print "slash\\" # outside', r'print "slash\\" ', "# outside"),
        (r"print '# inside' # outside", r"print '# inside' ", "# outside"),
    ],
)
def test_comment_scanner_handles_quotes_and_backslash_parity(
    source: str, code: str, comment: str
) -> None:
    line = physical_lines(source)[0]

    assert line.code == code
    assert line.comment == comment


def test_canonical_spacing_covers_blocks_calls_operators_and_collections() -> None:
    source = (
        "workflow greet( name , value ):# heading\n"
        '  if name=="x":\n'
        '    result=replace( name,old = value )|join( "," )\n'
        "    return result\n"
        "  else:\n"
        "    return [name,value]\n"
    )

    formatted = format_source(source)

    assert formatted == (
        "workflow greet(name, value):  # heading\n"
        '  if name == "x":\n'
        '    result = replace(name, old=value) | join(",")\n'
        "    return result\n"
        "  else:\n"
        "    return [name, value]\n"
    )
    assert format_source(formatted) == formatted


def test_multiline_pipeline_has_one_canonical_continuation_indent() -> None:
    source = (
        "workflow transform(value):\n"
        "  return value\n"
        '        | replace( "a","b" )  # stage\n'
        '      | join( "," )\n'
    )

    formatted = format_source(source)

    assert formatted == (
        "workflow transform(value):\n"
        "  return value\n"
        '    | replace("a", "b")  # stage\n'
        '    | join(",")\n'
    )
    assert format_source(formatted) == formatted


def test_bom_crlf_blank_boundaries_and_missing_final_newline_are_canonical() -> None:
    source = '\ufeffvalue=replace( "a","b" )\r\n\r\n\r\nprint value'

    formatted = format_source(source)

    assert formatted == 'value = replace("a", "b")\n\n\nprint value\n'
    assert "\r" not in formatted
    assert not formatted.startswith("\ufeff")
    assert format_source(formatted) == formatted


def test_comment_text_strings_and_relative_blank_association_are_preserved() -> None:
    source = '# before  \n\nvalue = replace("# literal", "| value")  # inline  \n\n# after\n'

    formatted = format_source(source)

    assert formatted == (
        '# before  \n\nvalue = replace("# literal", "| value")  # inline  \n\n# after\n'
    )


def test_declarative_command_spacing_and_result_capture_are_canonical() -> None:
    source = (
        'read   "input.txt"   ->value\n'
        'write   value   to   "output.txt"\n'
        'run   "echo ok"   in   "."   capture->result\n'
        "print   result\n"
    )

    assert format_source(source) == (
        'read "input.txt" -> value\n'
        'write value to "output.txt"\n'
        'run "echo ok" in "." capture -> result\n'
        "print result\n"
    )


def test_unary_operators_and_scientific_numbers_keep_their_token_shape() -> None:
    source = "negative=-1\ntiny=1e-3\npower=2**-1\nvalues=[negative,-2]\n"

    assert format_source(source) == (
        "negative = -1\ntiny = 1e-3\npower = 2 ** -1\nvalues = [negative, -2]\n"
    )


def test_semantic_proof_uses_static_authorities_beyond_generated_python(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = "workflow first():\n  return\nworkflow second():\n  return\nfirst()\n"
    rendered = source.replace("first()\n", "second()\n", 1)
    monkeypatch.setattr(formatter, "_render_source", lambda _source: rendered)
    monkeypatch.setattr(formatter, "_preservation_fingerprint", lambda _source: ())
    monkeypatch.setattr(formatter, "compile_flow", lambda *_args, **_kwargs: "pass")

    with pytest.raises(FormatError, match="semantic-mismatch"):
        format_source(source)


@pytest.mark.parametrize("path", ACTIVE_EXAMPLES, ids=lambda path: path.name)
def test_active_examples_format_and_are_idempotent(path: Path) -> None:
    source = path.read_text(encoding="utf-8")

    formatted = format_source(source)

    assert format_source(formatted) == formatted
    assert formatted.endswith("\n")
    assert not formatted.endswith("\n\n")


def test_large_document_formatting_is_deterministic() -> None:
    source = "".join(f'value_{index}=replace("source","target")\n' for index in range(250))

    formatted = format_source(source)

    assert len(formatted.splitlines()) == 250
    assert format_source(formatted) == formatted


def test_invalid_unicode_and_indentation_fail_with_bounded_reasons() -> None:
    with pytest.raises(FormatError, match="invalid-source-encoding"):
        format_source('print "\ud800"\n')
    with pytest.raises(FormatError, match="unsafe-indentation"):
        format_source(' print "invalid"\n')
    with pytest.raises(FormatError, match="unsafe-tokenization"):
        format_source('value = """ambiguous"""\n')
