from __future__ import annotations

import json
from pathlib import Path

import pytest

from flow import cli
from flow.authoring import AuthoringBatchReport, report_source
from flow.formatter import format_source
from flow.language_positions import LspPosition
from flow.language_service import (
    MAX_COMPLETION_ITEMS,
    DocumentSnapshot,
    LanguageService,
)

ROOT = Path(__file__).resolve().parents[1]


def _workflow_symbols(count: int) -> str:
    return "\n".join(
        f"workflow task{index:04d}(value):\n  return value\n" for index in range(count)
    )


def test_two_thousand_operation_document_is_deterministic_and_idempotent() -> None:
    source = (
        "\n".join(f'read("inputs/{index:04d}.txt") -> value_{index:04d}' for index in range(2_000))
        + "\n"
    )

    first = report_source(source, file="large.flow")
    formatted = format_source(source)

    assert first.result == "ok"
    assert first.to_json() == report_source(source, file="large.flow").to_json()
    assert formatted == source
    assert format_source(formatted) == formatted


def test_five_hundred_workflow_symbols_and_bounded_completions_are_stable() -> None:
    source = _workflow_symbols(500)
    document = DocumentSnapshot("file:///scale.flow", 1, source)
    service = LanguageService()

    symbols = service.symbols(document)
    first = service.completions(document, LspPosition(0, 0))

    assert len(symbols) == 500
    assert [item.name for item in symbols] == [f"task{index:04d}" for index in range(500)]
    assert len(first) == MAX_COMPLETION_ITEMS
    assert first == service.completions(document, LspPosition(0, 0))


def test_repeated_completion_and_hover_queries_are_immutable() -> None:
    document = DocumentSnapshot("file:///repeat.flow", 1, 'read("input.txt") -> value\n')
    service = LanguageService()
    expected_completion = service.completions(document, LspPosition(0, 1))
    expected_hover = service.hover(document, LspPosition(0, 1))

    for _ in range(100):
        assert service.completions(document, LspPosition(0, 1)) == expected_completion
        assert service.hover(document, LspPosition(0, 1)) == expected_hover
    assert document.version == 1


def test_project_wide_check_is_ordered_and_bounded(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    flows = tmp_path / "flows"
    flows.mkdir()
    entries = []
    for index in range(64):
        name = f"entry{index:03d}"
        relative = f"flows/{name}.flow"
        entries.append(f'{name} = "{relative}"')
        (tmp_path / relative).write_bytes(f'print "{index:03d}"\n'.encode())
    manifest = (
        '[project]\nschema_version = "1.0"\nname = "scale"\n'
        'version = "0.1.0"\ndefault_entry = "entry000"\n\n[entries]\n'
        + "\n".join(entries)
        + '\n\n[locking]\nrequired = false\npath = "flow.project.lock.json"\n'
        '\n[extensions]\nlockfile = "flow.extensions.lock.json"\nsources = []\n'
    )
    (tmp_path / "flow.toml").write_text(manifest, encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    cli.main(["check", "--project", "--format", "json"])

    payload = json.loads(capsys.readouterr().out)
    batch = AuthoringBatchReport.from_dict(payload)
    identities = [report.file for report in batch.reports]
    assert len(identities) == 64
    assert identities == sorted(identities)
    assert batch.result == "ok"


def test_formatter_is_idempotent_for_every_active_example() -> None:
    examples = tuple(
        sorted(
            path
            for tier in ("core", "preview")
            for path in (ROOT / "examples" / tier).rglob("*.flow")
        )
    )
    assert examples
    for path in examples:
        formatted = format_source(path.read_text(encoding="utf-8"))
        assert format_source(formatted) == formatted, path.relative_to(ROOT)
