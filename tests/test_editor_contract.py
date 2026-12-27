from __future__ import annotations

from flow.editor_contract import (
    EDITOR_INTEGRATION,
    EDITOR_INTEGRATION_CONTRACT_VERSION,
    editor_integration_contract,
)


def test_editor_contract_is_deterministic_private_and_stdio_only() -> None:
    first = editor_integration_contract()

    assert first == editor_integration_contract()
    assert first["contract_version"] == EDITOR_INTEGRATION_CONTRACT_VERSION == "1.0"
    assert first["server_command"] == ["flow", "lsp", "--stdio"]
    assert first["transport"] == "stdio"
    assert first["publication"] == "private-unpublished"
    assert first["workflow_execution"] is False
    assert first["python_runtime_dependency"] is False


def test_editor_contract_matches_immutable_authority() -> None:
    assert editor_integration_contract() == EDITOR_INTEGRATION.to_dict()
    assert EDITOR_INTEGRATION.file_extensions == (".flow",)
