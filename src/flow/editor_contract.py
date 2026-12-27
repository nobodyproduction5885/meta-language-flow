"""Data-only contract for the unpublished local VS Code integration."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Final

EDITOR_INTEGRATION_CONTRACT_VERSION: Final = "1.0"


@dataclass(frozen=True)
class EditorIntegrationContract:
    """Describe the reviewed editor/LSP boundary without loading editor code."""

    contract_version: str = EDITOR_INTEGRATION_CONTRACT_VERSION
    language_id: str = "flow"
    file_extensions: tuple[str, ...] = (".flow",)
    transport: str = "stdio"
    server_command: tuple[str, ...] = ("flow", "lsp", "--stdio")
    configuration_keys: tuple[str, ...] = (
        "flow.executablePath",
        "flow.format.enable",
        "flow.previewCompletions",
        "flow.serverArguments",
        "flow.trace.server",
    )
    commands: tuple[str, ...] = (
        "flow.restartLanguageServer",
        "flow.showLanguageServerOutput",
    )
    publication: str = "private-unpublished"
    python_runtime_dependency: bool = False
    workflow_execution: bool = False

    def to_dict(self) -> dict[str, object]:
        """Return deterministic JSON-compatible editor metadata."""

        payload = asdict(self)
        for key in (
            "commands",
            "configuration_keys",
            "file_extensions",
            "server_command",
        ):
            payload[key] = list(payload[key])
        return payload


EDITOR_INTEGRATION: Final = EditorIntegrationContract()


def editor_integration_contract() -> dict[str, object]:
    """Return the public editor-integration contract."""

    return EDITOR_INTEGRATION.to_dict()


__all__ = [
    "EDITOR_INTEGRATION",
    "EDITOR_INTEGRATION_CONTRACT_VERSION",
    "EditorIntegrationContract",
    "editor_integration_contract",
]
