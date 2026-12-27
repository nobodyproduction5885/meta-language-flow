"""Authoritative data-only index of Flow's public contracts."""

from __future__ import annotations

import argparse
import importlib
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Final, Literal, cast

from . import __version__
from .atomic import canonical_json_bytes
from .authoring import AUTHORING_BATCH_SCHEMA_VERSION, AUTHORING_DIAGNOSTIC_SCHEMA_VERSION
from .bundle import BUNDLE_SCHEMA_VERSION, FILE_INDEX_SCHEMA_VERSION
from .capabilities import (
    CAPABILITY_CONTRACT_VERSION,
    CAPABILITY_STATUS_VALUES,
    SIDE_EFFECT_CONTRACT_VERSION,
    SIDE_EFFECT_VALUES,
)
from .cli_contract import CLI_CONTRACT_VERSION, build_cli_contract
from .editor_contract import EDITOR_INTEGRATION_CONTRACT_VERSION
from .extensions.contracts import MANIFEST_SCHEMA_VERSION as EXTENSION_MANIFEST_VERSION
from .extensions.lock import LOCK_SCHEMA_VERSION as EXTENSION_LOCK_VERSION
from .formatter import FORMATTER_CONTRACT_VERSION
from .inspection import INSPECTION_SCHEMA_VERSION
from .language_service import LANGUAGE_SERVICE_CONTRACT_VERSION
from .lsp import LSP_CAPABILITY_CONTRACT_VERSION
from .planning import PLAN_SCHEMA_VERSION
from .policy import POLICY_EVALUATION_SCHEMA_VERSION, POLICY_SCHEMA_VERSION
from .project_lock import PROJECT_LOCK_SCHEMA_VERSION
from .project_manifest import MANIFEST_SCHEMA_VERSION as PROJECT_MANIFEST_VERSION
from .receipt import RECEIPT_SCHEMA_VERSION

REGISTRY_SCHEMA_VERSION: Final = "1.0"
Compatibility = Literal["additive", "compatible", "breaking-versioned"]
Maturity = Literal["stable", "preview"]
_MATURITY_VALUES: Final = frozenset({"stable", "preview"})
_COMPATIBILITY_VALUES: Final = frozenset({"additive", "compatible", "breaking-versioned"})


class ContractRegistryError(ValueError):
    """One bounded deterministic contract-registry drift category."""

    def __init__(self, category: str) -> None:
        self.category = category
        super().__init__(f"contract-registry:{category}")


@dataclass(frozen=True, order=True)
class CommandReference:
    """A parser-derived command plus options required by the referenced behavior."""

    command: str
    options: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class ContractRecord:
    """One immutable public-contract index record."""

    name: str
    title: str
    purpose: str
    current_version: str
    maturity: Maturity
    authoritative_module: str
    authoritative_constant: str
    public_model_or_serializer: str
    commands_emit: tuple[CommandReference, ...] = ()
    commands_consume: tuple[CommandReference, ...] = ()
    compatibility: Compatibility = "breaking-versioned"
    deterministic_output: str = "Canonical ordering and exactly one trailing newline."
    executes_workflow: bool = False
    imports_extensions: bool = False
    resolves_secrets: bool = False
    filesystem_read: bool = False
    filesystem_write: bool = False
    network: bool = False
    process: bool = False
    migration_or_deprecation: str = "None."

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def _records() -> tuple[ContractRecord, ...]:
    command = CommandReference
    return (
        ContractRecord(
            "editor-integration",
            "Editor Integration contract",
            "Unpublished local editor client and stdio language-server boundary.",
            EDITOR_INTEGRATION_CONTRACT_VERSION,
            "preview",
            "flow.editor_contract",
            "EDITOR_INTEGRATION_CONTRACT_VERSION",
            "editor_integration_contract",
        ),
        ContractRecord(
            "language-service",
            "Language Service contract",
            "Immutable non-executing editor queries.",
            LANGUAGE_SERVICE_CONTRACT_VERSION,
            "preview",
            "flow.language_service",
            "LANGUAGE_SERVICE_CONTRACT_VERSION",
            "LanguageService.diagnostics",
            filesystem_read=True,
        ),
        ContractRecord(
            "lsp-capability",
            "LSP capability contract",
            "Bounded Flow language server over standard input and output.",
            LSP_CAPABILITY_CONTRACT_VERSION,
            "preview",
            "flow.lsp",
            "LSP_CAPABILITY_CONTRACT_VERSION",
            "serve_stdio",
            (command("lsp", ("--stdio",)),),
            filesystem_read=True,
            process=True,
        ),
        ContractRecord(
            "authoring-diagnostic",
            "Authoring Diagnostic schema",
            "Bounded non-executing source diagnostics.",
            AUTHORING_DIAGNOSTIC_SCHEMA_VERSION,
            "preview",
            "flow.authoring",
            "AUTHORING_DIAGNOSTIC_SCHEMA_VERSION",
            "AuthoringReport.to_dict",
            (command("check"),),
            filesystem_read=True,
        ),
        ContractRecord(
            "authoring-batch",
            "Authoring Batch schema",
            "Deterministic project-wide static diagnostic reports.",
            AUTHORING_BATCH_SCHEMA_VERSION,
            "preview",
            "flow.authoring",
            "AUTHORING_BATCH_SCHEMA_VERSION",
            "AuthoringBatchReport.to_dict",
            (command("check", ("--project",)),),
            filesystem_read=True,
        ),
        ContractRecord(
            "formatter",
            "Formatter contract",
            "Semantic-preserving canonical Flow source formatting.",
            FORMATTER_CONTRACT_VERSION,
            "preview",
            "flow.formatter",
            "FORMATTER_CONTRACT_VERSION",
            "format_source",
            (command("format"),),
            filesystem_read=True,
            filesystem_write=True,
        ),
        ContractRecord(
            "inspection-report",
            "Inspection report",
            "Static source inspection evidence.",
            INSPECTION_SCHEMA_VERSION,
            "stable",
            "flow.inspection",
            "INSPECTION_SCHEMA_VERSION",
            "InspectionReport.to_dict",
            (command("inspect"),),
            filesystem_read=True,
        ),
        ContractRecord(
            "static-plan",
            "Static execution plan",
            "Ordered non-executing workflow plan.",
            PLAN_SCHEMA_VERSION,
            "stable",
            "flow.planning",
            "PLAN_SCHEMA_VERSION",
            "PlanReport.to_dict",
            (
                command("plan"),
                command("run", ("--dry-run",)),
                command("policy check"),
                command("policy explain"),
            ),
            filesystem_read=True,
        ),
        ContractRecord(
            "extension-manifest",
            "Extension Manifest",
            "Public extension metadata schema.",
            EXTENSION_MANIFEST_VERSION,
            "preview",
            "flow.extensions.contracts",
            "MANIFEST_SCHEMA_VERSION",
            "ExtensionManifest.to_dict",
            (command("extensions validate"), command("extensions lock")),
            imports_extensions=True,
            resolves_secrets=True,
            filesystem_read=True,
            filesystem_write=True,
            network=True,
            process=True,
        ),
        ContractRecord(
            "extension-lock",
            "Extension Lock",
            "Deterministic selected-extension metadata.",
            EXTENSION_LOCK_VERSION,
            "preview",
            "flow.extensions.lock",
            "LOCK_SCHEMA_VERSION",
            "ExtensionLock.to_json",
            (command("extensions lock"),),
            (
                command("extensions list"),
                command("extensions describe"),
                command("run"),
                command("plan"),
                command("inspect"),
            ),
            imports_extensions=True,
            resolves_secrets=True,
            filesystem_read=True,
            filesystem_write=True,
            network=True,
            process=True,
        ),
        ContractRecord(
            "project-manifest",
            "Project Manifest",
            "Canonical flow.toml project definition.",
            PROJECT_MANIFEST_VERSION,
            "preview",
            "flow.project_manifest",
            "MANIFEST_SCHEMA_VERSION",
            "ProjectManifest.to_dict",
            (command("project init"), command("project migrate", ("--write",))),
            (
                command("run"),
                command("plan"),
                command("inspect"),
                command("project validate"),
                command("project lock"),
            ),
            filesystem_read=True,
            filesystem_write=True,
            migration_or_deprecation=(
                "Legacy JSON/YAML is accepted only by explicit project migration."
            ),
        ),
        ContractRecord(
            "project-lock",
            "Project Lock",
            "Exact-byte project reproducibility evidence.",
            PROJECT_LOCK_SCHEMA_VERSION,
            "preview",
            "flow.project_lock",
            "PROJECT_LOCK_SCHEMA_VERSION",
            "ProjectLock.to_json_bytes",
            (command("project lock"),),
            (
                command("run"),
                command("plan"),
                command("inspect"),
                command("project status"),
                command("project bundle"),
            ),
            filesystem_read=True,
            filesystem_write=True,
        ),
        ContractRecord(
            "execution-policy",
            "Execution Policy",
            "Static execution-governance rules.",
            POLICY_SCHEMA_VERSION,
            "preview",
            "flow.policy",
            "POLICY_SCHEMA_VERSION",
            "ExecutionPolicy.to_dict",
            (),
            (command("policy check"), command("policy explain"), command("run")),
            filesystem_read=True,
        ),
        ContractRecord(
            "policy-evaluation",
            "Policy Evaluation",
            "Explainable policy decision evidence.",
            POLICY_EVALUATION_SCHEMA_VERSION,
            "preview",
            "flow.policy",
            "POLICY_EVALUATION_SCHEMA_VERSION",
            "PolicyEvaluation.to_dict",
            (command("policy check"), command("policy explain")),
            filesystem_read=True,
        ),
        ContractRecord(
            "bundle-manifest",
            "Bundle Manifest",
            "Canonical bounded project bundle metadata.",
            BUNDLE_SCHEMA_VERSION,
            "preview",
            "flow.bundle",
            "BUNDLE_SCHEMA_VERSION",
            "BundleManifest.to_json_bytes",
            (command("project bundle"),),
            (command("project verify"), command("project inspect-bundle")),
            filesystem_read=True,
            filesystem_write=True,
        ),
        ContractRecord(
            "bundle-file-index",
            "Bundle File Index",
            "Exact member identities and digests.",
            FILE_INDEX_SCHEMA_VERSION,
            "preview",
            "flow.bundle",
            "FILE_INDEX_SCHEMA_VERSION",
            "FileIndex.to_json_bytes",
            (command("project bundle"),),
            (command("project verify"), command("project inspect-bundle")),
            filesystem_read=True,
            filesystem_write=True,
        ),
        ContractRecord(
            "execution-receipt",
            "Execution Receipt",
            "Privacy-safe canonical run evidence.",
            RECEIPT_SCHEMA_VERSION,
            "preview",
            "flow.receipt",
            "RECEIPT_SCHEMA_VERSION",
            "RunReceipt.to_json_bytes",
            (command("run", ("--receipt",)),),
            (command("receipt verify"), command("receipt compare")),
            executes_workflow=True,
            imports_extensions=True,
            resolves_secrets=True,
            filesystem_read=True,
            filesystem_write=True,
            network=True,
            process=True,
        ),
        ContractRecord(
            "capability-maturity",
            "Capability maturity vocabulary",
            "Stable, preview, and simulated capability classification.",
            CAPABILITY_CONTRACT_VERSION,
            "stable",
            "flow.capabilities",
            "CAPABILITY_CONTRACT_VERSION",
            "Capability.to_dict",
            (command("contracts export"),),
        ),
        ContractRecord(
            "side-effects",
            "Concrete side-effect vocabulary",
            "Audited concrete operation-effect classifications.",
            SIDE_EFFECT_CONTRACT_VERSION,
            "stable",
            "flow.capabilities",
            "SIDE_EFFECT_CONTRACT_VERSION",
            "SIDE_EFFECT_VALUES",
            (command("contracts export"),),
        ),
        ContractRecord(
            "cli-command-contract",
            "CLI command contract",
            "Parser-derived commands, arguments, formats, targeting, effects, and exits.",
            CLI_CONTRACT_VERSION,
            "stable",
            "flow.cli_contract",
            "CLI_CONTRACT_VERSION",
            "build_cli_contract",
            (command("contracts export"),),
        ),
    )


CONTRACTS: Final = _records()
CANONICAL_CONTRACT_NAMES: Final = tuple(record.name for record in CONTRACTS)


def _resolve_public_path(module: object, path: str) -> object:
    current = module
    for component in path.split("."):
        if not hasattr(current, component):
            raise ContractRegistryError("public-model-missing")
        current = getattr(current, component)
    return current


def _command_inventory(parser: argparse.ArgumentParser) -> dict[str, set[str]]:
    contract = build_cli_contract(parser)
    inventory: dict[str, set[str]] = {}
    for raw in cast(list[object], contract["commands"]):
        if not isinstance(raw, dict):
            raise ContractRegistryError("cli-contract-malformed")
        arguments = raw.get("arguments", [])
        inventory[str(raw["command"])] = {
            option
            for argument in arguments
            if isinstance(argument, dict)
            for option in argument.get("option_strings", [])
            if isinstance(option, str)
        }
    return inventory


def validate_contract_registry(  # noqa: PLR0912
    records: tuple[ContractRecord, ...] = CONTRACTS,
    *,
    parser: argparse.ArgumentParser | None = None,
    documentation_text: str | None = None,
) -> None:
    """Resolve every registry authority against code, parser, and documentation."""

    if tuple(record.name for record in records) != CANONICAL_CONTRACT_NAMES:
        names = [record.name for record in records]
        category = "duplicate-or-order" if len(names) != len(set(names)) else "record-set-or-order"
        raise ContractRegistryError(category)
    if parser is None:
        from .cli import build_parser  # noqa: PLC0415 - avoids import cycle

        parser = build_parser()
    commands = _command_inventory(parser)
    if documentation_text is None:
        documentation_path = Path(__file__).resolve().parents[2] / "docs" / "CONTRACT_REGISTRY.md"
        if documentation_path.is_file():
            documentation_text = documentation_path.read_text(encoding="utf-8")
    documentation_lower = documentation_text.casefold() if documentation_text is not None else None
    for record in records:
        if record.maturity not in _MATURITY_VALUES:
            raise ContractRegistryError("invalid-maturity")
        if record.compatibility not in _COMPATIBILITY_VALUES:
            raise ContractRegistryError("invalid-compatibility")
        try:
            module = importlib.import_module(record.authoritative_module)
        except (ImportError, ValueError):
            raise ContractRegistryError("authoritative-module-missing") from None
        if not hasattr(module, record.authoritative_constant):
            raise ContractRegistryError("authoritative-constant-missing")
        if getattr(module, record.authoritative_constant) != record.current_version:
            raise ContractRegistryError("authoritative-version-mismatch")
        _resolve_public_path(module, record.public_model_or_serializer)
        for reference in (*record.commands_emit, *record.commands_consume):
            options = commands.get(reference.command)
            if options is None:
                raise ContractRegistryError("command-missing")
            if any(option not in options for option in reference.options):
                raise ContractRegistryError("command-option-missing")
        if documentation_lower is not None and record.title.casefold() not in documentation_lower:
            raise ContractRegistryError("documentation-reference-missing")
    if set(CAPABILITY_STATUS_VALUES) != {"stable", "preview", "simulated"}:
        raise ContractRegistryError("capability-vocabulary-drift")


def get_contract(name: str) -> ContractRecord:
    for record in CONTRACTS:
        if record.name == name:
            return record
    raise KeyError(name)


def registry_dict(*, validate: bool = True) -> dict[str, object]:
    """Build the complete deterministic registry, including the real parser state."""

    from .cli import build_parser  # noqa: PLC0415 - avoids the CLI/registry import cycle

    if validate:
        validate_contract_registry(parser=build_parser())
    return {
        "capability_maturity_values": sorted(CAPABILITY_STATUS_VALUES),
        "cli_contract": build_cli_contract(build_parser()),
        "contracts": [record.to_dict() for record in CONTRACTS],
        "flow_version": __version__,
        "schema_version": REGISTRY_SCHEMA_VERSION,
        "side_effect_values": sorted(SIDE_EFFECT_VALUES),
    }


def registry_json_bytes() -> bytes:
    return canonical_json_bytes(registry_dict())


__all__ = [
    "CONTRACTS",
    "REGISTRY_SCHEMA_VERSION",
    "CommandReference",
    "ContractRecord",
    "ContractRegistryError",
    "get_contract",
    "registry_dict",
    "registry_json_bytes",
    "validate_contract_registry",
]
