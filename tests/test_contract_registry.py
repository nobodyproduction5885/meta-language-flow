from __future__ import annotations

import argparse
import json
from dataclasses import replace
from pathlib import Path
from typing import cast

import pytest

from flow import cli
from flow.cli_contract import CommandEffects, build_cli_contract
from flow.contracts import (
    CONTRACTS,
    CommandReference,
    Compatibility,
    ContractRecord,
    ContractRegistryError,
    Maturity,
    get_contract,
    registry_json_bytes,
    validate_contract_registry,
)

REQUIRED = {
    "authoring-batch",
    "authoring-diagnostic",
    "editor-integration",
    "inspection-report",
    "static-plan",
    "extension-manifest",
    "extension-lock",
    "formatter",
    "language-service",
    "lsp-capability",
    "project-manifest",
    "project-lock",
    "execution-policy",
    "policy-evaluation",
    "bundle-manifest",
    "bundle-file-index",
    "execution-receipt",
    "capability-maturity",
    "side-effects",
    "cli-command-contract",
}


def test_required_contracts_are_unique_and_deterministic() -> None:
    assert {record.name for record in CONTRACTS} == REQUIRED
    assert len(CONTRACTS) == len(REQUIRED)
    first = registry_json_bytes()
    assert first == registry_json_bytes()
    assert first.endswith(b"\n") and not first.endswith(b"\n\n")
    assert json.loads(first)["schema_version"] == "1.0"


def test_registry_versions_are_bound_to_authoritative_constants() -> None:
    expected = {
        "authoring-batch": "1.0",
        "authoring-diagnostic": "1.0",
        "editor-integration": "1.0",
        "formatter": "1.0",
        "language-service": "1.0",
        "lsp-capability": "1.0",
        "inspection-report": "1.1",
        "static-plan": "1.0",
        "extension-manifest": "2.0",
        "extension-lock": "2.0",
        "project-manifest": "1.0",
        "project-lock": "1.0",
        "execution-policy": "1.0",
        "policy-evaluation": "1.0",
        "bundle-manifest": "1.0",
        "bundle-file-index": "1.0",
        "execution-receipt": "1.0",
    }
    assert {name: get_contract(name).current_version for name in expected} == expected


def _mutated_record(name: str, **changes: object) -> tuple[ContractRecord, ...]:
    return tuple(
        replace(record, **changes) if record.name == name else record for record in CONTRACTS
    )


@pytest.mark.parametrize(
    ("changes", "category"),
    [
        ({"authoritative_module": "flow.does_not_exist"}, "authoritative-module-missing"),
        ({"authoritative_constant": "DOES_NOT_EXIST"}, "authoritative-constant-missing"),
        ({"current_version": "9.9"}, "authoritative-version-mismatch"),
        ({"public_model_or_serializer": "InspectionReport.no_such_method"}, "public-model-missing"),
        ({"commands_emit": (CommandReference("not a command"),)}, "command-missing"),
        (
            {"commands_emit": (CommandReference("run", ("--not-an-option",)),)},
            "command-option-missing",
        ),
        ({"maturity": cast(Maturity, "unknown")}, "invalid-maturity"),
        ({"compatibility": cast(Compatibility, "unknown")}, "invalid-compatibility"),
    ],
)
def test_registry_authority_drift_has_bounded_category(
    changes: dict[str, object], category: str
) -> None:
    records = _mutated_record("inspection-report", **changes)
    with pytest.raises(ContractRegistryError) as raised:
        validate_contract_registry(records)
    assert raised.value.category == category


def test_registry_requires_documentation_reference() -> None:
    with pytest.raises(ContractRegistryError) as raised:
        validate_contract_registry(documentation_text="No registered contract titles here.\n")
    assert raised.value.category == "documentation-reference-missing"


def test_cli_contract_is_derived_from_parser_and_help_is_deterministic() -> None:
    parser = cli.build_parser()
    contract = build_cli_contract(parser)
    assert contract == build_cli_contract(cli.build_parser())
    commands = {item["command"]: item for item in contract["commands"]}
    assert set(commands) >= {"run", "plan", "inspect", "contracts export"}
    assert commands["run"]["effects"]["executes_workflow"] is True
    assert commands["contracts export"]["effects"] == {
        "executes_workflow": False,
        "filesystem_read": False,
        "filesystem_write": True,
        "imports_extensions": False,
        "network": False,
        "process": False,
        "resolves_secrets": False,
    }
    assert parser.format_help() == cli.build_parser().format_help()


def test_lsp_registry_effects_cannot_drift_from_parser_contract() -> None:
    payload = json.loads(registry_json_bytes())
    records = {record["name"]: record for record in payload["contracts"]}
    commands = {command["command"]: command for command in payload["cli_contract"]["commands"]}
    effect_names = CommandEffects().to_dict()
    registry_effects = {name: records["lsp-capability"][name] for name in effect_names}
    expected = {
        "executes_workflow": False,
        "filesystem_read": True,
        "filesystem_write": False,
        "imports_extensions": False,
        "network": False,
        "process": True,
        "resolves_secrets": False,
    }
    assert commands["lsp"]["effects"] == expected
    assert registry_effects == commands["lsp"]["effects"]


def test_every_leaf_requires_explicit_effect_metadata() -> None:
    parser = argparse.ArgumentParser(prog="incomplete")
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("leaf").set_defaults(func=lambda _args: None)
    with pytest.raises(ValueError, match="missing-effects-metadata:leaf"):
        build_cli_contract(parser)


def test_arbitrary_extension_import_effects_are_conservative() -> None:
    commands = {
        item["command"]: item for item in build_cli_contract(cli.build_parser())["commands"]
    }
    for command in ("extensions validate", "extensions lock"):
        effects = commands[command]["effects"]
        assert effects["imports_extensions"] is True
        assert effects["resolves_secrets"] is True
        assert effects["filesystem_read"] is True
        assert effects["filesystem_write"] is True
        assert effects["network"] is True
        assert effects["process"] is True
    for contract_name in ("extension-manifest", "extension-lock"):
        record = get_contract(contract_name)
        assert record.imports_extensions is True
        assert record.resolves_secrets is True
        assert record.filesystem_write is True
        assert record.network is True
        assert record.process is True


def test_contract_export_refuses_replacement_without_explicit_flag(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    output = tmp_path / "registry.json"
    cli.main(["contracts", "export", "--output", str(output)])
    expected = output.read_bytes()
    with pytest.raises(SystemExit) as raised:
        cli.main(["contracts", "export", "--output", str(output)])
    assert raised.value.code == 1
    assert output.read_bytes() == expected
    cli.main(["contracts", "export", "--output", str(output), "--replace"])
    assert output.read_bytes() == expected
    assert "Contract export failed (replace)." in capsys.readouterr().err


def test_contract_commands_do_not_touch_runtime_boundaries(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def forbidden(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("static contract command crossed a runtime boundary")

    monkeypatch.setattr(cli.ExtensionManager, "discover_selected", forbidden)
    monkeypatch.setattr(cli, "compile_flow", forbidden)
    cli.main(["contracts", "list", "--format", "json"])
    output = capsys.readouterr().out.encode()
    assert output.endswith(b"\n") and json.loads(output)["contracts"]
