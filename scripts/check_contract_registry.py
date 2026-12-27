"""Validate deterministic registry records against code and parser authority."""

from __future__ import annotations

import json
import sys

from flow.cli import build_parser
from flow.cli_contract import build_cli_contract
from flow.contracts import (
    CONTRACTS,
    ContractRegistryError,
    registry_json_bytes,
    validate_contract_registry,
)


def main() -> int:
    try:
        validate_contract_registry()
    except ContractRegistryError as exc:
        print(f"Contract registry authority validation failed: {exc.category}.")
        return 1
    names = [record.name for record in CONTRACTS]
    if len(names) != len(set(names)):
        print("Contract registry contains duplicate names.")
        return 1
    first = registry_json_bytes()
    if first != registry_json_bytes() or not first.endswith(b"\n"):
        print("Contract registry output is not deterministic and newline terminated.")
        return 1
    payload = json.loads(first)
    if payload["cli_contract"] != build_cli_contract(build_parser()):
        print("CLI contract drifted from the actual parser.")
        return 1
    if len(payload["contracts"]) != 20:
        print("Contract registry must contain the 20 required records.")
        return 1
    print("Contract registry passed: 20 records and parser-derived CLI metadata.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
