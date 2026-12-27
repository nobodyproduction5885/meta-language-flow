"""Deterministic CLI contract derived from Flow's real argparse parser."""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
from typing import Final

CLI_CONTRACT_VERSION: Final = "1.0"
EXIT_CATEGORIES: Final[dict[str, int]] = {
    "success": 0,
    "command-failure": 1,
    "usage-error": 2,
}


@dataclass(frozen=True)
class CommandEffects:
    """Maximum effects possible in a valid invocation, including imported code."""

    executes_workflow: bool = False
    imports_extensions: bool = False
    resolves_secrets: bool = False
    filesystem_read: bool = False
    filesystem_write: bool = False
    network: bool = False
    process: bool = False

    def to_dict(self) -> dict[str, bool]:
        return asdict(self)


def _default_value(value: object) -> object:
    if value is argparse.SUPPRESS or callable(value):
        return None
    if isinstance(value, (str, int, float, bool, list, tuple, type(None))):
        return list(value) if isinstance(value, tuple) else value
    return type(value).__name__


def _argument_record(action: argparse.Action) -> dict[str, object]:
    positional = not action.option_strings
    choices = list(action.choices) if action.choices is not None else []
    return {
        "choices": choices,
        "default": _default_value(action.default),
        "destination": action.dest,
        "nargs": action.nargs,
        "option_strings": list(action.option_strings),
        "positional": positional,
        "required": bool(action.required or (positional and action.nargs not in ("?", "*"))),
        "takes_value": action.nargs != 0,
    }


def _walk_parser(
    parser: argparse.ArgumentParser,
    path: tuple[str, ...] = (),
) -> list[dict[str, object]]:
    records: list[dict[str, object]] = []
    for action in parser._actions:
        if not isinstance(action, argparse._SubParsersAction):
            continue
        canonical_by_parser: dict[int, str] = {}
        aliases_by_parser: dict[int, list[str]] = {}
        for name, child in action.choices.items():
            identity = id(child)
            if identity not in canonical_by_parser:
                canonical_by_parser[identity] = name
                aliases_by_parser[identity] = []
            elif name != canonical_by_parser[identity]:
                aliases_by_parser[identity].append(name)
        for identity, name in sorted(canonical_by_parser.items(), key=lambda item: item[1]):
            child = action.choices[name]
            child_path = (*path, name)
            nested = any(isinstance(item, argparse._SubParsersAction) for item in child._actions)
            if not nested:
                arguments = [
                    _argument_record(item)
                    for item in child._actions
                    if not isinstance(item, (argparse._HelpAction, argparse._SubParsersAction))
                ]
                destinations = {item["destination"] for item in arguments}
                formats = next(
                    (item["choices"] for item in arguments if item["destination"] == "format"),
                    [],
                )
                effects = getattr(child, "_flow_effects", None)
                if not isinstance(effects, CommandEffects):
                    raise ValueError(f"missing-effects-metadata:{' '.join(child_path)}")
                records.append(
                    {
                        "aliases": sorted(aliases_by_parser[identity]),
                        "arguments": arguments,
                        "canonical_project_targeting": "entry" in destinations
                        or ("path" in destinations and child_path[0] == "project"),
                        "command": " ".join(child_path),
                        "direct_file_targeting": "file" in destinations,
                        "effects": effects.to_dict(),
                        "exit_categories": dict(EXIT_CATEGORIES),
                        "supported_formats": formats,
                    }
                )
            records.extend(_walk_parser(child, child_path))
    return records


def build_cli_contract(parser: argparse.ArgumentParser) -> dict[str, object]:
    """Return the stable command contract from an already-built parser."""

    return {
        "commands": _walk_parser(parser),
        "exit_categories": dict(EXIT_CATEGORIES),
        "parser": parser.prog,
        "schema_version": CLI_CONTRACT_VERSION,
    }


__all__ = [
    "CLI_CONTRACT_VERSION",
    "EXIT_CATEGORIES",
    "CommandEffects",
    "build_cli_contract",
]
