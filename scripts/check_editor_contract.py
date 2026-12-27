"""Validate the reviewed private VS Code metadata and grammar boundary."""

from __future__ import annotations

import ast
import json
import sys
from pathlib import Path
from typing import cast

from flow.editor_contract import editor_integration_contract

ROOT = Path(__file__).resolve().parents[1]
EDITOR = ROOT / "editors" / "vscode"
PROCESS_MODEL_START = "<!-- M11_EXTENSION_HOST_PROCESS_MODEL_START -->"
PROCESS_MODEL_END = "<!-- M11_EXTENSION_HOST_PROCESS_MODEL_END -->"
PROCESS_MODEL_DOCUMENTS = (
    ROOT / "docs" / "EXTENSION_HOST_ACCEPTANCE_CONTRACT.md",
    ROOT / "docs" / "EDITOR_INTEGRATION_CONTRACT.md",
)


class EditorContractError(RuntimeError):
    """One bounded local editor metadata drift category."""


def _object(path: Path) -> dict[str, object]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise EditorContractError(f"invalid-json:{path.name}") from error
    if not isinstance(value, dict):
        raise EditorContractError(f"object-required:{path.name}")
    return cast(dict[str, object], value)


def _runner_constants(source: str) -> dict[str, object]:
    try:
        tree = ast.parse(source)
    except SyntaxError as error:
        raise EditorContractError("extension-host-runner-syntax") from error
    constants: dict[str, object] = {}
    for node in tree.body:
        if (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and isinstance(node.value, ast.Constant)
        ):
            constants[node.targets[0].id] = node.value.value
    return constants


def _constant_number(constants: dict[str, object], name: str) -> int | float:
    value = constants.get(name)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise EditorContractError(f"extension-host-process-constant-{name.lower()}")
    return value


def _constant_text(constants: dict[str, object], name: str) -> str:
    value = constants.get(name)
    if not isinstance(value, str):
        raise EditorContractError(f"extension-host-process-constant-{name.lower()}")
    return value


def _display_number(value: int | float) -> str:
    return str(int(value)) if isinstance(value, float) and value.is_integer() else str(value)


def _expected_process_model(source: str) -> dict[str, str]:
    constants = _runner_constants(source)
    flow_launches = int(_constant_number(constants, "EXPECTED_FLOW_SERVER_LAUNCHES"))
    flow_runtimes = int(_constant_number(constants, "MAX_EXPECTED_FLOW_RUNTIMES"))
    base_runtimes = int(_constant_number(constants, "MAX_EXPECTED_FLOW_BASE_RUNTIMES"))
    console_hosts = int(_constant_number(constants, "MAX_EXPECTED_CONSOLE_HOSTS"))
    editor_helpers = int(_constant_number(constants, "MAX_EXPECTED_EDITOR_HELPERS"))
    return {
        "pre_activation_stabilization_seconds": _display_number(
            _constant_number(constants, "BASELINE_SETTLE_SECONDS")
        ),
        "owned_monitor_frequency_hz": _display_number(
            1 / _constant_number(constants, "OWNED_MONITOR_INTERVAL_SECONDS")
        ),
        "owned_process_observation": _constant_text(
            constants, "OWNED_PROCESS_OBSERVATION"
        ),
        "owned_endpoint_identity": _constant_text(constants, "OWNED_ENDPOINT_IDENTITY"),
        "whole_job_identity_ceiling": _display_number(
            _constant_number(constants, "MAX_OWNED_PROCESS_IDENTITIES")
        ),
        "concurrent_owned_process_ceiling": _display_number(
            _constant_number(constants, "MAX_CONCURRENT_OWNED_PROCESSES")
        ),
        "post_activation_identity_allowance": str(
            flow_launches + flow_runtimes + base_runtimes + console_hosts + editor_helpers
        ),
        "initial_flow_launches": "1",
        "normal_restart_flow_launches": "1",
        "recovery_flow_launches": "1",
        "flow_launcher_total": str(flow_launches),
        "venv_runtime_total": str(flow_runtimes),
        "base_runtime_total": str(base_runtimes),
        "console_host_total_ceiling": str(console_hosts),
        "editor_helper_total_ceiling": str(editor_helpers),
        "concurrent_flow_server_ceiling": _display_number(
            _constant_number(constants, "MAX_CONCURRENT_FLOW_SERVERS")
        ),
        "concurrent_venv_runtime_ceiling": _display_number(
            _constant_number(constants, "MAX_CONCURRENT_FLOW_RUNTIMES")
        ),
        "concurrent_base_runtime_ceiling": _display_number(
            _constant_number(constants, "MAX_CONCURRENT_FLOW_BASE_RUNTIMES")
        ),
        "concurrent_console_host_ceiling": _display_number(
            _constant_number(constants, "MAX_CONCURRENT_CONSOLE_HOSTS")
        ),
        "concurrent_editor_helper_ceiling": _display_number(
            _constant_number(constants, "MAX_CONCURRENT_EDITOR_HELPERS")
        ),
        "editor_helper_identity": _constant_text(
            constants, "EXPECTED_EDITOR_HELPER_CATEGORY"
        ),
        "new_owned_tcp_listener_ceiling": "0",
        "new_owned_udp_listener_ceiling": "0",
        "extension_tcp_listener_attempt_ceiling": "0",
        "extension_udp_listener_attempt_ceiling": "0",
        "unexpected_child_attempt_ceiling": "0",
    }


def _document_process_model(path: Path) -> dict[str, str]:
    text = path.read_text(encoding="utf-8")
    if text.count(PROCESS_MODEL_START) != 1 or text.count(PROCESS_MODEL_END) != 1:
        raise EditorContractError(f"extension-host-process-model-markers-{path.name}")
    body = text.split(PROCESS_MODEL_START, 1)[1].split(PROCESS_MODEL_END, 1)[0]
    model: dict[str, str] = {}
    for raw_line in body.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("```"):
            continue
        name, separator, value = line.partition("=")
        if not separator or not name or not value or name in model:
            raise EditorContractError(f"extension-host-process-model-record-{path.name}")
        model[name] = value
    return model


def _validate_process_model(host_runner: str) -> None:
    expected = _expected_process_model(host_runner)
    for path in PROCESS_MODEL_DOCUMENTS:
        if _document_process_model(path) != expected:
            raise EditorContractError(f"extension-host-process-model-drift-{path.name}")
    if "str(expected_editor)" not in host_runner or "str(expected_ripgrep)" not in host_runner:
        raise EditorContractError("extension-host-editor-helper-identity")


def validate_editor_contract() -> None:  # noqa: PLR0912,PLR0915 - complete metadata gate
    package = _object(EDITOR / "package.json")
    grammar = _object(EDITOR / "syntaxes" / "flow.tmLanguage.json")
    language = _object(EDITOR / "language-configuration.json")
    contract = editor_integration_contract()

    if package.get("private") is not True or package.get("main") != "./dist/src/extension.js":
        raise EditorContractError("private-package")
    contributes = package.get("contributes")
    if not isinstance(contributes, dict):
        raise EditorContractError("contributions")
    languages = contributes.get("languages")
    if not isinstance(languages, list) or len(languages) != 1:
        raise EditorContractError("language-count")
    declared_language = languages[0]
    if not isinstance(declared_language, dict):
        raise EditorContractError("language-record")
    if declared_language.get("id") != contract["language_id"]:
        raise EditorContractError("language-id")
    if declared_language.get("extensions") != contract["file_extensions"]:
        raise EditorContractError("file-extensions")

    commands = contributes.get("commands")
    command_names = (
        {item.get("command") for item in commands if isinstance(item, dict)}
        if isinstance(commands, list)
        else set()
    )
    if command_names != set(cast(list[str], contract["commands"])):
        raise EditorContractError("commands")
    configuration = contributes.get("configuration")
    properties = configuration.get("properties") if isinstance(configuration, dict) else None
    if not isinstance(properties, dict) or set(properties) != set(
        cast(list[str], contract["configuration_keys"])
    ):
        raise EditorContractError("configuration-keys")
    if grammar.get("scopeName") != "source.flow":
        raise EditorContractError("grammar-scope")
    patterns = grammar.get("patterns")
    if not isinstance(patterns, list) or not patterns:
        raise EditorContractError("grammar-patterns")
    comments = language.get("comments")
    if not isinstance(comments, dict) or comments.get("lineComment") != "#":
        raise EditorContractError("line-comment")
    scripts = package.get("scripts")
    if not isinstance(scripts, dict) or any(
        name in scripts for name in ("package", "publish", "prepublish", "release")
    ):
        raise EditorContractError("publication-script")
    if scripts.get("test:extension-host") != "node ./scripts/run-extension-host.mjs":
        raise EditorContractError("extension-host-script")
    for path in (
        EDITOR / "scripts" / "run-extension-host.mjs",
        EDITOR / "src" / "test" / "suite" / "index.ts",
        EDITOR / "src" / "test" / "suite" / "sentinels.ts",
        EDITOR / "test" / "sentinels.test.mjs",
        ROOT / "scripts" / "run_vscode_extension_host.py",
    ):
        if not path.is_file():
            raise EditorContractError("extension-host-runner")
    host_runner = (ROOT / "scripts" / "run_vscode_extension_host.py").read_text(encoding="utf-8")
    if (
        '"chat.disableAIFeatures": True' not in host_runner
        or '"git.enabled": False' not in host_runner
        or '"--sync=off"' not in host_runner
        or '"--disable-extension=vscode.git"' not in host_runner
        or "JobObjectBasicProcessIdList" not in host_runner
        or "GetExtendedTcpTable" not in host_runner
        or "GetExtendedUdpTable" not in host_runner
    ):
        raise EditorContractError("extension-host-network-disablement")
    initiation_sentinel = (EDITOR / "src" / "test" / "suite" / "sentinels.ts").read_text(
        encoding="utf-8"
    )
    if not all(
        token in initiation_sentinel
        for token in (
            "childProcess.spawn",
            "net.Server.prototype.listen",
            "dgram.Socket.prototype.bind",
            "AsyncLocalStorage",
            "overlapping-flow-language-server-process",
        )
    ):
        raise EditorContractError("extension-host-initiation-sentinel")
    _validate_process_model(host_runner)
    extension_source = (EDITOR / "src" / "extension.ts").read_text(encoding="utf-8")
    if not all(
        token in extension_source
        for token in (
            "childProcess.spawn",
            "waitForServerProcessExit",
            "cleanupRetainedServerProcess",
            "retainedProcess.kill()",
            "server-process-still-active",
        )
    ):
        raise EditorContractError("extension-host-exact-child-ownership")


def main() -> int:
    try:
        validate_editor_contract()
    except EditorContractError as error:
        print(f"Editor contract failed: {error}.", file=sys.stderr)
        return 1
    print("Editor contract passed: private manifest, language metadata, and grammar.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
