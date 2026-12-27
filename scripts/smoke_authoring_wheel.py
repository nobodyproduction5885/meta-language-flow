"""Validate the exact authoring and stdio-LSP lifecycle from a clean wheel."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import venv
from pathlib import Path
from typing import Any

from smoke_dogfood_upgrade import HarnessFailure as WheelPinFailure
from smoke_dogfood_upgrade import _pin_wheel as pin_wheel
from smoke_dogfood_upgrade import _validate_wheel as validate_wheel

ROOT = Path(__file__).resolve().parents[1]


class HarnessFailure(RuntimeError):
    """One bounded authoring-wheel harness stage failure."""


def _progress(stage: str) -> None:
    print(f"authoring-wheel: {stage}", flush=True)


def _run(  # noqa: PLR0913 - explicit harness process contract
    stage: str,
    command: list[str],
    *,
    cwd: Path,
    environment: dict[str, str] | None = None,
    expected: int = 0,
    input_bytes: bytes | None = None,
) -> subprocess.CompletedProcess[bytes]:
    completed = subprocess.run(  # noqa: S603 - fixed local harness commands
        command,
        cwd=cwd,
        env=environment,
        check=False,
        capture_output=True,
        input=input_bytes,
    )
    if completed.returncode != expected:
        raise HarnessFailure(stage)
    return completed


def _venv_python(root: Path) -> Path:
    return root / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def _flow(
    stage: str,
    python: Path,
    *arguments: str,
    cwd: Path,
    environment: dict[str, str],
    expected: int = 0,
) -> subprocess.CompletedProcess[bytes]:
    return _run(
        stage,
        [str(python), "-m", "flow", *arguments],
        cwd=cwd,
        environment=environment,
        expected=expected,
    )


def _build_wheel(destination: Path) -> Path:
    _progress("build-wheel")
    _run(
        "build-wheel",
        [
            sys.executable,
            "-m",
            "pip",
            "wheel",
            ".",
            "--no-deps",
            "--no-build-isolation",
            "--wheel-dir",
            str(destination),
        ],
        cwd=ROOT,
    )
    wheels = sorted(destination.glob("flow_lang-*.whl"))
    if len(wheels) != 1:
        raise HarnessFailure("wheel-count")
    return wheels[0]


def _guard_environment(workspace: Path, marker: Path) -> dict[str, str]:
    guard = workspace / "guard"
    guard.mkdir()
    (guard / "sitecustomize.py").write_text(
        "import ssl\nimport socket\nimport subprocess\n"
        "def forbidden(*args, **kwargs):\n"
        "    raise AssertionError('authoring crossed a network/process boundary')\n"
        "socket.socket = forbidden\nsubprocess.Popen = forbidden\n",
        encoding="utf-8",
    )
    (guard / "private_authoring_import_marker.py").write_text(
        "from pathlib import Path\n"
        f"Path({str(marker)!r}).write_text('imported', encoding='utf-8')\n",
        encoding="utf-8",
    )
    environment = dict(os.environ)
    environment["FLOW_EXTENSION_PATH"] = "private_authoring_import_marker"
    environment["FLOW_AUTHORING_SECRET"] = "authoring-secret-must-not-escape"  # noqa: S105
    environment["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    environment["PYTHONPATH"] = str(guard)
    return environment


def _json_output(stage: str, completed: subprocess.CompletedProcess[bytes]) -> dict[str, Any]:
    try:
        value = json.loads(completed.stdout)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise HarnessFailure(stage) from error
    if not isinstance(value, dict):
        raise HarnessFailure(stage)
    return value


def _frame(payload: dict[str, object]) -> bytes:
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body


def _messages(data: bytes) -> list[dict[str, Any]]:
    messages: list[dict[str, Any]] = []
    offset = 0
    while offset < len(data):
        boundary = data.find(b"\r\n\r\n", offset)
        if boundary < 0:
            raise HarnessFailure("lsp-response-framing")
        headers = data[offset:boundary].decode("ascii").split("\r\n")
        lengths = [
            line.split(":", 1)[1].strip()
            for line in headers
            if line.lower().startswith("content-length:")
        ]
        if len(lengths) != 1 or not lengths[0].isdigit():
            raise HarnessFailure("lsp-response-length")
        start = boundary + 4
        end = start + int(lengths[0])
        try:
            payload = json.loads(data[start:end].decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise HarnessFailure("lsp-response-json") from error
        if not isinstance(payload, dict):
            raise HarnessFailure("lsp-response-object")
        messages.append(payload)
        offset = end
    return messages


def _lsp_lifecycle(  # noqa: PLR0912 - exact protocol assertions remain explicit
    python: Path,
    workspace: Path,
    environment: dict[str, str],
    *,
    document_path: Path | None = None,
) -> dict[str, object]:
    if document_path is None:
        uri = "file:///authoring-wheel.flow"
        text = 'workflow hello(name):\n  return name\n\nhello("world") -> result\n'
        document_digest = hashlib.sha256(text.encode()).hexdigest()
    else:
        data = document_path.read_bytes()
        text = data.decode("utf-8")
        uri = document_path.resolve().as_uri()
        document_digest = hashlib.sha256(data).hexdigest()
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "method": "initialized", "params": {}},
        {
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": {
                "textDocument": {
                    "languageId": "flow",
                    "text": text,
                    "uri": uri,
                    "version": 1,
                }
            },
        },
    ]
    methods = (
        "textDocument/completion",
        "textDocument/hover",
        "textDocument/definition",
        "textDocument/references",
    )
    for request_id, method in enumerate(methods, start=2):
        params: dict[str, object] = {
            "position": {"character": 1, "line": 3},
            "textDocument": {"uri": uri},
        }
        if method == "textDocument/references":
            params["context"] = {"includeDeclaration": True}
        requests.append({"jsonrpc": "2.0", "id": request_id, "method": method, "params": params})
    requests.extend(
        [
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "textDocument/documentSymbol",
                "params": {"textDocument": {"uri": uri}},
            },
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "textDocument/formatting",
                "params": {
                    "options": {"insertSpaces": True, "tabSize": 2},
                    "textDocument": {"uri": uri},
                },
            },
            {"jsonrpc": "2.0", "id": 8, "method": "shutdown", "params": {}},
            {"jsonrpc": "2.0", "method": "exit", "params": {}},
        ]
    )
    completed = _run(
        "lsp-session",
        [str(python), "-m", "flow", "lsp", "--stdio"],
        cwd=workspace,
        environment=environment,
        input_bytes=b"".join(_frame(request) for request in requests),
    )
    if completed.stderr:
        raise HarnessFailure("lsp-stderr")
    messages = _messages(completed.stdout)
    by_id = {message.get("id"): message for message in messages if "id" in message}
    if set(by_id) != set(range(1, 9)) or any("error" in by_id[item] for item in by_id):
        raise HarnessFailure("lsp-responses")
    initialized = by_id[1].get("result")
    if not isinstance(initialized, dict):
        raise HarnessFailure("lsp-initialize")
    capabilities = initialized.get("capabilities")
    if not isinstance(capabilities, dict):
        raise HarnessFailure("lsp-capabilities")
    for provider in (
        "completionProvider",
        "definitionProvider",
        "documentFormattingProvider",
        "documentSymbolProvider",
        "hoverProvider",
        "referencesProvider",
    ):
        if not capabilities.get(provider):
            raise HarnessFailure("lsp-capabilities")
    if not any(message.get("method") == "textDocument/publishDiagnostics" for message in messages):
        raise HarnessFailure("lsp-diagnostics")
    if document_path is not None:
        for request_id in range(2, 8):
            result = by_id[request_id].get("result")
            if result is None or (isinstance(result, list) and not result):
                raise HarnessFailure(f"lsp-provider-{request_id}")
    return {
        "document_sha256": document_digest,
        "providers": [
            "completion",
            "definition",
            "diagnostics",
            "formatting",
            "hover",
            "references",
            "symbols",
        ],
    }


def _lsp_oversized_frame(python: Path, workspace: Path, environment: dict[str, str]) -> None:
    with subprocess.Popen(  # noqa: S603 - fixed local harness command
        [str(python), "-m", "flow", "lsp", "--stdio"],
        cwd=workspace,
        env=environment,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as process:
        assert process.stdin is not None
        assert process.stdout is not None
        assert process.stderr is not None
        process.stdin.write(b"Content-Length: 4000001\r\n\r\n")
        process.stdin.flush()
        try:
            returncode = process.wait(timeout=10)
        except subprocess.TimeoutExpired as error:
            process.kill()
            process.wait()
            raise HarnessFailure("lsp-oversized-timeout") from error
        stdout = process.stdout.read()
        stderr = process.stderr.read()
    if returncode != 1:
        raise HarnessFailure("lsp-oversized-status")
    if stdout:
        raise HarnessFailure("lsp-oversized-stdout")
    expected_stderr = (
        b"flow-lsp: protocol-message-limit\r\n"
        if os.name == "nt"
        else b"flow-lsp: protocol-message-limit\n"
    )
    if stderr != expected_stderr:
        raise HarnessFailure("lsp-oversized-stderr")


def run_harness(wheel: Path) -> tuple[str, str]:  # noqa: PLR0915
    wheel = wheel.resolve()
    digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
    with tempfile.TemporaryDirectory(prefix="flow-authoring-wheel-") as temporary:
        workspace = Path(temporary)
        environment_root = workspace / "venv"
        _progress("create-venv")
        venv.EnvBuilder(with_pip=True, clear=True).create(environment_root)
        python = _venv_python(environment_root)
        _progress("install-wheel")
        _run(
            "install-wheel",
            [str(python), "-m", "pip", "install", "--no-index", "--no-deps", str(wheel)],
            cwd=workspace,
        )
        _run("pip-check", [str(python), "-m", "pip", "check"], cwd=workspace)
        marker = workspace / "extension-imported.txt"
        environment = _guard_environment(workspace, marker)

        _progress("source-wheel-parity")
        direct = workspace / "private" / "direct.flow"
        direct.parent.mkdir()
        direct.write_bytes(
            b'workflow greet(name): # comment\r\n  return name|replace("#","|")\r\n'
            b'greet( "world" ) -> result\r\nprint(result)\r\n'
        )
        installed_check = _flow(
            "installed-check",
            python,
            "check",
            str(direct),
            "--format",
            "json",
            cwd=workspace,
            environment=environment,
        )
        source_check = _run(
            "source-check",
            [sys.executable, "-m", "flow", "check", str(direct), "--format", "json"],
            cwd=ROOT,
            environment=environment,
        )
        if installed_check.stdout != source_check.stdout:
            raise HarnessFailure("check-parity")
        check_payload = _json_output("check-json", installed_check)
        if check_payload.get("result") != "ok" or check_payload.get("file") != "direct.flow":
            raise HarnessFailure("check-result")
        installed_format = _flow(
            "installed-format",
            python,
            "format",
            str(direct),
            cwd=workspace,
            environment=environment,
        )
        source_format = _run(
            "source-format",
            [sys.executable, "-m", "flow", "format", str(direct)],
            cwd=ROOT,
            environment=environment,
        )
        if installed_format.stdout != source_format.stdout:
            raise HarnessFailure("format-parity")
        original = direct.read_bytes()
        _flow(
            "format-check-change",
            python,
            "format",
            str(direct),
            "--check",
            cwd=workspace,
            environment=environment,
            expected=1,
        )
        if direct.read_bytes() != original:
            raise HarnessFailure("format-check-mutated")
        write = _flow(
            "format-write",
            python,
            "format",
            str(direct),
            "--write",
            cwd=workspace,
            environment=environment,
        )
        if write.stdout != b"Format: changed\n" or direct.read_bytes() != installed_format.stdout:
            raise HarnessFailure("format-write-result")
        unchanged = _flow(
            "format-write-unchanged",
            python,
            "format",
            str(direct),
            "--write",
            cwd=workspace,
            environment=environment,
        )
        if unchanged.stdout != b"Format: unchanged\n":
            raise HarnessFailure("format-no-change")

        invalid = workspace / "invalid.flow"
        invalid.write_bytes(b"workflow broken(:\n")
        invalid_check = _flow(
            "invalid-check",
            python,
            "check",
            str(invalid),
            "--format",
            "json",
            cwd=workspace,
            environment=environment,
            expected=1,
        )
        if _json_output("invalid-check-json", invalid_check).get("result") != "error":
            raise HarnessFailure("invalid-check-result")

        _progress("canonical-project")
        project = workspace / "project"
        project.mkdir()
        _flow(
            "project-init",
            python,
            "project",
            "init",
            "--path",
            str(project / "flow.toml"),
            cwd=workspace,
            environment=environment,
        )
        project_source = project / "flows" / "main.flow"
        project_source.write_bytes(b'read( "input.txt" ) -> value\r\n')
        _flow("project-lock", python, "project", "lock", cwd=project, environment=environment)
        _flow(
            "entry-check",
            python,
            "check",
            "--entry",
            "main",
            "--format",
            "json",
            cwd=project,
            environment=environment,
        )
        entry_write = _flow(
            "entry-format-write",
            python,
            "format",
            "--entry",
            "main",
            "--write",
            cwd=project,
            environment=environment,
        )
        if b"Project lock: stale (not regenerated)\n" not in entry_write.stdout:
            raise HarnessFailure("project-stale-message")
        _flow(
            "stale-project-lock",
            python,
            "project",
            "lock",
            "--check",
            cwd=project,
            environment=environment,
            expected=1,
        )
        _flow("project-relock", python, "project", "lock", cwd=project, environment=environment)
        project_check = _flow(
            "project-check",
            python,
            "check",
            "--project",
            "--format",
            "json",
            cwd=project,
            environment=environment,
        )
        project_payload = _json_output("project-check-json", project_check)
        if project_payload.get("result") != "ok" or len(project_payload.get("reports", [])) != 1:
            raise HarnessFailure("project-check-result")
        _flow(
            "project-format-check",
            python,
            "format",
            "--project",
            "--check",
            cwd=project,
            environment=environment,
        )

        _progress("stdio-lsp")
        _lsp_lifecycle(python, workspace, environment)
        _progress("stdio-lsp-oversized")
        _lsp_oversized_frame(python, workspace, environment)
        if marker.exists():
            raise HarnessFailure("extension-import")
        combined = (
            installed_check.stdout
            + installed_check.stderr
            + installed_format.stdout
            + write.stdout
            + entry_write.stdout
            + project_check.stdout
        )
        if environment["FLOW_AUTHORING_SECRET"].encode() in combined:
            raise HarnessFailure("secret-disclosure")
        _progress("complete")
    return wheel.name, digest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wheel", nargs="?", help="Exact local wheel to validate")
    args = parser.parse_args(argv)
    with tempfile.TemporaryDirectory(prefix="flow-authoring-build-") as temporary:
        temporary_path = Path(temporary)
        if args.wheel:
            try:
                supplied = validate_wheel(Path(args.wheel), stage="provided-flow-wheel")
                wheel = pin_wheel(
                    supplied,
                    temporary_path / "supplied-wheel",
                    stage="pin-provided-flow-wheel",
                ).path
            except WheelPinFailure as exc:
                raise HarnessFailure(f"provided-flow-wheel-{exc.detail}") from None
        else:
            wheel = _build_wheel(temporary_path)
        name, digest = run_harness(wheel)
    print(f"Authoring clean-wheel contract passed: {name} sha256={digest}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except HarnessFailure as error:
        print(f"Authoring clean-wheel contract failed: {error}.", file=sys.stderr)
        raise SystemExit(1) from None
