"""Validate private-beta contracts from one exact clean installed wheel."""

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

from smoke_dogfood_upgrade import HarnessFailure as WheelPinFailure
from smoke_dogfood_upgrade import _pin_wheel as pin_wheel
from smoke_dogfood_upgrade import _validate_wheel as validate_wheel

ROOT = Path(__file__).resolve().parents[1]


class HarnessFailure(RuntimeError):
    pass


def _progress(stage: str) -> None:
    print(f"private-beta-wheel: {stage}", flush=True)


def _run(
    command: list[str],
    *,
    cwd: Path,
    environment: dict[str, str] | None = None,
    expected: int = 0,
) -> subprocess.CompletedProcess[bytes]:
    completed = subprocess.run(  # noqa: S603 - commands are fixed by this local harness
        command,
        cwd=cwd,
        env=environment,
        check=False,
        capture_output=True,
    )
    if completed.returncode != expected:
        raise HarnessFailure(
            f"command failed ({completed.returncode}): {' '.join(command)}\n"
            + completed.stderr.decode("utf-8", errors="replace")
        )
    return completed


def _venv_python(root: Path) -> Path:
    return root / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def _flow(
    python: Path,
    *arguments: str,
    cwd: Path,
    environment: dict[str, str],
) -> subprocess.CompletedProcess[bytes]:
    return _run(
        [str(python), "-m", "flow", *arguments],
        cwd=cwd,
        environment=environment,
    )


def _build_wheel(destination: Path) -> Path:
    _progress("build-wheel")
    _run(
        [sys.executable, "-m", "pip", "wheel", ".", "--no-deps", "--wheel-dir", str(destination)],
        cwd=ROOT,
    )
    wheels = list(destination.glob("flow_lang-*.whl"))
    if len(wheels) != 1:
        raise HarnessFailure("wheel build did not produce exactly one Flow wheel")
    return wheels[0]


def _guard_environment(root: Path, marker: Path) -> dict[str, str]:
    guard = root / "guard"
    guard.mkdir()
    (guard / "sitecustomize.py").write_text(
        "import ssl\nimport socket\nimport subprocess\n"
        "def forbidden(*args, **kwargs):\n"
        "    raise AssertionError('contract command crossed process/network boundary')\n"
        "socket.socket = forbidden\nsubprocess.Popen = forbidden\n",
        encoding="utf-8",
    )
    (guard / "private_beta_sentinel.py").write_text(
        "from pathlib import Path\n"
        f"Path({str(marker)!r}).write_text('imported', encoding='utf-8')\n",
        encoding="utf-8",
    )
    environment = dict(os.environ)
    environment["PYTHONPATH"] = str(guard)
    environment["FLOW_EXTENSION_PATH"] = "private_beta_sentinel"
    environment["FLOW_PRIVATE_BETA_SECRET"] = "must-not-be-resolved"  # noqa: S105
    environment["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
    return environment


def run_harness(wheel: Path) -> tuple[str, str]:  # noqa: PLR0915
    wheel = wheel.resolve()
    wheel_sha256 = hashlib.sha256(wheel.read_bytes()).hexdigest()
    with tempfile.TemporaryDirectory(prefix="flow-private-beta-wheel-") as temporary:
        workspace = Path(temporary)
        environment_root = workspace / "venv"
        _progress("create-venv")
        venv.EnvBuilder(with_pip=True, clear=True).create(environment_root)
        python = _venv_python(environment_root)
        _progress("install-wheel")
        _run(
            [
                str(python), "-m", "pip", "install", "--no-index", "--no-deps", str(wheel)
            ],
            cwd=workspace,
        )
        _run([str(python), "-m", "pip", "check"], cwd=workspace)
        marker = workspace / "extension-imported.txt"
        environment = _guard_environment(workspace, marker)

        _progress("contract-parity")
        version = _flow(python, "--version", cwd=workspace, environment=environment).stdout
        installed_registry = _flow(
            python, "contracts", "export", "--format", "json", cwd=workspace,
            environment=environment,
        ).stdout
        installed_cli = _flow(
            python, "contracts", "cli", "--format", "json", cwd=workspace,
            environment=environment,
        ).stdout
        source_registry = _run(
            [sys.executable, "-m", "flow", "contracts", "export", "--format", "json"],
            cwd=ROOT,
            environment=environment,
        ).stdout
        source_cli = _run(
            [sys.executable, "-m", "flow", "contracts", "cli", "--format", "json"],
            cwd=ROOT,
            environment=environment,
        ).stdout
        if installed_registry != source_registry or installed_cli != source_cli:
            raise HarnessFailure("source and installed-wheel contract bytes differ")
        if installed_registry != _flow(
            python, "contracts", "export", "--format", "json", cwd=workspace,
            environment=environment,
        ).stdout:
            raise HarnessFailure("repeated installed registry export differs")
        registry = json.loads(installed_registry)
        commands = {
            command["command"]: command for command in registry["cli_contract"]["commands"]
        }
        for command_name in ("extensions validate", "extensions lock"):
            effects = commands[command_name]["effects"]
            if not all(
                effects[name]
                for name in (
                    "imports_extensions",
                    "resolves_secrets",
                    "filesystem_read",
                    "filesystem_write",
                    "network",
                    "process",
                )
            ):
                raise HarnessFailure("extension import effects are not conservative")
        for record in registry["contracts"]:
            _flow(
                python, "contracts", "describe", record["name"], "--format", "json",
                cwd=workspace, environment=environment,
            )
        _flow(python, "contracts", "list", cwd=workspace, environment=environment)
        if marker.exists():
            raise HarnessFailure("contract commands imported an extension")
        environment.pop("FLOW_EXTENSION_PATH", None)

        _progress("canonical-project")
        canonical = workspace / "canonical"
        canonical.mkdir()
        _flow(
            python, "project", "init", "--path", str(canonical / "flow.toml"),
            cwd=workspace, environment=environment,
        )
        _flow(python, "project", "validate", cwd=canonical, environment=environment)
        _flow(python, "project", "lock", cwd=canonical, environment=environment)
        _flow(python, "run", "--entry", "main", cwd=canonical, environment=environment)
        receipt = canonical / "run.receipt.json"
        _flow(
            python, "run", "--entry", "main", "--receipt", str(receipt),
            cwd=canonical, environment=environment,
        )
        _flow(
            python, "receipt", "verify", str(receipt), "--format", "json",
            cwd=canonical, environment=environment,
        )
        bundle = canonical / "project.flowbundle"
        _flow(
            python, "project", "bundle", "--output", str(bundle),
            cwd=canonical, environment=environment,
        )
        _flow(
            python, "project", "verify", str(bundle), "--format", "json",
            cwd=canonical, environment=environment,
        )

        direct = workspace / "direct.flow"
        direct.write_bytes(b'\xef\xbb\xbfprint "direct"\r\n')
        _flow(python, "inspect", str(direct), cwd=workspace, environment=environment)
        _flow(python, "plan", str(direct), cwd=workspace, environment=environment)
        _flow(
            python,
            "run",
            str(direct),
            "--dry-run",
            cwd=workspace,
            environment=environment,
        )
        _flow(python, "run", str(direct), cwd=workspace, environment=environment)
        invalid = workspace / "invalid.flow"
        invalid.write_bytes(b"\xff")
        invalid_result = _run(
            [str(python), "-m", "flow", "inspect", str(invalid)],
            cwd=workspace,
            environment=environment,
            expected=1,
        )
        if b"valid UTF-8" not in invalid_result.stderr:
            raise HarnessFailure("installed invalid UTF-8 failure is not bounded")
        legacy = workspace / "flow.json"
        legacy.write_text(
            '{"name":"legacy","entry":"direct.flow"}\n', encoding="utf-8"
        )
        _flow(
            python, "project", "migrate", "--path", str(legacy), "--check",
            "--format", "json", cwd=workspace, environment=environment,
        )
        portability = (
            "from flow.portability import decode_utf8_source,path_identity,public_path_identity;"
            "assert public_path_identity(r'flows\\main.flow') == 'flows/main.flow';"
            "assert path_identity('.',role='working-directory') == '.';"
            "assert decode_utf8_source(b'\\xef\\xbb\\xbfprint 1\\r\\n') == 'print 1\\n'"
        )
        _run([str(python), "-c", portability], cwd=workspace, environment=environment)
        rejected_identity = (
            "from flow.portability import path_identity;"
            "\ntry:path_identity('flows/CON.flow',role='artifact');raise AssertionError()"
            "\nexcept ValueError:pass"
        )
        _run([str(python), "-c", rejected_identity], cwd=workspace, environment=environment)
        _run(
            [
                str(python),
                "-c",
                "from flow.contracts import validate_contract_registry;"
                "validate_contract_registry()",
            ],
            cwd=workspace,
            environment=environment,
        )

        installed_version = version.decode("utf-8").strip().removeprefix("flow ")
        if registry["flow_version"] != installed_version:
            raise HarnessFailure("version metadata does not match the registry")
        _progress("complete")
    return wheel.name, wheel_sha256


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wheel", nargs="?", help="Exact local wheel to validate")
    args = parser.parse_args(argv)
    with tempfile.TemporaryDirectory(prefix="flow-private-beta-build-") as temporary:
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
    print(f"Private-beta clean-wheel contract passed: {name} sha256={digest}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except HarnessFailure as exc:
        print(f"Private-beta clean-wheel contract failed: {exc}", file=sys.stderr)
        sys.exit(1)
