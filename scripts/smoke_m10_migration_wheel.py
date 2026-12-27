#!/usr/bin/env python3
"""Run DF-013 migration acceptance against one exact caller-supplied wheel."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from collections.abc import Mapping, Sequence
from pathlib import Path

from smoke_dogfood_upgrade import HarnessFailure as WheelPinFailure
from smoke_dogfood_upgrade import WheelEvidence
from smoke_dogfood_upgrade import _pin_wheel as pin_wheel
from smoke_dogfood_upgrade import _validate_wheel as validate_wheel

PROJECT_ROOT = Path(__file__).resolve().parents[1]
REDACTION_MARKER = "m10-migration-private-marker"
BACKUP_SUFFIX = ".migration-backup"


class HarnessFailure(RuntimeError):
    """A bounded harness failure that never retains command output."""

    def __init__(self, stage: str) -> None:
        super().__init__(stage)
        self.stage = stage


def _environment(*, source: bool = False) -> dict[str, str]:
    environment = os.environ.copy()
    environment.pop("FLOW_EXTENSION_PATH", None)
    environment.pop("PYTHONPATH", None)
    environment.pop(REDACTION_MARKER, None)
    environment["PYTHONUTF8"] = "1"
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    environment["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
    environment["PIP_NO_CACHE_DIR"] = "1"
    if source:
        environment["PYTHONPATH"] = str(PROJECT_ROOT / "src")
    return environment


def _run(
    stage: str,
    command: Sequence[str],
    *,
    cwd: Path,
    environment: Mapping[str, str],
    expected: int = 0,
) -> subprocess.CompletedProcess[str]:
    completed = subprocess.run(  # noqa: S603 - fixed local harness commands.
        list(command),
        cwd=cwd,
        env=dict(environment),
        check=False,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        text=True,
    )
    combined = completed.stdout + completed.stderr
    if REDACTION_MARKER in combined or str(cwd.resolve()) in combined:
        raise HarnessFailure(f"{stage}-privacy")
    if completed.returncode != expected:
        raise HarnessFailure(stage)
    return completed


def _venv_python(venv: Path) -> Path:
    return venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _validated_wheel(path: Path, *, label: str) -> WheelEvidence:
    try:
        return validate_wheel(path, stage=f"{label}-wheel")
    except WheelPinFailure as exc:
        raise HarnessFailure(f"{label}-wheel-{exc.detail}") from None


def _install(python: Path, wheel: Path, *, cwd: Path, stage: str) -> None:
    _run(
        stage,
        [
            str(python),
            "-m",
            "pip",
            "install",
            "--no-index",
            "--no-deps",
            str(wheel),
        ],
        cwd=cwd,
        environment=_environment(),
    )


def _flow(
    python: Path,
    *arguments: str,
    cwd: Path,
    stage: str,
    expected: int = 0,
    source: bool = False,
) -> subprocess.CompletedProcess[str]:
    return _run(
        stage,
        [str(python), "-m", "flow", *arguments],
        cwd=cwd,
        environment=_environment(source=source),
        expected=expected,
    )


def _json_output(stage: str, result: subprocess.CompletedProcess[str]) -> dict[str, object]:
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise HarnessFailure(stage) from exc
    if not isinstance(payload, dict):
        raise HarnessFailure(stage)
    return payload


def _project(root: Path, source_name: str, data: bytes) -> Path:
    root.mkdir(parents=True)
    flows = root / "flows"
    flows.mkdir()
    (flows / "main.flow").write_text('print "migration accepted"\n', encoding="utf-8")
    profile_flows = root / "workspace" / "flows"
    profile_flows.mkdir(parents=True)
    (profile_flows / "main.flow").write_text(
        'print "migration accepted"\n', encoding="utf-8"
    )
    (root / source_name).write_bytes(data)
    return root


def _check(
    python: Path,
    root: Path,
    *,
    stage: str,
    source: bool = False,
) -> dict[str, object]:
    return _json_output(
        stage,
        _flow(
            python,
            "project",
            "migrate",
            "--path",
            str(root),
            "--check",
            "--format",
            "json",
            cwd=root.parent,
            stage=stage,
            source=source,
        ),
    )


def _assert_error(
    python: Path,
    root: Path,
    category: str,
    *,
    stage: str,
) -> None:
    result = _flow(
        python,
        "project",
        "migrate",
        "--path",
        str(root),
        "--check",
        "--format",
        "json",
        cwd=root.parent,
        stage=stage,
        expected=1,
    )
    category_visible = f"category={category}" in result.stderr
    optional_guidance_visible = (
        category == "yaml-optional-dependency-required" and "PyYAML" in result.stderr
    )
    if not (category_visible or optional_guidance_visible):
        known = next(
            (
                candidate
                for candidate in (
                    "entry-validation-failed",
                    "malformed-yaml",
                    "migration-not-ready",
                    "yaml-optional-dependency-required",
                )
                if candidate in result.stdout + result.stderr
            ),
            "unknown",
        )
        raise HarnessFailure(f"{stage}-category-{known}")
    if (root / "flow.toml").exists():
        raise HarnessFailure(f"{stage}-effect")


def _installed_identity(python: Path, workspace: Path) -> str:
    program = (
        "import json,sys\n"
        "from pathlib import Path\n"
        "import flow\n"
        "module=Path(flow.__file__).resolve()\n"
        "assert module.is_relative_to(Path(sys.prefix).resolve())\n"
        "print(json.dumps({'version':flow.__version__},sort_keys=True))\n"
    )
    result = _run(
        "installed-identity",
        [str(python), "-c", program],
        cwd=workspace,
        environment=_environment(),
    )
    payload = _json_output("installed-identity-json", result)
    version = payload.get("version")
    if not isinstance(version, str):
        raise HarnessFailure("installed-version")
    return version


def _atomic_failure(python: Path, workspace: Path) -> None:
    program = r"""
from pathlib import Path
import flow.migration as migration
from flow.atomic import AtomicWriteError

root = Path('atomic')
(root / 'flows').mkdir(parents=True)
(root / 'flows' / 'main.flow').write_text('print "safe"\n', encoding='utf-8')
(root / 'flow.json').write_text('{"name":"atomic","entry":"flows/main.flow"}\n', encoding='utf-8')
target = root / 'flow.toml'
report = migration.build_migration_report(root)
target.write_bytes(b'prior canonical bytes\n')

def fail(*args, **kwargs):
    raise AtomicWriteError('replace', exception_type='InjectedFailure')

migration.atomic_write_bytes = fail
try:
    migration.write_migration(report, replace=True)
except migration.MigrationError as error:
    assert error.category == 'manifest-write-failed'
else:
    raise AssertionError('injected failure was not observed')
assert target.read_bytes() == b'prior canonical bytes\n'
assert not (root / ('flow.toml' + migration.MIGRATION_BACKUP_SUFFIX)).exists()
"""
    _run(
        "atomic-failure",
        [str(python), "-c", program],
        cwd=workspace,
        environment=_environment(),
    )


def _validate(  # noqa: PLR0912, PLR0915
    candidate_wheel: Path,
    pyyaml_wheel: Path,
    expected_version: str | None,
) -> dict[str, object]:
    supplied_wheel = _validated_wheel(candidate_wheel, label="candidate")
    supplied_formats_wheel = _validated_wheel(pyyaml_wheel, label="pyyaml")
    temporary_identity = ""
    with tempfile.TemporaryDirectory(prefix="flow-m10-migration-") as raw_temporary:
        temporary = Path(raw_temporary)
        temporary_identity = raw_temporary
        try:
            wheel = pin_wheel(
                supplied_wheel,
                temporary / "supplied-wheels" / "candidate",
                stage="pin-candidate-wheel",
            )
            formats_wheel = pin_wheel(
                supplied_formats_wheel,
                temporary / "supplied-wheels" / "pyyaml",
                stage="pin-pyyaml-wheel",
            )
        except WheelPinFailure as exc:
            raise HarnessFailure(f"pin-wheel-{exc.detail}") from None
        base_venv = temporary / "base-venv"
        formats_venv = temporary / "formats-venv"
        workspace = temporary / "workspace"
        workspace.mkdir()
        environment = _environment()
        for stage, venv in (("base-venv", base_venv), ("formats-venv", formats_venv)):
            _run(
                stage,
                [sys.executable, "-m", "venv", str(venv)],
                cwd=temporary,
                environment=environment,
            )
        base_python = _venv_python(base_venv)
        formats_python = _venv_python(formats_venv)
        _install(base_python, wheel.path, cwd=temporary, stage="install-base-candidate")
        _install(formats_python, wheel.path, cwd=temporary, stage="install-formats-candidate")
        _install(formats_python, formats_wheel.path, cwd=temporary, stage="install-pyyaml")
        version = _installed_identity(base_python, workspace)
        if expected_version is not None and version != expected_version:
            raise HarnessFailure("candidate-version")
        if _installed_identity(formats_python, workspace) != version:
            raise HarnessFailure("installed-version-parity")

        valid_json = {
            "name": "M10 Migration",
            "description": "Installed migration acceptance.",
            "entry": "flows/main.flow",
            "environment": {
                "PUBLIC_ENDPOINT": {
                    "value": "https://public.example",
                    "secret": False,
                    "required": False,
                },
                "API_TOKEN": REDACTION_MARKER,
                "EXPLICIT_TOKEN": {
                    "from_env": "M10_EXPLICIT_TOKEN",
                    "secret": True,
                    "required": False,
                },
            },
            "runtime": {"working_dir": ".", "shell_timeout": 20},
            "profiles": {
                "nested": {
                    "runtime": {"working_dir": "workspace"},
                    "environment": {"MODE": "nested"},
                }
            },
            "default_profile": "nested",
        }
        json_bytes = (json.dumps(valid_json, sort_keys=True) + "\n").encode()
        json_root = _project(workspace / "json", "flow.json", json_bytes)
        report = _check(formats_python, json_root, stage="json-check")
        rendered_report = json.dumps(report, sort_keys=True)
        if report.get("can_write") is not True or REDACTION_MARKER in rendered_report:
            raise HarnessFailure("json-check-contract")
        canonical = report.get("canonical_toml")
        if not isinstance(canonical, str) or not canonical.endswith("\n"):
            raise HarnessFailure("canonical-toml")
        for expected_text in (
            'value = "https://public.example"',
            'from_env = "FLOW_API_TOKEN"',
            'from_env = "M10_EXPLICIT_TOKEN"',
            "[profiles.nested]",
        ):
            if expected_text not in canonical:
                raise HarnessFailure("canonical-fields")
        if (json_root / "flow.toml").exists():
            raise HarnessFailure("check-only-effect")

        source_root = _project(workspace / "source-json", "flow.json", json_bytes)
        source_report = _check(
            Path(sys.executable), source_root, stage="source-json-check", source=True
        )
        if source_report != report:
            raise HarnessFailure("source-wheel-parity")

        write_payload = _json_output(
            "json-write-json",
            _flow(
                formats_python,
                "project",
                "migrate",
                "--path",
                str(json_root),
                "--write",
                "--format",
                "json",
                cwd=workspace,
                stage="json-write",
            ),
        )
        if (json_root / "flow.toml").read_text(encoding="utf-8") != canonical:
            raise HarnessFailure("canonical-write")
        if "result" not in write_payload:
            raise HarnessFailure("write-result")
        _flow(
            formats_python,
            "project",
            "validate",
            "--path",
            str(json_root),
            "--format",
            "json",
            cwd=workspace,
            stage="project-validate",
        )
        _flow(
            formats_python,
            "project",
            "lock",
            "--path",
            str(json_root),
            "--format",
            "json",
            cwd=workspace,
            stage="project-lock",
        )
        _flow(
            formats_python,
            "project",
            "lock",
            "--path",
            str(json_root),
            "--check",
            "--format",
            "json",
            cwd=workspace,
            stage="project-lock-check",
        )

        replacement_root = _project(
            workspace / "replacement",
            "flow.json",
            b'{"name":"replacement","entry":"flows/main.flow"}\n',
        )
        old_bytes = b"prior canonical bytes\n"
        (replacement_root / "flow.toml").write_bytes(old_bytes)
        _flow(
            formats_python,
            "project",
            "migrate",
            "--path",
            str(replacement_root),
            "--write",
            "--format",
            "json",
            cwd=workspace,
            stage="replacement-refusal",
            expected=1,
        )
        if (replacement_root / "flow.toml").read_bytes() != old_bytes:
            raise HarnessFailure("replacement-refusal-preservation")
        _flow(
            formats_python,
            "project",
            "migrate",
            "--path",
            str(replacement_root),
            "--write",
            "--replace",
            "--format",
            "json",
            cwd=workspace,
            stage="authorized-replacement",
        )
        backup = replacement_root / ("flow.toml" + BACKUP_SUFFIX)
        if backup.read_bytes() != old_bytes:
            raise HarnessFailure("deterministic-backup")

        yaml_text = """name: yaml-demo
entry: flows/main.flow
environment:
  PUBLIC_MODE:
    value: development
    secret: false
profiles:
  production:
    runtime:
      shell_timeout: 30
"""
        yaml_root = _project(workspace / "valid-yaml-case", "flow.yaml", yaml_text.encode())
        yaml_report = _check(formats_python, yaml_root, stage="yaml-check")
        if yaml_report.get("can_write") is not True:
            raise HarnessFailure("yaml-check-contract")
        missing_yaml_root = _project(workspace / "missing-yaml", "flow.yml", yaml_text.encode())
        _assert_error(
            base_python,
            missing_yaml_root,
            "yaml-optional-dependency-required",
            stage="missing-pyyaml",
        )

        invalid_cases = (
            ("invalid-utf8", "flow.json", b"\xff", "invalid-source-utf8"),
            ("malformed-json", "flow.json", b"{broken\n", "malformed-json"),
            ("malformed-yaml", "flow.yaml", b"name: [broken\n", "malformed-yaml"),
        )
        for label, filename, data, category in invalid_cases:
            root = _project(workspace / label, filename, data)
            _assert_error(formats_python, root, category, stage=label)

        report_error_cases = (
            (
                "unsupported",
                b'{"name":"x","entry":"flows/main.flow","metadata":{"x":"private"}}\n',
                "unsupported-field",
            ),
            (
                "ambiguous",
                b'{"name":"x","entry":"flows/main.flow","entrypoint":"other.flow"}\n',
                "ambiguous-entry",
            ),
        )
        for label, data, diagnostic_code in report_error_cases:
            root = _project(workspace / label, "flow.json", data)
            result = _flow(
                formats_python,
                "project",
                "migrate",
                "--path",
                str(root),
                "--check",
                "--format",
                "json",
                cwd=workspace,
                stage=label,
                expected=1,
            )
            payload = _json_output(f"{label}-json", result)
            diagnostics = payload.get("diagnostics")
            if payload.get("can_write") is not False or not isinstance(diagnostics, list):
                raise HarnessFailure(f"{label}-report")
            if diagnostic_code not in {
                item.get("code") for item in diagnostics if isinstance(item, dict)
            }:
                raise HarnessFailure(f"{label}-diagnostic")

        _atomic_failure(formats_python, workspace)

        evidence = {
            "atomic_failure_preserved": True,
            "backup_sha256": _sha256(backup),
            "candidate_version": version,
            "candidate_wheel": wheel.filename,
            "candidate_wheel_sha256": wheel.sha256,
            "canonical_toml_sha256": hashlib.sha256(canonical.encode()).hexdigest(),
            "check_only": True,
            "cleanup": True,
            "corpus_cases": 10,
            "format_dependency_wheel_sha256": formats_wheel.sha256,
            "project_lock": True,
            "project_validation": True,
            "replacement_backup": True,
            "secret_redaction": True,
            "source_wheel_parity": True,
            "status": "passed",
            "yaml_optional_dependency": True,
        }
    if Path(temporary_identity).exists():
        raise HarnessFailure("cleanup")
    return evidence


def _parse_arguments(arguments: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wheel", type=Path, help="Exact caller-supplied candidate Flow wheel")
    parser.add_argument("--expected-version", help="Optional exact candidate version assertion")
    parser.add_argument(
        "--pyyaml-wheel",
        type=Path,
        required=True,
        help="Exact caller-supplied PyYAML wheel for the optional YAML path",
    )
    return parser.parse_args(arguments)


def main(arguments: Sequence[str] | None = None) -> int:
    parsed = _parse_arguments(arguments)
    try:
        evidence = _validate(parsed.wheel, parsed.pyyaml_wheel, parsed.expected_version)
    except HarnessFailure as exc:
        print(json.dumps({"stage": exc.stage, "status": "failed"}, sort_keys=True))
        return 1
    print(json.dumps(evidence, sort_keys=True))
    return 0


if __name__ == "__main__":  # pragma: no cover - CLI wrapper
    raise SystemExit(main())
