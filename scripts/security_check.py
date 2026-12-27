#!/usr/bin/env python3
"""Audit the exact prepared Flow development environment with a total deadline."""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import tomllib
from dataclasses import dataclass
from importlib import metadata
from pathlib import Path
from typing import Any, NoReturn, TextIO

PROJECT_ROOT = Path(__file__).resolve().parents[1]
PYPROJECT = PROJECT_ROOT / "pyproject.toml"
DEFAULT_TIMEOUT_SECONDS = 180
MIN_TIMEOUT_SECONDS = 1
MAX_TIMEOUT_SECONDS = 900
CHILD_STOP_GRACE_SECONDS = 5
AUDIT_SOCKET_TIMEOUT_SECONDS = 15
MAX_DEPENDENCIES = 512
MAX_VULNERABILITIES = 256
PUBLIC_TOKEN_LIMIT = 96
REQUIRED_GROUPS = ("all", "dev")
LOCAL_PROJECT_NAME = "flow-lang"


@dataclass(frozen=True)
class ChildResult:
    returncode: int
    stdout: str


@dataclass(frozen=True)
class EnvironmentEvidence:
    required_roots: tuple[str, ...]
    installed_versions: dict[str, str]
    local_project_version: str


class GateFailure(Exception):
    """A bounded public security-gate failure."""

    def __init__(self, category: str, **details: int | str) -> None:
        super().__init__(category)
        self.category = category
        self.details = details


def _canonical_name(value: str) -> str:
    return re.sub(r"[-_.]+", "-", value).lower()


def _public_token(value: object) -> str:
    bounded = str(value)[:PUBLIC_TOKEN_LIMIT]
    return re.sub(r"[^A-Za-z0-9._+!:-]", "?", bounded)


def _emit(payload: dict[str, Any], *, stream: TextIO | None = None) -> None:
    target = sys.stdout if stream is None else stream
    print(json.dumps(payload, sort_keys=True, separators=(",", ":")), file=target)


def _fail(category: str, **details: int | str) -> NoReturn:
    raise GateFailure(category, **details)


def _parse_timeout(value: str) -> int:
    try:
        timeout = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("timeout-seconds-must-be-an-integer") from error
    if not MIN_TIMEOUT_SECONDS <= timeout <= MAX_TIMEOUT_SECONDS:
        raise argparse.ArgumentTypeError(
            f"timeout-seconds-must-be-between-{MIN_TIMEOUT_SECONDS}-and-{MAX_TIMEOUT_SECONDS}"
        )
    return timeout


def _load_required_roots() -> tuple[tuple[str, ...], str]:
    try:
        project = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))["project"]
        optional = project["optional-dependencies"]
        local_version = str(project["version"])
        raw_requirements = [
            requirement for group in REQUIRED_GROUPS for requirement in optional[group]
        ]
    except (KeyError, OSError, TypeError, tomllib.TOMLDecodeError):
        _fail("pip-audit-environment-metadata-invalid")

    roots: set[str] = set()
    for requirement in raw_requirements:
        match = re.match(r"[A-Za-z0-9][A-Za-z0-9._-]*", str(requirement))
        if match is None:
            _fail("pip-audit-environment-metadata-invalid")
        roots.add(_canonical_name(match.group(0)))
    if not roots or not local_version:
        _fail("pip-audit-environment-metadata-invalid")
    return tuple(sorted(roots)), local_version


def _is_editable(distribution: metadata.Distribution) -> bool:
    direct_url = distribution.read_text("direct_url.json")
    if direct_url is None:
        return False
    try:
        payload = json.loads(direct_url)
    except json.JSONDecodeError:
        _fail("pip-audit-environment-metadata-invalid")
    if not isinstance(payload, dict):
        _fail("pip-audit-environment-metadata-invalid")
    directory_info = payload.get("dir_info", {})
    if not isinstance(directory_info, dict):
        _fail("pip-audit-environment-metadata-invalid")
    return directory_info.get("editable") is True


def _validate_environment() -> EnvironmentEvidence:
    required_roots, declared_version = _load_required_roots()
    installed_versions: dict[str, str] = {}
    editable_versions: dict[str, str] = {}

    try:
        distributions = list(metadata.distributions())
    except Exception:  # pragma: no cover - importlib implementations vary
        _fail("pip-audit-environment-metadata-unavailable")

    for distribution in distributions:
        name = distribution.metadata.get("Name")
        version = distribution.version
        if not name or not version:
            _fail("pip-audit-environment-metadata-invalid")
        canonical = _canonical_name(name)
        target = editable_versions if _is_editable(distribution) else installed_versions
        if canonical in target and target[canonical] != version:
            _fail("pip-audit-environment-metadata-invalid")
        target[canonical] = version

    local_version = editable_versions.get(LOCAL_PROJECT_NAME)
    if local_version != declared_version:
        _fail("pip-audit-local-project-required")
    if set(editable_versions) != {LOCAL_PROJECT_NAME}:
        _fail("pip-audit-unexpected-editable", count=len(editable_versions) - 1)
    local_metadata_version = installed_versions.pop(LOCAL_PROJECT_NAME, None)
    if local_metadata_version is not None and local_metadata_version != local_version:
        _fail("pip-audit-environment-metadata-invalid")

    missing_roots = sorted(set(required_roots) - set(installed_versions))
    if missing_roots:
        _fail(
            "pip-audit-environment-incomplete",
            missing=",".join(_public_token(name) for name in missing_roots),
        )
    if len(installed_versions) > MAX_DEPENDENCIES:
        _fail("pip-audit-environment-too-large", count=len(installed_versions))

    return EnvironmentEvidence(required_roots, installed_versions, local_version)


def _close_stream(stream: TextIO | None) -> None:
    if stream is not None:
        stream.close()


def _terminate_and_reap(process: subprocess.Popen[str]) -> None:
    try:
        process.terminate()
    except OSError:
        pass
    try:
        process.wait(timeout=CHILD_STOP_GRACE_SECONDS)
    except subprocess.TimeoutExpired:
        try:
            process.kill()
        except OSError:
            pass
        try:
            process.wait(timeout=CHILD_STOP_GRACE_SECONDS)
        except subprocess.TimeoutExpired:
            _fail("pip-audit-child-reap-failed")
    finally:
        _close_stream(process.stdout)
        _close_stream(process.stderr)


def _run_child(
    command: list[str], *, timeout_seconds: float, child_env: dict[str, str]
) -> ChildResult:
    if timeout_seconds <= 0:
        _fail("pip-audit-timeout")
    try:
        process = subprocess.Popen(  # noqa: S603 - fixed interpreter and arguments
            command,
            cwd=PROJECT_ROOT,
            env=child_env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
    except OSError:
        _fail("pip-audit-start-failed")
    try:
        stdout, _stderr = process.communicate(timeout=timeout_seconds)
    except subprocess.TimeoutExpired:
        _terminate_and_reap(process)
        _fail("pip-audit-timeout")
    return ChildResult(process.returncode, stdout)


def _remaining_seconds(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        _fail("pip-audit-timeout")
    return remaining


def _child_environment() -> dict[str, str]:
    child_env = os.environ.copy()
    child_env.update(
        {
            "PIPAPI_PYTHON_LOCATION": sys.executable,
            "PIP_DISABLE_PIP_VERSION_CHECK": "1",
            "PIP_NO_INPUT": "1",
            "PIP_PROGRESS_BAR": "off",
            "PYTHONUTF8": "1",
        }
    )
    return child_env


def _parse_audit_payload(  # noqa: PLR0912
    stdout: str, evidence: EnvironmentEvidence
) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    try:
        payload = json.loads(stdout)
    except (json.JSONDecodeError, TypeError):
        _fail("pip-audit-output-invalid")
    if not isinstance(payload, dict):
        _fail("pip-audit-output-invalid")
    dependencies = payload.get("dependencies")
    fixes = payload.get("fixes")
    if not isinstance(dependencies, list) or not isinstance(fixes, list):
        _fail("pip-audit-output-incomplete")
    if len(dependencies) > MAX_DEPENDENCIES + 1:
        _fail("pip-audit-output-too-large", count=len(dependencies))

    audited: dict[str, str] = {}
    vulnerabilities: list[dict[str, str]] = []
    saw_local_project = False
    for dependency in dependencies:
        if not isinstance(dependency, dict) or not isinstance(dependency.get("name"), str):
            _fail("pip-audit-output-invalid")
        name = _canonical_name(dependency["name"])
        if "skip_reason" in dependency:
            if name != LOCAL_PROJECT_NAME or saw_local_project:
                _fail("pip-audit-output-incomplete")
            saw_local_project = True
            continue
        version = dependency.get("version")
        issues = dependency.get("vulns")
        if not isinstance(version, str) or not isinstance(issues, list):
            _fail("pip-audit-output-incomplete")
        if name in audited or evidence.installed_versions.get(name) != version:
            _fail("pip-audit-environment-mismatch")
        audited[name] = version
        for issue in issues:
            if not isinstance(issue, dict) or not isinstance(issue.get("id"), str):
                _fail("pip-audit-output-invalid")
            vulnerabilities.append(
                {
                    "advisory": _public_token(issue["id"]),
                    "name": _public_token(name),
                    "version": _public_token(version),
                }
            )
            if len(vulnerabilities) > MAX_VULNERABILITIES:
                _fail("pip-audit-output-too-large", count=len(vulnerabilities))

    if not saw_local_project or audited != evidence.installed_versions:
        _fail("pip-audit-output-incomplete")
    version_manifest = [
        {"name": _public_token(name), "version": _public_token(version)}
        for name, version in sorted(audited.items())
    ]
    return version_manifest, vulnerabilities


def run_pip_audit(timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS) -> int:
    if not MIN_TIMEOUT_SECONDS <= timeout_seconds <= MAX_TIMEOUT_SECONDS:
        _emit({"category": "pip-audit-timeout-invalid"}, stream=sys.stderr)
        return 1
    try:
        if importlib.util.find_spec("pip_audit") is None:
            _fail("pip-audit-required")
        evidence = _validate_environment()
        deadline = time.monotonic() + timeout_seconds
        child_env = _child_environment()

        pip_check = _run_child(
            [sys.executable, "-m", "pip", "check"],
            timeout_seconds=_remaining_seconds(deadline),
            child_env=child_env,
        )
        if pip_check.returncode != 0:
            _fail("pip-audit-environment-invalid", code=pip_check.returncode)

        with tempfile.TemporaryDirectory(prefix="flow-security-audit-") as cache_root:
            audit = _run_child(
                [
                    sys.executable,
                    "-m",
                    "pip_audit",
                    "--local",
                    "--skip-editable",
                    "--progress-spinner=off",
                    "--format=json",
                    "--desc=off",
                    "--aliases=off",
                    "--cache-dir",
                    str(Path(cache_root) / "http-cache"),
                    "--timeout",
                    str(AUDIT_SOCKET_TIMEOUT_SECONDS),
                ],
                timeout_seconds=_remaining_seconds(deadline),
                child_env=child_env,
            )
        versions, vulnerabilities = _parse_audit_payload(audit.stdout, evidence)
        if audit.returncode == 1 and vulnerabilities:
            for vulnerability in vulnerabilities:
                _emit({"category": "pip-audit-vulnerability", **vulnerability}, stream=sys.stderr)
            return 1
        if audit.returncode != 0:
            _fail("pip-audit-return-code", code=audit.returncode)
        if vulnerabilities:
            _fail("pip-audit-result-inconsistent", count=len(vulnerabilities))

        _emit(
            {
                "audited": versions,
                "category": "pip-audit-passed",
                "excluded_editable": {
                    "name": LOCAL_PROJECT_NAME,
                    "version": _public_token(evidence.local_project_version),
                },
                "required_roots": list(evidence.required_roots),
                "timeout_seconds": timeout_seconds,
            }
        )
        return 0
    except GateFailure as failure:
        payload: dict[str, Any] = {"category": failure.category}
        payload.update(
            {
                key: value if isinstance(value, int) else _public_token(value)
                for key, value in failure.details.items()
            }
        )
        _emit(payload, stream=sys.stderr)
        return 1
    except Exception:
        # Never expose private environment or resolver details from an unexpected failure.
        _emit({"category": "pip-audit-environment-unavailable"}, stream=sys.stderr)
        return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--timeout-seconds",
        type=_parse_timeout,
        default=DEFAULT_TIMEOUT_SECONDS,
        help=f"total security-stage deadline ({MIN_TIMEOUT_SECONDS}-{MAX_TIMEOUT_SECONDS})",
    )
    args = parser.parse_args(argv)
    # agent-safe-task: the audit is read-only and has a strict total deadline.
    return run_pip_audit(args.timeout_seconds)


if __name__ == "__main__":
    raise SystemExit(main())
