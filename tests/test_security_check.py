from __future__ import annotations

import argparse
import io
import json
import subprocess
from collections.abc import Iterator
from typing import Any

import pytest
from scripts import security_check

EVIDENCE = security_check.EnvironmentEvidence(
    required_roots=("pip-audit", "requests"),
    installed_versions={"pip-audit": "2.9.0", "requests": "2.32.5"},
    local_project_version="2.2.0rc1",
)


def _audit_payload(vulnerabilities: list[dict[str, str]] | None = None) -> str:
    return json.dumps(
        {
            "dependencies": [
                {"name": "flow-lang", "skip_reason": "distribution marked as editable"},
                {"name": "pip-audit", "version": "2.9.0", "vulns": []},
                {
                    "name": "requests",
                    "version": "2.32.5",
                    "vulns": vulnerabilities or [],
                },
            ],
            "fixes": [],
        }
    )


def _mock_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(security_check.importlib.util, "find_spec", lambda _name: object())
    monkeypatch.setattr(security_check, "_validate_environment", lambda: EVIDENCE)


def _mock_children(
    monkeypatch: pytest.MonkeyPatch, audit: security_check.ChildResult
) -> list[list[str]]:
    results: Iterator[security_check.ChildResult] = iter([security_check.ChildResult(0, ""), audit])
    commands: list[list[str]] = []

    def run_child(
        command: list[str], *, timeout_seconds: float, child_env: dict[str, str]
    ) -> security_check.ChildResult:
        assert timeout_seconds > 0
        assert child_env["PIP_NO_INPUT"] == "1"
        commands.append(command)
        return next(results)

    monkeypatch.setattr(security_check, "_run_child", run_child)
    return commands


def test_missing_pip_audit_fails_closed(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(security_check.importlib.util, "find_spec", lambda _name: None)

    assert security_check.run_pip_audit() == 1

    assert json.loads(capsys.readouterr().err) == {"category": "pip-audit-required"}


def test_success_audits_local_installed_environment_without_resolution(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _mock_environment(monkeypatch)
    commands = _mock_children(monkeypatch, security_check.ChildResult(0, _audit_payload()))

    assert security_check.run_pip_audit(timeout_seconds=30) == 0

    assert commands[0][1:] == ["-m", "pip", "check"]
    audit_command = commands[1]
    assert "--local" in audit_command
    assert "--skip-editable" in audit_command
    assert "--requirement" not in audit_command
    assert "--disable-pip" not in audit_command
    payload = json.loads(capsys.readouterr().out)
    assert payload["category"] == "pip-audit-passed"
    assert payload["audited"] == [
        {"name": "pip-audit", "version": "2.9.0"},
        {"name": "requests", "version": "2.32.5"},
    ]
    assert payload["excluded_editable"] == {
        "name": "flow-lang",
        "version": "2.2.0rc1",
    }
    assert payload["timeout_seconds"] == 30


def test_vulnerability_fails_with_bounded_public_identity(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _mock_environment(monkeypatch)
    private_description = "C:/Samples/Demo/private/task/" + ("secret" * 100)
    issue = {"id": "PYSEC-2026-1", "description": private_description}
    _mock_children(monkeypatch, security_check.ChildResult(1, _audit_payload([issue])))

    assert security_check.run_pip_audit() == 1

    captured = capsys.readouterr()
    payload = json.loads(captured.err)
    assert payload == {
        "advisory": "PYSEC-2026-1",
        "category": "pip-audit-vulnerability",
        "name": "requests",
        "version": "2.32.5",
    }
    assert private_description not in captured.err


def test_malformed_output_fails_without_echoing_private_child_text(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _mock_environment(monkeypatch)
    private_marker = "PRIVATE_PATH=C:/Samples/Demo/secret"
    _mock_children(monkeypatch, security_check.ChildResult(2, private_marker))

    assert security_check.run_pip_audit() == 1

    captured = capsys.readouterr()
    assert json.loads(captured.err) == {"category": "pip-audit-output-invalid"}
    assert private_marker not in captured.out
    assert private_marker not in captured.err


def test_incomplete_output_fails_closed(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _mock_environment(monkeypatch)
    _mock_children(
        monkeypatch,
        security_check.ChildResult(0, json.dumps({"dependencies": [], "fixes": []})),
    )

    assert security_check.run_pip_audit() == 1

    assert json.loads(capsys.readouterr().err) == {"category": "pip-audit-output-incomplete"}


def test_unknown_return_code_fails_closed(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _mock_environment(monkeypatch)
    _mock_children(monkeypatch, security_check.ChildResult(7, _audit_payload()))

    assert security_check.run_pip_audit() == 1

    assert json.loads(capsys.readouterr().err) == {
        "category": "pip-audit-return-code",
        "code": 7,
    }


def test_failed_pip_check_fails_without_running_audit(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _mock_environment(monkeypatch)
    monkeypatch.setattr(
        security_check,
        "_run_child",
        lambda *args, **kwargs: security_check.ChildResult(1, "PRIVATE dependency conflict"),
    )

    assert security_check.run_pip_audit() == 1

    assert json.loads(capsys.readouterr().err) == {
        "category": "pip-audit-environment-invalid",
        "code": 1,
    }


class _FakeDistribution:
    def __init__(self, name: str, version: str, *, editable: bool = False) -> None:
        self.metadata = {"Name": name}
        self.version = version
        self._editable = editable

    def read_text(self, filename: str) -> str | None:
        assert filename == "direct_url.json"
        if not self._editable:
            return None
        return json.dumps({"dir_info": {"editable": True}})


def test_missing_declared_root_is_rejected_before_child_start(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(
        security_check,
        "_load_required_roots",
        lambda: (("pip-audit", "requests"), "2.2.0rc1"),
    )
    monkeypatch.setattr(
        security_check.metadata,
        "distributions",
        lambda: [
            _FakeDistribution("flow-lang", "2.2.0rc1", editable=True),
            _FakeDistribution("pip-audit", "2.9.0"),
        ],
    )

    with pytest.raises(security_check.GateFailure) as raised:
        security_check._validate_environment()

    assert raised.value.category == "pip-audit-environment-incomplete"
    assert raised.value.details["missing"] == "requests"

    monkeypatch.setattr(security_check.importlib.util, "find_spec", lambda _name: object())
    assert security_check.run_pip_audit() == 1
    assert json.loads(capsys.readouterr().err) == {
        "category": "pip-audit-environment-incomplete",
        "missing": "requests",
    }


def test_editable_local_project_duplicate_metadata_is_excluded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        security_check,
        "_load_required_roots",
        lambda: (("pip-audit", "requests"), "2.2.0rc1"),
    )
    monkeypatch.setattr(
        security_check.metadata,
        "distributions",
        lambda: [
            _FakeDistribution("flow-lang", "2.2.0rc1", editable=True),
            _FakeDistribution("flow-lang", "2.2.0rc1"),
            _FakeDistribution("pip-audit", "2.9.0"),
            _FakeDistribution("requests", "2.32.5"),
        ],
    )

    evidence = security_check._validate_environment()

    assert evidence.local_project_version == "2.2.0rc1"
    assert evidence.installed_versions == {"pip-audit": "2.9.0", "requests": "2.32.5"}


def test_timeout_terminates_and_reaps_child(monkeypatch: pytest.MonkeyPatch) -> None:
    class FakeProcess:
        returncode = 1

        def __init__(self) -> None:
            self.stdout = io.StringIO()
            self.stderr = io.StringIO()
            self.terminated = False
            self.reaped = False

        def communicate(self, *, timeout: float) -> tuple[str, str]:
            raise subprocess.TimeoutExpired("pip-audit", timeout)

        def terminate(self) -> None:
            self.terminated = True

        def wait(self, *, timeout: float) -> int:
            assert timeout == security_check.CHILD_STOP_GRACE_SECONDS
            self.reaped = True
            return self.returncode

        def kill(self) -> None:
            raise AssertionError("terminate was sufficient")

    process = FakeProcess()
    monkeypatch.setattr(security_check.subprocess, "Popen", lambda *args, **kwargs: process)

    with pytest.raises(security_check.GateFailure) as raised:
        security_check._run_child(["python", "-m", "pip_audit"], timeout_seconds=1, child_env={})

    assert raised.value.category == "pip-audit-timeout"
    assert process.terminated is True
    assert process.reaped is True
    assert process.stdout.closed is True
    assert process.stderr.closed is True


def test_timeout_returns_bounded_category(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _mock_environment(monkeypatch)

    def timeout(*args: Any, **kwargs: Any) -> None:
        raise security_check.GateFailure("pip-audit-timeout")

    monkeypatch.setattr(security_check, "_run_child", timeout)

    assert security_check.run_pip_audit() == 1
    assert json.loads(capsys.readouterr().err) == {"category": "pip-audit-timeout"}


def test_child_start_failure_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail_start(*args: Any, **kwargs: Any) -> None:
        raise OSError("PRIVATE start detail")

    monkeypatch.setattr(security_check.subprocess, "Popen", fail_start)

    with pytest.raises(security_check.GateFailure) as raised:
        security_check._run_child(["python"], timeout_seconds=1, child_env={})

    assert raised.value.category == "pip-audit-start-failed"


@pytest.mark.parametrize("value", ["0", "-1", "901", "unlimited"])
def test_timeout_override_rejects_unbounded_values(value: str) -> None:
    with pytest.raises(argparse.ArgumentTypeError):
        security_check._parse_timeout(value)
