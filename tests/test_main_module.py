from __future__ import annotations

import runpy

import pytest

import flow
import flow.cli as flow_cli
from flow.telemetry import FlowTelemetry as TelemetryClass


def test_flow_package_exports() -> None:
    assert flow.__version__ == "2.2.0rc2"
    assert callable(flow.get_global_telemetry)
    assert callable(flow.get_health_registry)
    assert flow.FlowTelemetry is TelemetryClass
    assert flow.ObservabilityServer is not None


def test_flow_main_module_exec(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def _fake_main(argv: list[str] | None = None) -> None:
        print("flow main invoked")

    monkeypatch.setattr(flow_cli, "main", _fake_main)
    runpy.run_module("flow.__main__", run_name="__main__")
    captured = capsys.readouterr()
    assert "flow main invoked" in captured.out
