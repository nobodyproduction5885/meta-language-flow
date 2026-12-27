from __future__ import annotations

import logging

import pytest

from flow.telemetry import FlowTelemetry, get_global_telemetry, instrument_operation


def test_telemetry_instrument_operation_records() -> None:
    telemetry = get_global_telemetry()
    baseline = telemetry.snapshot()["counters"].get(
        "operations_total|operation=test.operation", 0.0
    )

    with instrument_operation("test.operation"):
        pass

    snapshot = telemetry.snapshot()
    assert snapshot["counters"].get(
        "operations_total|operation=test.operation", 0.0
    ) >= baseline + 1.0


def test_telemetry_span_records_errors() -> None:
    telemetry = FlowTelemetry()
    marker = "telemetry-secret-marker-c501"

    try:
        with telemetry.span("span.test"):
            raise ValueError(marker)
    except ValueError:
        pass

    span = telemetry.snapshot()["spans"][-1]
    assert span["status"] == "error"
    assert span["error"] == "ValueError"
    assert marker not in str(span)


def test_exporter_failure_logging_redacts_repr_and_exception_text(
    caplog: pytest.LogCaptureFixture,
) -> None:
    marker = "exporter-secret-marker-71cc"

    class FailingExporter:
        def __repr__(self) -> str:
            return marker

        def export_metrics(self, _metrics: dict[str, object]) -> str | None:
            raise RuntimeError(marker)

        def export_spans(self, _spans: list[object]) -> None:
            return None

    telemetry = FlowTelemetry()
    with caplog.at_level(logging.DEBUG, logger="flow.telemetry"):
        telemetry.register_exporter(FailingExporter())
        telemetry.snapshot()

    assert marker not in caplog.text
    assert "exception_type=RuntimeError" in caplog.text
