from __future__ import annotations

import json
import logging
import urllib.error
import urllib.request

import pytest

from flow.observability import ObservabilityHandler, ObservabilityServer
from flow.telemetry import get_global_telemetry


def _metric_key(name: str, **labels: str) -> str:
    if not labels:
        return name
    serialized = ",".join(f"{key}={value}" for key, value in sorted(labels.items()))
    return f"{name}|{serialized}"


def test_observability_endpoints() -> None:
    telemetry = get_global_telemetry()
    baseline = telemetry.snapshot()
    baseline_spans = sum(1 for span in baseline["spans"] if span["name"] == "observability.http")
    server = ObservabilityServer(host="127.0.0.1", port=0)
    server.start()
    host, port = server.address()
    try:
        with urllib.request.urlopen(f"http://{host}:{port}/healthz", timeout=2) as response:
            payload = json.loads(response.read().decode("utf-8"))
            assert payload["status"] in {"ok", "warn"}
            assert "checks" in payload
            assert all("status" in check for check in payload["checks"].values())

        telemetry.increment("operations_total", operation="test")
        with urllib.request.urlopen(f"http://{host}:{port}/metrics", timeout=2) as response:
            metrics = response.read().decode("utf-8")
            assert "flow_uptime_seconds" in metrics
    finally:
        server.stop()

    snapshot = telemetry.snapshot()
    health_key = _metric_key(
        "observability_requests_total", method="GET", path="/healthz", status="200"
    )
    metrics_key = _metric_key(
        "observability_requests_total", method="GET", path="/metrics", status="200"
    )
    baseline_counters = baseline["counters"]
    snapshot_counters = snapshot["counters"]
    assert snapshot_counters.get(health_key, 0.0) >= baseline_counters.get(health_key, 0.0) + 1
    assert snapshot_counters.get(metrics_key, 0.0) >= baseline_counters.get(metrics_key, 0.0) + 1

    latency_key = _metric_key(
        "observability_request_seconds", method="GET", path="/healthz", status="200"
    )
    latency = snapshot["histograms"].get(latency_key, {})
    assert latency.get("count", 0.0) >= 1

    spans = [span for span in snapshot["spans"] if span["name"] == "observability.http"]
    assert len(spans) >= baseline_spans + 2


def test_observability_not_found_records_metrics() -> None:
    telemetry = get_global_telemetry()
    baseline = telemetry.snapshot()
    server = ObservabilityServer(host="127.0.0.1", port=0)
    server.start()
    host, port = server.address()
    url = f"http://{host}:{port}/unknown"
    try:
        urllib.request.urlopen(url, timeout=2)
    except urllib.error.HTTPError as error:
        payload = json.loads(error.read().decode("utf-8"))
        assert payload["error"] == "not found"
        assert payload["path"] == "/unknown"
    else:  # pragma: no cover - defensive guard
        pytest.fail("Expected HTTPError for unknown path")
    finally:
        server.stop()

    snapshot = telemetry.snapshot()
    counter_key = _metric_key(
        "observability_requests_total", method="GET", path="/unknown", status="404"
    )
    baseline_count = baseline["counters"].get(counter_key, 0.0)
    assert snapshot["counters"].get(counter_key, 0.0) >= baseline_count + 1

    latency_key = _metric_key(
        "observability_request_seconds", method="GET", path="/unknown", status="404"
    )
    latency = snapshot["histograms"].get(latency_key, {})
    assert latency.get("count", 0.0) >= 1


def test_observability_server_idempotent_start_stop() -> None:
    server = ObservabilityServer(host="127.0.0.1", port=0)
    server.stop()
    server.start()
    address = server.address()
    server.start()
    assert server.address() == address
    server.stop()
    server.stop()


def test_observability_server_records_events() -> None:
    telemetry = get_global_telemetry()
    baseline = telemetry.snapshot()
    baseline_started = sum(
        1 for event in baseline["events"] if event["name"] == "observability_server_started"
    )
    baseline_stopped = sum(
        1 for event in baseline["events"] if event["name"] == "observability_server_stopped"
    )

    server = ObservabilityServer(host="127.0.0.1", port=0)
    server.start()
    host, port = server.address()
    server.stop()

    snapshot = telemetry.snapshot()
    started_events = [
        event
        for event in snapshot["events"]
        if event["name"] == "observability_server_started"
    ]
    stopped_events = [
        event
        for event in snapshot["events"]
        if event["name"] == "observability_server_stopped"
    ]

    assert len(started_events) >= baseline_started + 1
    assert len(stopped_events) >= baseline_stopped + 1

    matching_start = [
        event
        for event in started_events
        if event["payload"].get("host") == host
        and int(event["payload"].get("port", 0)) == port
    ]
    matching_stop = [
        event
        for event in stopped_events
        if event["payload"].get("host") == host
        and int(event["payload"].get("port", 0)) == port
    ]
    assert matching_start
    assert matching_stop


def test_observability_log_message(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO)
    ObservabilityHandler.log_message(ObservabilityHandler, "demo %s", "request")
    assert any("Observability request" in record.message for record in caplog.records)
