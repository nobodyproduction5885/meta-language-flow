"""Telemetry utilities for Flow runtime and CLI."""

from __future__ import annotations

import contextlib
import logging
import threading
import time
from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol

logger = logging.getLogger(__name__)


class TelemetryExporter(Protocol):
    """Exporter protocol for pluggable telemetry sinks."""

    def export_metrics(self, metrics: dict[str, Any]) -> str | None:
        """Return an optional string representation of metrics."""

    def export_spans(self, spans: list[TelemetrySpanRecord]) -> None:
        """Consume span records."""


@dataclass
class TelemetrySpanRecord:
    """Immutable representation of a tracing span."""

    name: str
    start_time: float
    end_time: float
    attributes: dict[str, Any] = field(default_factory=dict)
    status: str = "ok"
    error: str | None = None

    @property
    def duration(self) -> float:
        return self.end_time - self.start_time


class TelemetrySpan(contextlib.AbstractContextManager):
    """Context manager span used for tracing runtime operations."""

    def __init__(
        self,
        telemetry: FlowTelemetry,
        name: str,
        attributes: dict[str, Any] | None = None,
    ) -> None:
        self._telemetry = telemetry
        self._name = name
        self._attributes = attributes or {}
        self._start_time = time.perf_counter()
        self._status = "ok"
        self._error: str | None = None

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        _exc_tb: Any,
    ) -> Literal[False]:
        if exc is not None:
            self._status = "error"
            # Exception text may contain credentials, SQL parameters, or file
            # contents. Platform telemetry retains only the safe type label.
            self._error = type(exc).__name__
        end_time = time.perf_counter()
        record = TelemetrySpanRecord(
            name=self._name,
            start_time=self._start_time,
            end_time=end_time,
            attributes=self._attributes,
            status=self._status,
            error=self._error,
        )
        self._telemetry._record_span(record)
        return False


class FlowTelemetry:
    """Thread-safe telemetry collector providing counters, gauges, and spans."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._counters: dict[str, float] = defaultdict(float)
        self._gauges: dict[str, float] = defaultdict(float)
        self._histograms: dict[str, dict[str, float]] = defaultdict(
            lambda: {"count": 0.0, "sum": 0.0, "min": float("inf"), "max": float("-inf")}
        )
        self._events: list[dict[str, Any]] = []
        self._spans: list[TelemetrySpanRecord] = []
        self._exporters: list[TelemetryExporter] = []
        self._start_time = time.time()

    # ------------------------------------------------------------------
    # Registration
    # ------------------------------------------------------------------
    def register_exporter(self, exporter: TelemetryExporter) -> None:
        """Register an exporter that receives snapshots."""

        with self._lock:
            self._exporters.append(exporter)
            logger.debug("Registered telemetry exporter %s", type(exporter).__name__)

    # ------------------------------------------------------------------
    # Counter helpers
    # ------------------------------------------------------------------
    def increment(self, name: str, value: float = 1.0, **labels: Any) -> None:
        with self._lock:
            key = self._build_key(name, labels)
            self._counters[key] += value
            logger.debug("Counter %s incremented by %s", key, value)

    def gauge(self, name: str, value: float, **labels: Any) -> None:
        with self._lock:
            key = self._build_key(name, labels)
            self._gauges[key] = value
            logger.debug("Gauge %s set to %s", key, value)

    def observe(self, name: str, value: float, **labels: Any) -> None:
        with self._lock:
            key = self._build_key(name, labels)
            bucket = self._histograms[key]
            bucket["count"] += 1.0
            bucket["sum"] += value
            bucket["min"] = min(bucket["min"], value)
            bucket["max"] = max(bucket["max"], value)
            logger.debug("Histogram %s observed value %s", key, value)

    def record_event(self, name: str, payload: dict[str, Any]) -> None:
        entry = {
            "name": name,
            "payload": payload,
            "timestamp": time.time(),
        }
        with self._lock:
            self._events.append(entry)
            logger.debug("Event %s recorded", name)

    # ------------------------------------------------------------------
    # Spans
    # ------------------------------------------------------------------
    def span(self, name: str, **attributes: Any) -> TelemetrySpan:
        return TelemetrySpan(self, name, attributes)

    def _record_span(self, record: TelemetrySpanRecord) -> None:
        with self._lock:
            self._spans.append(record)
            logger.debug("Span %s recorded", record.name)

    # ------------------------------------------------------------------
    # Snapshots
    # ------------------------------------------------------------------
    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            counters = dict(self._counters)
            gauges = dict(self._gauges)
            histograms = {
                key: {
                    "count": bucket["count"],
                    "sum": bucket["sum"],
                    "min": bucket["min"] if bucket["count"] else 0.0,
                    "max": bucket["max"] if bucket["count"] else 0.0,
                }
                for key, bucket in self._histograms.items()
            }
            events = [dict(entry) for entry in self._events]
            spans = list(self._spans)
        snapshot = {
            "uptime_seconds": time.time() - self._start_time,
            "counters": counters,
            "gauges": gauges,
            "histograms": histograms,
            "events": events,
            "spans": [record.__dict__ | {"duration": record.duration} for record in spans],
        }
        logger.debug("Telemetry snapshot produced")
        for exporter in self._exporters:
            try:
                metrics_blob = exporter.export_metrics(snapshot)
                if metrics_blob:
                    logger.debug(
                        "Exporter %s produced metrics payload",
                        type(exporter).__name__,
                    )
                exporter.export_spans(spans)
            except Exception as exc:  # pragma: no cover - defensive logging
                logger.error(
                    "Telemetry exporter failure (exception_type=%s)",
                    type(exc).__name__,
                )
        return snapshot

    def spans_snapshot(self, limit: int | None = None) -> list[dict[str, Any]]:
        """Return a list of span dictionaries ordered by completion time."""

        with self._lock:
            spans = list(self._spans)
        if limit is not None:
            spans = spans[-limit:]
        serialized: list[dict[str, Any]] = []
        for record in spans:
            payload = {
                "name": record.name,
                "start_time": record.start_time,
                "end_time": record.end_time,
                "duration": record.duration,
                "attributes": dict(record.attributes),
                "status": record.status,
            }
            if record.error is not None:
                payload["error"] = record.error
            serialized.append(payload)
        return serialized

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    def _build_key(self, name: str, labels: dict[str, Any]) -> str:
        if not labels:
            return name
        serialized = ",".join(f"{key}={value}" for key, value in sorted(labels.items()))
        return f"{name}|{serialized}"


class PrometheusTextExporter:
    """Render metrics in Prometheus exposition format."""

    def export_metrics(self, metrics: dict[str, Any]) -> str:
        lines: list[str] = ["# TYPE flow_uptime_seconds gauge"]
        lines.append(f"flow_uptime_seconds {metrics['uptime_seconds']:.6f}")

        for key, value in metrics["counters"].items():
            metric_name, labels = _split_metric_key(key)
            label_text = _render_labels(labels)
            lines.append(f"flow_counter_{metric_name}{label_text} {value:.6f}")

        for key, value in metrics["gauges"].items():
            metric_name, labels = _split_metric_key(key)
            label_text = _render_labels(labels)
            lines.append(f"flow_gauge_{metric_name}{label_text} {value:.6f}")

        for key, bucket in metrics["histograms"].items():
            metric_name, labels = _split_metric_key(key)
            label_text = _render_labels(labels)
            count = bucket["count"]
            sum_value = bucket["sum"]
            minimum = bucket["min"] if bucket["min"] != float("inf") else 0.0
            maximum = bucket["max"] if bucket["max"] != float("-inf") else 0.0
            lines.append(f"flow_histogram_{metric_name}_count{label_text} {count:.6f}")
            lines.append(f"flow_histogram_{metric_name}_sum{label_text} {sum_value:.6f}")
            lines.append(f"flow_histogram_{metric_name}_min{label_text} {minimum:.6f}")
            lines.append(f"flow_histogram_{metric_name}_max{label_text} {maximum:.6f}")

        return "\n".join(lines) + "\n"

    def export_spans(self, spans: list[TelemetrySpanRecord]) -> None:  # pragma: no cover - no-op
        return None


_global_telemetry: FlowTelemetry | None = None
_global_lock = threading.Lock()


def get_global_telemetry() -> FlowTelemetry:
    telemetry = _global_telemetry
    if telemetry is None:
        with _global_lock:
            telemetry = _global_telemetry
            if telemetry is None:
                telemetry = FlowTelemetry()
                telemetry.register_exporter(PrometheusTextExporter())
                globals()["_global_telemetry"] = telemetry
    return telemetry


@contextlib.contextmanager
def instrument_operation(name: str, **attributes: Any) -> Iterator[None]:
    telemetry = get_global_telemetry()
    telemetry.increment("operations_total", operation=name)
    start_time = time.perf_counter()
    with telemetry.span(name, **attributes):
        yield
    elapsed = time.perf_counter() - start_time
    telemetry.observe("operation_latency_seconds", elapsed, operation=name)


def _split_metric_key(key: str) -> tuple[str, dict[str, str]]:
    if "|" not in key:
        return key, {}
    name, label_blob = key.split("|", 1)
    labels: dict[str, str] = {}
    for part in label_blob.split(","):
        if "=" not in part:
            continue
        label_key, value = part.split("=", 1)
        labels[label_key] = value
    return name, labels


def _render_labels(labels: dict[str, str]) -> str:
    if not labels:
        return ""
    serialized = ",".join(f"{key}=\"{value}\"" for key, value in sorted(labels.items()))
    return f"{{{serialized}}}"


__all__ = [
    "FlowTelemetry",
    "PrometheusTextExporter",
    "TelemetryExporter",
    "TelemetrySpan",
    "TelemetrySpanRecord",
    "get_global_telemetry",
    "instrument_operation",
]
