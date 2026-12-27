"""HTTP observability endpoints for Flow runtime."""

from __future__ import annotations

import json
import logging
import threading
import time
from dataclasses import dataclass, field
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, ClassVar

from .monitoring import aggregate_status, get_health_registry
from .telemetry import (
    FlowTelemetry,
    PrometheusTextExporter,
    get_global_telemetry,
    instrument_operation,
)

logger = logging.getLogger(__name__)


@dataclass
class HealthSnapshot:
    status: str
    uptime_seconds: float
    checks: dict[str, dict[str, Any]] = field(default_factory=dict)

    def to_json(self) -> str:
        payload = {
            "status": self.status,
            "uptime_seconds": self.uptime_seconds,
            "checks": self.checks,
        }
        return json.dumps(payload, sort_keys=True)


class ObservabilityHandler(BaseHTTPRequestHandler):
    """Minimal handler exposing /healthz and /metrics."""

    telemetry: ClassVar[FlowTelemetry] = get_global_telemetry()
    server_start: ClassVar[float] = time.time()

    # Silence noisy default logging
    def log_message(self, format: str, *args: Any) -> None:
        logger.info("Observability request: " + format, *args)

    def _write_response(
        self, status: HTTPStatus, body: bytes, content_type: str
    ) -> None:  # pragma: no cover - executes in server thread
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _health(self) -> tuple[HTTPStatus, bytes, str]:  # pragma: no cover - server thread
        uptime = time.time() - self.server_start
        registry = get_health_registry()
        results = registry.run_checks()
        status = aggregate_status(results.values())
        snapshot = HealthSnapshot(
            status=status,
            uptime_seconds=uptime,
            checks={
                name: {
                    "status": result.status,
                    "detail": result.detail,
                    "duration_seconds": result.duration_seconds,
                }
                for name, result in sorted(results.items())
            },
        )
        payload = snapshot.to_json().encode("utf-8")
        return HTTPStatus.OK, payload, "application/json"

    def _metrics(self) -> tuple[HTTPStatus, bytes, str]:  # pragma: no cover - server thread
        metrics = self.telemetry.snapshot()
        exporter = PrometheusTextExporter()
        payload = exporter.export_metrics(metrics).encode("utf-8")
        return HTTPStatus.OK, payload, "text/plain; version=0.0.4"

    def _traces(self) -> tuple[HTTPStatus, bytes, str]:  # pragma: no cover - server thread
        spans = self.telemetry.spans_snapshot(limit=128)
        payload = json.dumps({"spans": spans}, sort_keys=True).encode("utf-8")
        return HTTPStatus.OK, payload, "application/json"

    def _dispatch(self) -> tuple[HTTPStatus, bytes, str]:  # pragma: no cover - server thread
        if self.path in {"/healthz", "/readyz"}:
            return self._health()
        if self.path == "/metrics":
            return self._metrics()
        if self.path == "/traces":
            return self._traces()
        body = json.dumps({"error": "not found", "path": self.path}).encode("utf-8")
        return HTTPStatus.NOT_FOUND, body, "application/json"

    def do_GET(self) -> None:  # pragma: no cover - server thread
        telemetry = self.telemetry
        start = time.perf_counter()
        status = HTTPStatus.INTERNAL_SERVER_ERROR
        with instrument_operation("observability.http", method="GET", path=self.path):
            try:
                status, body, content_type = self._dispatch()
            except Exception:  # pragma: no cover - defensive guard
                telemetry.increment(
                    "observability_requests_error_total", method="GET", path=self.path
                )
                raise
            else:
                self._write_response(status, body, content_type)
                status_value = str(int(status))
                telemetry.increment(
                    "observability_requests_total",
                    method="GET",
                    path=self.path,
                    status=status_value,
                )
            finally:
                duration = time.perf_counter() - start
                status_value = str(int(status))
                telemetry.observe(
                    "observability_request_seconds",
                    duration,
                    method="GET",
                    path=self.path,
                    status=status_value,
                )


class ObservabilityServer:
    """Lifecycle helper to run the observability HTTP server."""

    def __init__(self, host: str = "127.0.0.1", port: int = 9464) -> None:
        self._host = host
        self._port = port
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._server is not None:
            logger.debug("Observability server already running on %s:%s", self._host, self._port)
            return

        self._server = ThreadingHTTPServer((self._host, self._port), ObservabilityHandler)
        address = self._server.server_address
        self._host = str(address[0])
        self._port = int(address[1])
        ObservabilityHandler.server_start = time.time()
        telemetry = get_global_telemetry()
        telemetry.record_event(
            "observability_server_started",
            {"host": self._host, "port": self._port},
        )

        def _serve() -> None:  # pragma: no cover - background thread
            assert self._server is not None
            logger.info("Starting observability server on %s:%s", self._host, self._port)
            self._server.serve_forever(poll_interval=0.5)

        self._thread = threading.Thread(target=_serve, name="flow-observability", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if self._server is None:
            return
        telemetry = get_global_telemetry()
        event_payload = {"host": self._host, "port": self._port}
        logger.info("Shutting down observability server")
        self._server.shutdown()
        self._server.server_close()
        self._server = None
        if self._thread is not None:
            self._thread.join(timeout=1.0)
            self._thread = None
        telemetry.record_event("observability_server_stopped", event_payload)

    def address(self) -> tuple[str, int]:
        return self._host, self._port


__all__ = ["HealthSnapshot", "ObservabilityHandler", "ObservabilityServer"]
