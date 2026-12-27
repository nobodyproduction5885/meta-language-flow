"""Health monitoring primitives for Flow runtime and CLI."""

from __future__ import annotations

import functools
import logging
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from .extensions.loader import ExtensionManager
from .project import FlowConfigError, FlowProjectConfig
from .telemetry import FlowTelemetry, get_global_telemetry, instrument_operation

logger = logging.getLogger(__name__)


@dataclass
class HealthCheckResult:
    """Outcome of an individual health check."""

    name: str
    status: str
    detail: str
    duration_seconds: float


HealthCheck = Callable[[], HealthCheckResult]


class HealthRegistry:
    """Thread-safe registry storing health checks for observability."""

    def __init__(self) -> None:
        self._checks: dict[str, HealthCheck] = {}
        self._lock = threading.RLock()

    def register(self, name: str, check: HealthCheck) -> None:
        with self._lock:
            self._checks[name] = check
            logger.debug("Registered health check %s", name)

    def unregister(self, name: str) -> None:
        with self._lock:
            if name in self._checks:
                logger.debug("Unregistered health check %s", name)
                self._checks.pop(name)

    def run_checks(self) -> dict[str, HealthCheckResult]:
        with self._lock:
            checks = dict(self._checks)
        results: dict[str, HealthCheckResult] = {}
        telemetry = get_global_telemetry()
        for name, check in checks.items():
            start = time.perf_counter()
            try:
                with instrument_operation("health.check", check=name):
                    result = check()
                duration = time.perf_counter() - start
                results[name] = HealthCheckResult(
                    name=result.name,
                    status=result.status,
                    detail=result.detail,
                    duration_seconds=duration,
                )
                telemetry.increment(
                    "health_check_total", check=name, status=result.status
                )
            except Exception as exc:  # pragma: no cover - defensive logging
                duration = time.perf_counter() - start
                logger.exception("Health check %s failed", name)
                results[name] = HealthCheckResult(
                    name=name,
                    status="error",
                    detail=f"{type(exc).__name__}: {exc}",
                    duration_seconds=duration,
                )
                telemetry.increment("health_check_total", check=name, status="error")
            finally:
                telemetry.observe(
                    "health_check_duration_seconds",
                    time.perf_counter() - start,
                    check=name,
                )
        return results


def aggregate_status(results: Iterable[HealthCheckResult]) -> str:
    """Return consolidated status for a collection of health results."""

    status = "ok"
    for result in results:
        if result.status == "error":
            return "error"
        if result.status == "warn" and status != "error":
            status = "warn"
    return status


@functools.lru_cache(maxsize=1)
def get_health_registry() -> HealthRegistry:
    return HealthRegistry()


def register_health_check(name: str, check: HealthCheck) -> None:
    get_health_registry().register(name, check)


def _telemetry_health_check() -> HealthCheckResult:
    telemetry: FlowTelemetry = get_global_telemetry()
    snapshot = telemetry.snapshot()
    exporter_count = len(snapshot.get("events", ()))
    detail = f"Telemetry accessible; {exporter_count} events recorded"
    return HealthCheckResult(
        name="telemetry.snapshot",
        status="ok",
        detail=detail,
        duration_seconds=0.0,
    )


def _extension_health_check() -> HealthCheckResult:
    manager = ExtensionManager()
    manager.discover()
    detail = f"{len(manager.loaded)} extensions loadable"
    return HealthCheckResult(
        name="extensions.discovery",
        status="ok",
        detail=detail,
        duration_seconds=0.0,
    )


def _config_health_check() -> HealthCheckResult:
    try:
        config = FlowProjectConfig.load()
    except FlowConfigError as exc:
        return HealthCheckResult(
            name="project.config",
            status="warn",
            detail=f"Configuration warning: {exc}",
            duration_seconds=0.0,
        )
    source = config.source or "<defaults>"
    return HealthCheckResult(
        name="project.config",
        status="ok",
        detail=f"Loaded configuration from {source}",
        duration_seconds=0.0,
    )


register_health_check("telemetry.snapshot", _telemetry_health_check)
register_health_check("extensions.discovery", _extension_health_check)
register_health_check("project.config", _config_health_check)


__all__ = [
    "HealthCheckResult",
    "HealthRegistry",
    "aggregate_status",
    "get_health_registry",
    "register_health_check",
]
