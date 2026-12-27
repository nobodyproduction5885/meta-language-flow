from __future__ import annotations

from flow.monitoring import (
    HealthCheckResult,
    HealthRegistry,
    aggregate_status,
    get_health_registry,
)


def test_health_registry_runs_checks() -> None:
    registry = HealthRegistry()

    def _ok() -> HealthCheckResult:
        return HealthCheckResult("demo", "ok", "all good", 0.0)

    registry.register("demo", _ok)
    results = registry.run_checks()
    assert "demo" in results
    assert aggregate_status(results.values()) == "ok"


def test_health_registry_handles_failures() -> None:
    registry = HealthRegistry()

    def _boom() -> HealthCheckResult:  # pragma: no cover - exception path
        raise RuntimeError("boom")

    registry.register("broken", _boom)
    results = registry.run_checks()
    assert results["broken"].status == "error"
    assert aggregate_status(results.values()) == "error"


def test_global_registry_has_default_checks() -> None:
    registry = get_health_registry()
    results = registry.run_checks()
    assert "project.config" in results
    assert aggregate_status(results.values()) in {"ok", "warn"}
