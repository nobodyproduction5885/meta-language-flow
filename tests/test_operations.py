from __future__ import annotations

from collections.abc import Callable

import pytest

from flow import runtime
from flow.capabilities import get_capability
from flow.operations import (
    CALLABLE_EXECUTING_OPERATION_NAMES,
    OPERATION_METADATA,
    SAFE_PYTHON_BUILTIN_NAMES,
    SIMULATED_OPERATION_NAMES,
    validate_operation_metadata,
)


def test_every_default_callable_has_operation_metadata() -> None:
    exported_callables = {
        name for name, value in runtime.FLOW_BUILTINS.items() if callable(value)
    }
    expected = set(OPERATION_METADATA) - set(SIMULATED_OPERATION_NAMES)

    assert exported_callables == expected


def test_safe_globals_exactly_wrap_the_static_runtime_surface() -> None:
    assert set(runtime.SAFE_GLOBALS) == {"__builtins__", *runtime.FLOW_BUILTINS}
    assert runtime.SAFE_GLOBALS["__builtins__"] == runtime.SAFE_BUILTINS
    assert set(runtime.SAFE_BUILTINS) == set(SAFE_PYTHON_BUILTIN_NAMES)


def test_safe_python_builtins_are_not_flow_operations() -> None:
    assert not (SAFE_PYTHON_BUILTIN_NAMES & OPERATION_METADATA.keys())
    assert not (SAFE_PYTHON_BUILTIN_NAMES & runtime.FLOW_BUILTINS.keys())


def test_operation_metadata_matches_capability_maturity() -> None:
    validate_operation_metadata()
    for operation in OPERATION_METADATA.values():
        capability = get_capability(operation.capability)
        assert operation.maturity == capability.status
        assert operation.side_effects


def test_callable_executing_operations_match_audited_inventory() -> None:
    dynamically_effectful = {
        name
        for name, operation in OPERATION_METADATA.items()
        if operation.executes_callable
    }

    assert dynamically_effectful == {
        "async_map",
        "concurrent_exec",
        "ignore_error",
        "parallel_for",
        "try_catch",
    }
    assert dynamically_effectful == set(CALLABLE_EXECUTING_OPERATION_NAMES)
    for name in dynamically_effectful:
        assert OPERATION_METADATA[name].side_effects == ("none",)


def test_simulated_integrations_are_absent_from_default_namespaces() -> None:
    assert not (SIMULATED_OPERATION_NAMES & runtime.FLOW_BUILTINS.keys())
    assert not (SIMULATED_OPERATION_NAMES & runtime.SAFE_GLOBALS.keys())
    assert "legacy" in runtime.FLOW_BUILTINS
    assert not callable(runtime.FLOW_BUILTINS["legacy"])


@pytest.mark.parametrize("operation_name", sorted(SIMULATED_OPERATION_NAMES))
def test_legacy_namespace_fails_clearly(operation_name: str) -> None:
    operation = getattr(runtime.legacy, operation_name)
    assert isinstance(operation, Callable)
    with pytest.raises(
        runtime.SimulatedIntegrationError,
        match="simulated legacy integration",
    ):
        operation()


def test_execution_namespace_has_no_implicit_extension_hooks_or_static_mutation() -> None:
    static_names = set(runtime.FLOW_BUILTINS)
    safe_names = set(runtime.SAFE_GLOBALS)
    namespace = runtime.create_safe_globals()

    assert "external_hook" not in namespace
    assert "http_capture" not in namespace
    assert "http_latency" not in namespace
    assert set(runtime.FLOW_BUILTINS) == static_names
    assert set(runtime.SAFE_GLOBALS) == safe_names
