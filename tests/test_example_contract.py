from __future__ import annotations

import socket
import subprocess
from pathlib import Path

import pytest
from scripts import check_example_contract

from flow import runtime
from flow.extensions import loader as extension_loader


def _forbidden(*_args: object, **_kwargs: object) -> None:
    raise AssertionError("the non-executing example gate invoked a side effect")


def test_active_example_gate_is_non_executing(monkeypatch: pytest.MonkeyPatch) -> None:
    forbidden_requests = type(
        "ForbiddenRequests",
        (),
        {"get": staticmethod(_forbidden), "post": staticmethod(_forbidden)},
    )()
    monkeypatch.setattr(runtime, "requests", forbidden_requests)
    monkeypatch.setattr(extension_loader, "load_extensions", _forbidden)
    monkeypatch.setattr(extension_loader.ExtensionManager, "discover", _forbidden)
    monkeypatch.setattr(socket, "socket", _forbidden)
    monkeypatch.setattr(socket, "create_connection", _forbidden)
    monkeypatch.setattr(subprocess, "run", _forbidden)
    monkeypatch.setattr(subprocess, "Popen", _forbidden)
    monkeypatch.setattr(subprocess, "check_output", _forbidden)

    workflows = check_example_contract.validate_tier_layout()
    active = check_example_contract.validate_active_examples()

    assert len(active) == 13
    assert len([path for path in active if "core" in path.parts]) == 8
    assert len([path for path in active if "preview" in path.parts]) == 5
    assert all("history" not in path.parts for path in active)
    assert len(workflows) == 24


@pytest.mark.parametrize("invocation", ["db_delete()", "legacy.db_delete()"])
def test_active_example_gate_detects_direct_and_legacy_simulated_calls(
    invocation: str,
) -> None:
    path = Path("examples/core/simulated-sentinel.flow")

    with pytest.raises(RuntimeError, match="simulated calls"):
        check_example_contract.validate_no_simulated_operations(path, invocation)
