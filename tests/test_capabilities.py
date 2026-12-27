from __future__ import annotations

import pytest

from flow.capabilities import (
    CAPABILITIES,
    Capability,
    get_capability,
    list_capabilities,
    validate_manifest,
)


def test_manifest_is_valid() -> None:
    validate_manifest()
    assert CAPABILITIES


def test_core_contains_only_stable_capabilities() -> None:
    core = list_capabilities(core=True)
    assert core
    assert all(capability.status == "stable" for capability in core)


def test_simulated_capabilities_are_not_core() -> None:
    simulated = list_capabilities(status="simulated")
    assert {capability.name for capability in simulated} == {
        "database",
        "message-queue",
        "redis",
        "scheduler",
    }
    assert all(not capability.core for capability in simulated)


def test_capability_serialization_is_json_ready() -> None:
    payload = get_capability("filesystem").to_dict()
    assert payload["name"] == "filesystem"
    assert payload["side_effects"] == (
        "filesystem-read",
        "filesystem-write",
        "filesystem-delete",
    )


def test_project_profiles_are_explicitly_preview() -> None:
    capability = get_capability("project-profiles")
    assert capability.status == "preview"
    assert not capability.core
    assert capability.side_effects == (
        "filesystem-read",
        "environment-read",
        "environment-write",
    )


def test_unknown_capability_raises_clear_error() -> None:
    with pytest.raises(KeyError, match="Unknown Flow capability"):
        get_capability("teleport")


def test_capability_model_accepts_preview_optional_dependency() -> None:
    capability = Capability(
        name="example",
        status="preview",
        area="integration",
        summary="Example capability.",
        optional_dependency="example>=1",
    )
    assert capability.to_dict()["optional_dependency"] == "example>=1"
