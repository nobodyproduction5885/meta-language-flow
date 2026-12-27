from __future__ import annotations

import logging
import os
from pathlib import Path

import pytest

from flow.project import FlowConfigError, FlowProjectConfig, FlowRuntimeOptions


def test_load_default_when_missing(tmp_path: Path) -> None:
    config = FlowProjectConfig.load(tmp_path)
    assert config.name == "Flow Project"
    assert config.source is None
    assert config.extension_modules == []
    assert config.runtime == FlowRuntimeOptions()


def test_load_toml_and_apply_env(tmp_path: Path) -> None:
    config_path = tmp_path / "flow.toml"
    config_path.write_text(
        """
name = "Demo"

[env]
FOO = "bar"

[extensions]
modules = ["flow.extensions.sqlite", "custom.analytics"]

[runtime]
shell_timeout = 42
"""
    )
    config = FlowProjectConfig.load(config_path)
    env: dict[str, str] = {}
    applied = config.apply(env)
    assert applied["FOO"] == "bar"
    assert env["FLOW_SHELL_TIMEOUT"] == "42"
    assert env["FLOW_EXTENSION_PATH"].split(os.pathsep) == [
        "flow.extensions.sqlite",
        "custom.analytics",
    ]


def test_project_logging_and_summary_do_not_disclose_environment_values(
    caplog: pytest.LogCaptureFixture,
) -> None:
    marker = "project-secret-marker-f428"
    config = FlowProjectConfig.from_mapping({"env": {"PRIVATE_TOKEN": marker}})
    environment: dict[str, str] = {}

    with caplog.at_level(logging.DEBUG, logger="flow.project"):
        config.apply(environment)

    assert environment["PRIVATE_TOKEN"] == marker
    assert marker not in caplog.text
    assert marker not in config.summary()
    assert "PRIVATE_TOKEN=<set>" in config.summary()


def test_activation_changes_directory_and_restores(tmp_path: Path) -> None:
    config = FlowProjectConfig.from_mapping(
        {
            "name": "Automation",
            "env": {"FLOW_VALUE": "example-value"},
            "runtime": {"working_dir": "workspace", "shell_timeout": 99},
        },
        source=tmp_path / "flow.toml",
    )
    env: dict[str, str] = {"FLOW_VALUE": "previous-value"}
    original_cwd = Path.cwd()
    workspace = (tmp_path / "workspace").resolve()

    with config.activation(env):
        assert env["FLOW_VALUE"] == "example-value"
        assert env["FLOW_SHELL_TIMEOUT"] == "99"
        assert Path.cwd() == workspace

    assert env["FLOW_VALUE"] == "previous-value"
    assert "FLOW_SHELL_TIMEOUT" not in env
    assert Path.cwd() == original_cwd


def test_scaffold_refuses_to_overwrite(tmp_path: Path) -> None:
    config_path = tmp_path / "flow.toml"
    config_path.write_text("existing = true\n")
    with pytest.raises(FlowConfigError):
        FlowProjectConfig.scaffold(config_path, name="Demo")


def test_with_profile_merges_overrides(tmp_path: Path) -> None:
    config = FlowProjectConfig.from_mapping(
        {
            "name": "Base",
            "env": {"FOO": "base", "REMOVE_ME": "value"},
            "extensions": ["flow.extensions.sqlite"],
            "runtime": {"shell_timeout": 30},
            "profiles": {
                "dev": {
                    "name": "Base (dev)",
                    "description": "Development profile",
                    "env": {"FOO": "dev", "REMOVE_ME": None},
                    "extensions": ["flow.extensions.sqlite", "dev.tools"],
                    "runtime": {"shell_timeout": 15},
                    "metadata": {"stage": "dev"},
                }
            },
        },
        source=tmp_path / "flow.toml",
    )

    derived = config.with_profile("dev")
    assert derived.name == "Base (dev)"
    assert derived.description == "Development profile"
    assert derived.env["FOO"] == "dev"
    assert "REMOVE_ME" not in derived.env
    assert derived.extension_modules == ["flow.extensions.sqlite", "dev.tools"]
    assert derived.runtime.shell_timeout == 15
    assert derived.metadata["stage"] == "dev"
    assert derived.active_profile == "dev"
    assert derived.available_profiles() == ["dev"]
    env: dict[str, str] = {}
    derived.apply(env)
    assert env["FLOW_ACTIVE_PROFILE"] == "dev"


def test_profile_env_override_removes_values(tmp_path: Path) -> None:
    config = FlowProjectConfig.from_mapping(
        {
            "env": {"KEEP": "base", "DROP": "base"},
            "profiles": {"trim": {"env": {"DROP": None}}},
        },
        source=tmp_path / "flow.toml",
    )

    derived = config.with_profile("trim")
    env: dict[str, str] = {"DROP": "stale"}
    applied = derived.apply(env)
    assert "DROP" not in env
    assert applied["DROP"] is None

    env_with_restore: dict[str, str] = {"DROP": "original"}
    with derived.activation(env_with_restore):
        assert "DROP" not in env_with_restore
    assert env_with_restore["DROP"] == "original"


def test_apply_clears_flow_managed_environment(tmp_path: Path) -> None:
    config = FlowProjectConfig.from_mapping({}, source=tmp_path / "flow.toml")
    env: dict[str, str] = {
        "FLOW_EXTENSION_PATH": "stale",
        "FLOW_SHELL_TIMEOUT": "10",
        "FLOW_OBSERVABILITY_HOST": "localhost",
        "FLOW_OBSERVABILITY_PORT": "9000",
        "FLOW_ACTIVE_PROFILE": "dev",
    }

    applied = config.apply(env)
    assert env == {}
    assert applied["FLOW_EXTENSION_PATH"] is None
    assert applied["FLOW_SHELL_TIMEOUT"] is None
    assert applied["FLOW_OBSERVABILITY_HOST"] is None
    assert applied["FLOW_OBSERVABILITY_PORT"] is None
    assert applied["FLOW_ACTIVE_PROFILE"] is None


def test_profile_extends_chain(tmp_path: Path) -> None:
    config = FlowProjectConfig.from_mapping(
        {
            "env": {"FOO": "base", "BAR": "base"},
            "profiles": {
                "base": {"env": {"BAR": "override"}},
                "staging": {"extends": "base", "env": {"FOO": "staging"}},
            },
        },
        source=tmp_path / "flow.toml",
    )

    derived = config.with_profile("staging")
    assert derived.env["FOO"] == "staging"
    assert derived.env["BAR"] == "override"
    assert derived.active_profile == "staging"


def test_load_honours_flow_profile_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    config_path = tmp_path / "flow.toml"
    config_path.write_text(
        """
[profiles.dev]
[profiles.dev.env]
FLOW_FLAG = "enabled"
"""
    )
    monkeypatch.setenv("FLOW_PROFILE", "dev")
    config = FlowProjectConfig.load(config_path)
    assert config.active_profile == "dev"
    env: dict[str, str] = {}
    config.apply(env)
    assert env["FLOW_FLAG"] == "enabled"
    monkeypatch.delenv("FLOW_PROFILE")


def test_with_profile_unknown(tmp_path: Path) -> None:
    config = FlowProjectConfig.from_mapping({}, source=tmp_path / "flow.toml")
    with pytest.raises(FlowConfigError):
        config.with_profile("missing")


def test_with_profile_cycle_detection(tmp_path: Path) -> None:
    config = FlowProjectConfig.from_mapping(
        {
            "profiles": {
                "a": {"extends": "b"},
                "b": {"extends": "a"},
            }
        },
        source=tmp_path / "flow.toml",
    )

    with pytest.raises(FlowConfigError):
        config.with_profile("a")
