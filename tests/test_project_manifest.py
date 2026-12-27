from __future__ import annotations

import json
from pathlib import Path

import pytest

from flow.project_manifest import (
    EnvironmentDefinition,
    ProfileOverride,
    ProjectManifest,
    ProjectManifestError,
    ProjectSelection,
    ResolvedProjectConfig,
    RuntimeSettings,
    load_manifest,
    resolve_project_selection,
)


def _write_project(root: Path, manifest: str, *, entries: dict[str, str] | None = None) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for relative_path, source in (entries or {"flows/main.flow": 'print "ok"\n'}).items():
        target = root / relative_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(source, encoding="utf-8")
    path = root / "flow.toml"
    path.write_text(manifest, encoding="utf-8")
    return path


def test_schema_manifest_loads_and_serializes_deterministically(tmp_path: Path) -> None:
    path = _write_project(
        tmp_path,
        """
[project]
schema_version = "1.0"
name = "demo"
version = "0.1.0"
default_entry = "main"

[entries]
main = "flows/main.flow"

[environment.MODE]
value = "development"
secret = false
""".lstrip(),
    )

    manifest = load_manifest(path)

    assert manifest.project.name == "demo"
    assert manifest.to_toml() == manifest.to_toml()
    assert manifest.to_json().endswith("\n")
    assert "development" in manifest.to_toml()


def test_canonical_toml_rejects_utf8_bom(tmp_path: Path) -> None:
    path = tmp_path / "flow.toml"
    path.write_bytes(
        b'\xef\xbb\xbf[project]\nschema_version = "1.0"\nname = "demo"\n'
        b'default_entry = "main"\n\n[entries]\nmain = "main.flow"\n'
    )
    with pytest.raises(ProjectManifestError, match="must not contain a UTF-8 BOM"):
        load_manifest(path)


def test_manifest_rejects_unknown_or_invalid_shape() -> None:
    invalid: dict[str, object] = {
        "project": {
            "schema_version": "1.0",
            "name": "demo",
            "default_entry": "main",
        },
        "entries": {"main": "flows/main.flow"},
        "unknown": True,
    }
    with pytest.raises(ProjectManifestError):
        ProjectManifest.from_dict(invalid)


def test_manifest_rejects_paths_and_secret_literals() -> None:
    base: dict[str, object] = {
        "project": {"schema_version": "1.0", "name": "demo", "default_entry": "main"},
        "entries": {"main": "../outside.flow"},
    }
    with pytest.raises(ProjectManifestError):
        ProjectManifest.from_dict(base)

    secret_literal: dict[str, object] = {
        "project": {"schema_version": "1.0", "name": "demo", "default_entry": "main"},
        "entries": {"main": "flows/main.flow"},
        "environment": {"TOKEN": {"value": "not-allowed", "secret": True}},
    }
    with pytest.raises(ProjectManifestError):
        ProjectManifest.from_dict(secret_literal)


def test_profile_merge_is_parent_first_and_lazy_for_secret(tmp_path: Path) -> None:
    marker = "manifest-secret-marker"
    path = _write_project(
        tmp_path,
        """
[project]
schema_version = "1.0"
name = "demo"
default_entry = "main"

[entries]
main = "flows/main.flow"
other = "flows/other.flow"

[runtime]
working_dir = "."
shell_timeout = 10

[environment.MODE]
value = "base"

[environment.TOKEN]
from_env = "FLOW_TEST_TOKEN"
secret = true
required = true

[profiles.parent]
default_entry = "other"
[profiles.parent.runtime]
shell_timeout = 20
[profiles.parent.environment.MODE]
value = "parent"

[profiles.child]
extends = "parent"
[profiles.child.environment.MODE]
value = "child"
""".lstrip(),
        entries={"flows/main.flow": 'print "main"\n', "flows/other.flow": 'print "other"\n'},
    )
    selection = resolve_project_selection(start=path.parent, profile="child")

    assert selection.entry_name == "other"
    assert selection.runtime is not None
    assert selection.runtime.shell_timeout == 20
    assert marker not in selection.to_json()
    with pytest.raises(ProjectManifestError):
        selection.resolve_environment({})
    with selection.activation({"FLOW_TEST_TOKEN": marker}) as values:
        assert values["TOKEN"] == marker


def test_public_manifest_models_round_trip_nested_public_shapes(tmp_path: Path) -> None:
    (tmp_path / "base-runtime").mkdir()
    (tmp_path / "audit-runtime").mkdir()
    path = _write_project(
        tmp_path,
        """
[project]
schema_version = "1.0"
name = "demo"
default_entry = "main"

[entries]
main = "flows/main.flow"

[extensions]
lockfile = "flow.extensions.lock.json"
sources = ["flow.extensions.demo"]

[runtime]
working_dir = "base-runtime"
shell_timeout = 12

[environment.MODE]
value = "development"

[environment.TOKEN]
from_env = "FLOW_TEST_TOKEN"
secret = true
required = true

[profiles.audit]
[profiles.audit.runtime]
working_dir = "audit-runtime"

[profiles.audit.environment.MODE]
value = "audit"
""".lstrip(),
    )

    manifest = load_manifest(path)
    profile = manifest.profile_map["audit"]
    resolved = manifest.resolve_profile("audit")
    selection = resolve_project_selection(start=path.parent, profile="audit")

    for definition in (*manifest.environment, *(profile.environment or ())):
        payload = definition.to_dict()
        assert EnvironmentDefinition.from_dict(payload) == definition
        assert json.loads(definition.to_json()) == payload
    profile_payload = profile.to_dict()
    assert ProfileOverride.from_dict(profile_payload) == profile
    assert json.loads(profile.to_json()) == profile_payload
    assert ProjectManifest.from_dict(manifest.to_dict()) == manifest
    resolved_payload = resolved.to_dict()
    assert ResolvedProjectConfig.from_dict(resolved_payload) == resolved
    assert json.loads(resolved.to_json()) == resolved_payload

    selection_payload = selection.to_dict()
    assert selection_payload["project_root"] == "."
    assert "environment" not in selection_payload
    assert "extension_sources" not in selection_payload
    assert "runtime" not in selection_payload
    assert ProjectSelection.from_dict(selection_payload).to_dict() == selection_payload
    assert json.loads(selection.to_json()) == selection_payload
    assert "FLOW_TEST_TOKEN" not in selection.to_json()
    assert str(tmp_path) not in selection.to_json()


def test_runtime_working_directories_must_exist_for_base_and_all_profiles(
    tmp_path: Path,
) -> None:
    base_path = _write_project(
        tmp_path / "missing-base",
        """
[project]
schema_version = "1.0"
name = "demo"
default_entry = "main"

[entries]
main = "flows/main.flow"

[runtime]
working_dir = "missing"
""".lstrip(),
    )
    with pytest.raises(ProjectManifestError, match=r"runtime\.working_dir does not exist"):
        load_manifest(base_path)

    profile_root = tmp_path / "invalid-profile"
    profile_root.mkdir()
    (profile_root / "not-a-directory").write_text("not a directory\n", encoding="utf-8")
    profile_path = _write_project(
        profile_root,
        """
[project]
schema_version = "1.0"
name = "demo"
default_entry = "main"

[entries]
main = "flows/main.flow"

[profiles.audit.runtime]
working_dir = "not-a-directory"
""".lstrip(),
    )
    with pytest.raises(
        ProjectManifestError,
        match=r"profiles\.audit\.runtime\.working_dir must be a directory",
    ):
        load_manifest(profile_path)


def test_invalid_runtime_directory_is_rejected_before_secret_lookup(tmp_path: Path) -> None:
    runtime_file = tmp_path / "not-a-directory"
    runtime_file.write_text("not a directory\n", encoding="utf-8")

    class NoSecretLookup(dict[str, str]):
        def get(self, key: str, default: object = None) -> str | None:
            if key == "FLOW_TEST_TOKEN":
                raise AssertionError("secret lookup must follow runtime directory validation")
            return super().get(key, default)

    selection = ProjectSelection(
        project_root=tmp_path,
        manifest_path=tmp_path / "flow.toml",
        project_name="demo",
        profile=None,
        entry_name="main",
        source_path=tmp_path / "flows/main.flow",
        lock_path=tmp_path / "flow.project.lock.json",
        extension_lock_path=tmp_path / "flow.extensions.lock.json",
        policy_path=None,
        environment=(
            EnvironmentDefinition(
                name="TOKEN",
                from_env="FLOW_TEST_TOKEN",
                secret=True,
                required=True,
            ),
        ),
        runtime=RuntimeSettings(working_dir="not-a-directory"),
        declared_entry=True,
    )

    with pytest.raises(ProjectManifestError, match=r"runtime\.working_dir must be a directory"):
        with selection.activation(NoSecretLookup()):
            pytest.fail("invalid runtime directory must not activate")


def test_declared_direct_file_is_project_entry_but_unrelated_file_is_compatible(
    tmp_path: Path,
) -> None:
    path = _write_project(
        tmp_path,
        """
[project]
schema_version = "1.0"
name = "demo"
default_entry = "main"

[entries]
main = "flows/main.flow"
""".lstrip(),
    )
    unrelated = tmp_path / "scratch.flow"
    unrelated.write_text('print "scratch"\n', encoding="utf-8")

    declared = resolve_project_selection(file=tmp_path / "flows/main.flow")
    direct = resolve_project_selection(file=unrelated)

    assert declared.declared_entry is True
    assert declared.lock_required is True
    assert direct.declared_entry is False
    assert direct.lock_path is None
    assert path.exists()
