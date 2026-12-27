"""Public lifecycle coverage for canonical all-profile project evidence."""

from __future__ import annotations

from pathlib import Path

import pytest

from flow import __version__
from flow.extensions.lock import ExtensionLock
from flow.project_lifecycle import (
    ProjectLifecycleError,
    ProjectStatus,
    check_selected_project_lock,
    expected_project_lock,
    project_status,
    public_project_summary,
    validate_lock_enforcement,
)
from flow.project_lock import write_project_lock
from flow.project_manifest import resolve_project_selection


def _write_project(root: Path, *, lock_required: bool = True) -> None:
    (root / "flows").mkdir(parents=True)
    (root / "flows" / "main.flow").write_text('print "safe"\n', encoding="utf-8")
    (root / "flow.policy.toml").write_text(
        '[policy]\nschema_version = "1.0"\n', encoding="utf-8"
    )
    (root / "flow.audit.policy.toml").write_text(
        '[policy]\nschema_version = "1.0"\nincomplete_plan = "allow"\n',
        encoding="utf-8",
    )
    required = "true" if lock_required else "false"
    (root / "flow.toml").write_text(
        f'''[project]
schema_version = "1.0"
name = "lifecycle-demo"
version = "0.1.0"
default_entry = "main"

[entries]
main = "flows/main.flow"

[locking]
required = {required}
path = "flow.project.lock.json"

[policy]
path = "flow.policy.toml"

[profiles.audit.policy]
path = "flow.audit.policy.toml"

[environment.SECRET_MARKER]
from_env = "LIFECYCLE_PRIVATE_MARKER"
secret = true
required = true
''',
        encoding="utf-8",
    )


def test_lifecycle_locks_every_profile_and_emits_a_redacted_public_status(
    tmp_path: Path,
) -> None:
    _write_project(tmp_path)
    selection = resolve_project_selection(start=tmp_path, require_project=True)
    lock = expected_project_lock(selection, flow_version=__version__)
    assert [artifact.name for artifact in lock.profiles] == ["audit"]
    assert lock.policy is not None
    assert lock.profiles[0].policy is not None
    assert lock.profiles[0].policy.path == "flow.audit.policy.toml"
    assert selection.lock_path is not None
    write_project_lock(lock, selection.lock_path, flow_version=__version__)

    checked = check_selected_project_lock(selection, flow_version=__version__)
    status = project_status(selection, flow_version=__version__)
    restored = ProjectStatus.from_dict(status.to_dict())
    summary = public_project_summary(status)

    assert checked.is_fresh
    assert status.lock.is_fresh
    assert status.project_lock_sha256 is not None
    assert restored.to_json() == status.to_json()
    assert summary["project"] == "lifecycle-demo"
    assert "LIFECYCLE_PRIVATE_MARKER" not in status.to_json()
    assert "SECRET_MARKER" not in str(summary)


def test_lifecycle_enforcement_distinguishes_missing_and_optional_locks(tmp_path: Path) -> None:
    _write_project(tmp_path)
    required_selection = resolve_project_selection(start=tmp_path, require_project=True)

    missing = check_selected_project_lock(required_selection, flow_version=__version__)
    assert missing.status == "missing"
    with pytest.raises(ProjectLifecycleError, match="project-lock-missing"):
        validate_lock_enforcement(required_selection, flow_version=__version__)

    optional_root = tmp_path / "optional"
    _write_project(optional_root, lock_required=False)
    optional_selection = resolve_project_selection(start=optional_root, require_project=True)
    optional_lock = check_selected_project_lock(optional_selection, flow_version=__version__)
    assert optional_lock.status == "missing"
    validate_lock_enforcement(optional_selection, flow_version=__version__)


def test_lifecycle_status_keeps_stale_and_malformed_lock_evidence_public(tmp_path: Path) -> None:
    _write_project(tmp_path)
    selection = resolve_project_selection(start=tmp_path, require_project=True)
    lock = expected_project_lock(selection, flow_version=__version__)
    assert selection.lock_path is not None
    write_project_lock(lock, selection.lock_path, flow_version=__version__)

    (tmp_path / "flows" / "main.flow").write_text('print "changed"\n', encoding="utf-8")
    stale = project_status(selection, flow_version=__version__)
    assert stale.lock.to_dict() == {"reasons": ["entries"], "status": "stale"}
    assert stale.project_lock_sha256 is None
    with pytest.raises(ProjectLifecycleError, match="project-lock-stale"):
        validate_lock_enforcement(selection, flow_version=__version__)

    selection.lock_path.write_text("{}\n", encoding="utf-8")
    malformed = project_status(selection, flow_version=__version__)
    assert malformed.lock.status == "malformed"
    assert malformed.project_lock_sha256 is None


def test_lifecycle_fails_closed_for_missing_policy_without_reading_environment(
    tmp_path: Path,
) -> None:
    _write_project(tmp_path)
    (tmp_path / "flow.audit.policy.toml").unlink()
    selection = resolve_project_selection(start=tmp_path, profile="audit", require_project=True)

    with pytest.raises(ProjectLifecycleError, match="missing-policy") as excinfo:
        expected_project_lock(selection, flow_version=__version__)

    assert "LIFECYCLE_PRIVATE_MARKER" not in str(excinfo.value)


def test_lifecycle_requires_a_project_and_declared_extension_lock(tmp_path: Path) -> None:
    direct_file = tmp_path / "direct.flow"
    direct_file.write_text('print "direct"\n', encoding="utf-8")
    direct_selection = resolve_project_selection(file=direct_file)

    with pytest.raises(ProjectLifecycleError, match="project-selection-required"):
        expected_project_lock(direct_selection, flow_version=__version__)
    with pytest.raises(ProjectLifecycleError, match="lock-path-unavailable"):
        check_selected_project_lock(direct_selection, flow_version=__version__)

    project_root = tmp_path / "missing-extension-lock"
    _write_project(project_root)
    manifest_path = project_root / "flow.toml"
    manifest_path.write_text(
        manifest_path.read_text(encoding="utf-8")
        + '\n[extensions]\nlockfile = "flow.extensions.lock.json"\n'
        + 'sources = ["flow.extensions.sqlite"]\n',
        encoding="utf-8",
    )
    selection = resolve_project_selection(start=project_root, require_project=True)

    with pytest.raises(ProjectLifecycleError, match="missing-extension-lock"):
        expected_project_lock(selection, flow_version=__version__)


def test_lifecycle_records_data_only_extension_lock_evidence(tmp_path: Path) -> None:
    _write_project(tmp_path)
    manifest_path = tmp_path / "flow.toml"
    manifest_path.write_text(
        manifest_path.read_text(encoding="utf-8")
        + '\n[extensions]\nlockfile = "flow.extensions.lock.json"\nsources = []\n',
        encoding="utf-8",
    )
    extension_lock = tmp_path / "flow.extensions.lock.json"
    extension_lock.write_text(
        ExtensionLock(flow_version=__version__, extensions=()).to_json(),
        encoding="utf-8",
    )
    selection = resolve_project_selection(start=tmp_path, require_project=True)

    lock = expected_project_lock(selection, flow_version=__version__)

    assert lock.extensions is not None
    assert lock.extensions.lock_path == "flow.extensions.lock.json"
    assert lock.extensions.sources == ()


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"selection": {}, "lock": {}},
        {
            "selection": {},
            "lock": {"status": "fresh", "reasons": []},
            "project_lock_sha256": "not-a-digest",
        },
    ],
)
def test_project_status_rejects_malformed_public_payloads(payload: dict[str, object]) -> None:
    with pytest.raises(ProjectLifecycleError, match="malformed-project-status"):
        ProjectStatus.from_dict(payload)
