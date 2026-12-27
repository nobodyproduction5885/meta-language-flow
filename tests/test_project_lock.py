"""Focused public coverage for Project Lock schema 1.0 foundations."""

from __future__ import annotations

from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from flow.project_lock import (
    FileDigest,
    ProjectLock,
    ProjectLockError,
    check_project_lock,
    check_project_lock_fresh,
    create_project_lock,
    digest_bytes,
    digest_file,
    load_project_lock,
    project_lock_digest,
    sha256_bytes,
    sha256_file,
    write_project_lock,
)


def _lock(*, main_bytes: bytes = b'output = "main"\n') -> ProjectLock:
    return create_project_lock(
        flow_version="2.2.0a1",
        project_name="example",
        project_version="0.1.0",
        manifest_path="flow.toml",
        manifest_bytes=b"[project]\nname = 'example'\n",
        entries={
            "main": ("flows/main.flow", main_bytes),
            "cleanup": ("flows/cleanup.flow", b'output = "cleanup"\n'),
        },
        extension_lock_path="flow.extensions.lock.json",
        extension_lock_bytes=b"{}\n",
        extension_sources=("flow.extensions.sqlite",),
        policy_path="flow.policy.toml",
        policy_bytes=b"[policy]\nschema_version = '1.0'\n",
    )


def test_project_lock_serialization_is_deterministic_and_immutable() -> None:
    lock = _lock()
    payload = lock.to_dict()

    assert [entry["name"] for entry in payload["entries"]] == ["cleanup", "main"]
    assert lock.to_json().endswith("\n")
    assert ProjectLock.from_dict(payload).to_dict() == payload
    assert project_lock_digest(lock) == sha256_bytes(lock.to_json_bytes())
    with pytest.raises(FrozenInstanceError):
        lock.flow_version = "2.3.0"  # type: ignore[misc]


def test_project_lock_writes_loads_and_checks_freshness(tmp_path: Path) -> None:
    path = tmp_path / "flow.project.lock.json"
    expected = _lock()

    assert write_project_lock(expected, path) == path
    assert load_project_lock(path).to_dict() == expected.to_dict()
    assert check_project_lock(path, expected).to_dict() == {"reasons": [], "status": "fresh"}

    changed = _lock(main_bytes=b'output = "changed"\n')
    assert check_project_lock_fresh(changed, expected).to_dict() == {
        "reasons": ["entries"],
        "status": "stale",
    }
    assert check_project_lock(path, changed).to_dict() == {
        "reasons": ["entries"],
        "status": "stale",
    }


def test_project_lock_reports_missing_and_malformed_without_executing(tmp_path: Path) -> None:
    path = tmp_path / "flow.project.lock.json"
    expected = _lock()

    assert check_project_lock(path, expected).to_dict() == {
        "reasons": ["missing-lock"],
        "status": "missing",
    }
    path.write_text("{}\n", encoding="utf-8")
    assert check_project_lock(path, expected).status == "malformed"

    path.write_text('{\n  "entries": []\n}\n', encoding="utf-8")
    with pytest.raises(ProjectLockError, match="category=malformed-lock"):
        load_project_lock(path)


def test_project_lock_rejects_noncanonical_bytes_and_incomplete_optional_evidence(
    tmp_path: Path,
) -> None:
    lock = _lock()
    path = tmp_path / "flow.project.lock.json"
    path.write_text(lock.to_json().rstrip("\n"), encoding="utf-8")

    with pytest.raises(ProjectLockError, match="category=noncanonical-lock"):
        load_project_lock(path)
    with pytest.raises(ProjectLockError, match="category=incomplete-extension-lock-input"):
        create_project_lock(
            flow_version="2.2.0a1",
            project_name="example",
            manifest_path="flow.toml",
            manifest_bytes=b"manifest\n",
            entries={"main": ("flows/main.flow", b"main\n")},
            extension_lock_path="flow.extensions.lock.json",
        )


def test_exact_byte_digest_helpers_preserve_public_identity(tmp_path: Path) -> None:
    source = tmp_path / "main.flow"
    source.write_bytes(b"one\r\ntwo\n")

    expected_digest = "611912c05d6113dd9932610cf2d5876c6f05324e05f326a40620dd4f3fd4ac0d"
    assert sha256_file(source) == expected_digest
    assert digest_file(source, identity_path="flows/main.flow") == FileDigest(
        path="flows/main.flow", sha256=expected_digest, size=9
    )
    assert digest_bytes("flows/main.flow", b"one\r\ntwo\n") == FileDigest(
        path="flows/main.flow", sha256=expected_digest, size=9
    )
