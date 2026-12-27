from __future__ import annotations

import hashlib
import json
import stat
import zipfile
from pathlib import Path

import pytest

from flow.atomic import canonical_json_bytes
from flow.bundle import (
    BUNDLE_FILES_MEMBER,
    BUNDLE_MANIFEST_MEMBER,
    ENTRY_MEMBER_PREFIX,
    FIXED_ZIP_DATE_TIME,
    MANIFEST_MEMBER,
    REGULAR_FILE_MODE,
    BundleCreationError,
    BundleInspection,
    BundleVerificationError,
    FileIndex,
    FileIndexEntry,
    create_bundle,
    inspect_bundle,
    verify_bundle,
)
from flow.extensions.lock import ExtensionLock
from flow.project_lifecycle import expected_project_lock
from flow.project_lock import create_project_lock
from flow.project_manifest import resolve_project_selection


def _write_project(tmp_path: Path) -> dict[str, Path]:
    """Create one valid, all-public project plus its current lock."""

    tmp_path.mkdir()
    flows = tmp_path / "flows"
    flows.mkdir()
    main = flows / "main.flow"
    cleanup = flows / "cleanup.flow"
    main.write_text('print "hello"\n', encoding="utf-8")
    cleanup.write_text('print "cleanup"\n', encoding="utf-8")
    extension_lock = tmp_path / "flow.extensions.lock.json"
    extension_lock.write_text(
        ExtensionLock(flow_version="2.2.0a1", extensions=()).to_json(),
        encoding="utf-8",
    )
    policy = tmp_path / "flow.policy.toml"
    policy.write_text('[policy]\nschema_version = "1.0"\n', encoding="utf-8")
    manifest = tmp_path / "flow.toml"
    manifest.write_text(
        """[project]
schema_version = "1.0"
name = "demo"
version = "0.1.0"
default_entry = "main"

[entries]
cleanup = "flows/cleanup.flow"
main = "flows/main.flow"

[locking]
required = true
path = "flow.project.lock.json"

[extensions]
lockfile = "flow.extensions.lock.json"
sources = []

[policy]
path = "flow.policy.toml"

[runtime]
working_dir = "."
shell_timeout = 10

[environment.API_TOKEN]
from_env = "FLOW_TEST_SECRET"
secret = true
required = true
""",
        encoding="utf-8",
    )
    manifest_bytes = manifest.read_bytes()
    lock = create_project_lock(
        flow_version="2.2.0a1",
        project_name="demo",
        project_version="0.1.0",
        manifest_path="flow.toml",
        manifest_bytes=manifest_bytes,
        entries={
            "cleanup": ("flows/cleanup.flow", cleanup.read_bytes()),
            "main": ("flows/main.flow", main.read_bytes()),
        },
        extension_lock_path="flow.extensions.lock.json",
        extension_lock_bytes=extension_lock.read_bytes(),
        policy_path="flow.policy.toml",
        policy_bytes=policy.read_bytes(),
    )
    project_lock = tmp_path / "flow.project.lock.json"
    project_lock.write_bytes(lock.to_json_bytes())
    return {
        "cleanup": cleanup,
        "extension_lock": extension_lock,
        "main": main,
        "manifest": manifest,
        "policy": policy,
        "project_lock": project_lock,
        "root": tmp_path,
    }


def _create(project: dict[str, Path], output: Path, *, replace: bool = False) -> None:
    create_bundle(
        project["root"],
        project["manifest"],
        project["project_lock"],
        {"cleanup": project["cleanup"], "main": project["main"]},
        output,
        replace=replace,
    )


def _zip_info(name: str, *, mode: int = REGULAR_FILE_MODE) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(name, date_time=FIXED_ZIP_DATE_TIME)
    info.compress_type = zipfile.ZIP_STORED
    info.create_system = 3
    info.create_version = 20
    info.extract_version = 20
    info.external_attr = mode << 16
    info.internal_attr = 0
    info.extra = b""
    info.comment = b""
    return info


def _rewrite_bundle(  # noqa: PLR0913 - adversarial ZIP metadata axes are explicit in tests.
    source: Path,
    destination: Path,
    *,
    extra: tuple[str, bytes, int, int] | None = None,
    member_attribute: tuple[str, object] | None = None,
    archive_comment: bytes | None = None,
    replacements: dict[str, bytes] | None = None,
    remove: set[str] | None = None,
) -> None:
    replacements = {} if replacements is None else replacements
    remove = set() if remove is None else remove
    with zipfile.ZipFile(source) as source_zip:
        members = [
            (
                info.filename,
                replacements.get(info.filename, source_zip.read(info)),
                REGULAR_FILE_MODE,
                zipfile.ZIP_STORED,
            )
            for info in source_zip.infolist()
            if info.filename not in remove
        ]
    if extra is not None:
        members.append(extra)
    with zipfile.ZipFile(destination, "w", compression=zipfile.ZIP_STORED) as target_zip:
        if archive_comment is not None:
            target_zip.comment = archive_comment
        for name, content, mode, compression in members:
            info = _zip_info(name, mode=mode)
            if member_attribute is not None and name == MANIFEST_MEMBER:
                attribute, value = member_attribute
                setattr(info, attribute, value)
            info.compress_type = compression
            target_zip.writestr(info, content, compress_type=compression)


def _rewrite_with_file_index(
    source: Path,
    destination: Path,
    file_index: FileIndex,
) -> None:
    """Rewrite a valid archive with a self-consistent, adversarial file index."""

    index_bytes = file_index.to_json_bytes()
    with zipfile.ZipFile(source) as archive:
        bundle_manifest = json.loads(archive.read(BUNDLE_MANIFEST_MEMBER))
    bundle_manifest["file_index"]["sha256"] = hashlib.sha256(index_bytes).hexdigest()
    _rewrite_bundle(
        source,
        destination,
        replacements={
            BUNDLE_FILES_MEMBER: index_bytes,
            BUNDLE_MANIFEST_MEMBER: canonical_json_bytes(bundle_manifest),
        },
    )


def _rewrite_with_reindexed_payloads(
    source: Path,
    destination: Path,
    replacements: dict[str, bytes],
) -> None:
    """Apply payload tampering while keeping the index and metadata coherent.

    This models an attacker who can recompute public hashes, so verification
    must still reject malformed embedded artifacts and stale lock evidence.
    """

    with zipfile.ZipFile(source) as archive:
        payloads = {info.filename: archive.read(info) for info in archive.infolist()}
    payloads.update(replacements)
    bundle_manifest = json.loads(payloads[BUNDLE_MANIFEST_MEMBER])
    for key in ("extension_lock", "policy", "project_lock"):
        record = bundle_manifest.get(key)
        if isinstance(record, dict) and isinstance(record.get("path"), str):
            data = payloads[record["path"]]
            record["sha256"] = hashlib.sha256(data).hexdigest()
            record["size"] = len(data)
    file_index = FileIndex(
        files=tuple(
            FileIndexEntry(
                path=path,
                sha256=hashlib.sha256(data).hexdigest(),
                size=len(data),
            )
            for path, data in sorted(payloads.items())
            if path not in {BUNDLE_FILES_MEMBER, BUNDLE_MANIFEST_MEMBER}
        )
    )
    index_bytes = file_index.to_json_bytes()
    bundle_manifest["file_index"]["sha256"] = hashlib.sha256(index_bytes).hexdigest()
    payloads[BUNDLE_FILES_MEMBER] = index_bytes
    payloads[BUNDLE_MANIFEST_MEMBER] = canonical_json_bytes(bundle_manifest)
    _rewrite_bundle(source, destination, replacements=payloads)


def test_create_verify_and_inspect_are_reproducible_and_secret_free(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    project = _write_project(tmp_path / "project")
    secret_marker = "-".join(("bundle", "secret", "marker", "43b9"))
    monkeypatch.setenv("FLOW_TEST_SECRET", secret_marker)
    first = tmp_path / "first.flowbundle"
    second = tmp_path / "second.flowbundle"

    _create(project, first)
    _create(project, second)

    assert first.read_bytes() == second.read_bytes()
    assert secret_marker.encode("utf-8") not in first.read_bytes()
    inspection = verify_bundle(first)
    assert inspection.manifest.project_name == "demo"
    assert [entry.name for entry in inspection.manifest.entries] == ["cleanup", "main"]
    assert inspection.file_index.files[0].path == "entries/flows/cleanup.flow"
    assert BundleInspection.from_dict(inspection.to_dict()) == inspection
    assert inspect_bundle(first).to_dict() == inspection.to_dict()
    assert not (tmp_path / "extract").exists()
    with zipfile.ZipFile(first) as archive:
        infos = archive.infolist()
        assert [info.filename for info in infos] == sorted(info.filename for info in infos)
        assert all(info.compress_type == zipfile.ZIP_STORED for info in infos)
        assert all(info.date_time == FIXED_ZIP_DATE_TIME for info in infos)
        assert all(info.external_attr == REGULAR_FILE_MODE << 16 for info in infos)


def test_bundle_refuses_overwrite_unless_replacement_is_explicit(tmp_path: Path) -> None:
    project = _write_project(tmp_path / "project")
    output = tmp_path / "demo.flowbundle"
    _create(project, output)
    original = output.read_bytes()

    with pytest.raises(BundleCreationError, match="already exists"):
        _create(project, output)

    _create(project, output, replace=True)
    assert output.read_bytes() == original


def test_create_rejects_a_stale_project_lock(tmp_path: Path) -> None:
    project = _write_project(tmp_path / "project")
    project["main"].write_text('print "changed"\n', encoding="utf-8")

    with pytest.raises(BundleCreationError, match="project lock is stale"):
        _create(project, tmp_path / "stale.flowbundle")


def test_bundle_uses_the_selected_profile_metadata(tmp_path: Path) -> None:
    project = _write_project(tmp_path / "project")
    release_extension = project["root"] / "flow.release.extensions.lock.json"
    release_extension.write_text(
        ExtensionLock(flow_version="2.2.0a1", extensions=()).to_json(),
        encoding="utf-8",
    )
    release_policy = project["root"] / "flow.release.policy.toml"
    release_policy.write_text('[policy]\nschema_version = "1.0"\n', encoding="utf-8")
    project["manifest"].write_text(
        project["manifest"].read_text(encoding="utf-8")
        + """
[profiles.release]

[profiles.release.extensions]
lockfile = "flow.release.extensions.lock.json"
sources = []

[profiles.release.policy]
path = "flow.release.policy.toml"
""",
        encoding="utf-8",
    )
    lock = expected_project_lock(
        resolve_project_selection(
            start=project["root"],
            profile="release",
            require_project=True,
        ),
        flow_version="2.2.0a1",
    )
    incomplete_lock = lock.to_dict()
    incomplete_lock.pop("profiles")
    project["project_lock"].write_bytes(canonical_json_bytes(incomplete_lock))
    with pytest.raises(BundleCreationError, match="project lock is stale"):
        create_bundle(
            project["root"],
            project["manifest"],
            project["project_lock"],
            output=tmp_path / "incomplete-profile-lock.flowbundle",
            profile="release",
        )
    project["project_lock"].write_bytes(lock.to_json_bytes())
    output = tmp_path / "release.flowbundle"

    create_bundle(
        project["root"],
        project["manifest"],
        project["project_lock"],
        output=output,
        profile="release",
    )

    inspection = verify_bundle(output)
    assert inspection.manifest.profile == "release"
    assert inspection.manifest.extension_lock is not None
    assert inspection.manifest.extension_lock.path == "flow.release.extensions.lock.json"
    assert inspection.manifest.policy is not None
    assert inspection.manifest.policy.path == "flow.release.policy.toml"


def test_bundle_accepts_a_manifest_declared_json_policy(tmp_path: Path) -> None:
    """Bundle policy parsing must match the TOML-or-JSON project policy contract."""

    project = _write_project(tmp_path / "project")
    json_policy = project["root"] / "flow.policy.json"
    json_policy.write_bytes(canonical_json_bytes({"policy": {"schema_version": "1.0"}}))
    project["manifest"].write_text(
        project["manifest"].read_text(encoding="utf-8").replace(
            'path = "flow.policy.toml"',
            'path = "flow.policy.json"',
        ),
        encoding="utf-8",
    )
    lock = create_project_lock(
        flow_version="2.2.0a1",
        project_name="demo",
        project_version="0.1.0",
        manifest_path="flow.toml",
        manifest_bytes=project["manifest"].read_bytes(),
        entries={
            "cleanup": ("flows/cleanup.flow", project["cleanup"].read_bytes()),
            "main": ("flows/main.flow", project["main"].read_bytes()),
        },
        extension_lock_path="flow.extensions.lock.json",
        extension_lock_bytes=project["extension_lock"].read_bytes(),
        policy_path="flow.policy.json",
        policy_bytes=json_policy.read_bytes(),
    )
    project["project_lock"].write_bytes(lock.to_json_bytes())

    output = tmp_path / "json-policy.flowbundle"
    create_bundle(
        project["root"],
        project["manifest"],
        project["project_lock"],
        output=output,
    )
    assert verify_bundle(output).manifest.policy is not None


@pytest.mark.parametrize(
    ("name", "content", "mode", "compression"),
    [
        ("../escape", b"x", REGULAR_FILE_MODE, zipfile.ZIP_STORED),
        ("FLOW.TOML", b"x", REGULAR_FILE_MODE, zipfile.ZIP_STORED),
        ("symlink", b"x", stat.S_IFLNK | 0o777, zipfile.ZIP_STORED),
        ("compressed", b"x" * 1024, REGULAR_FILE_MODE, zipfile.ZIP_DEFLATED),
    ],
)
def test_verifier_rejects_unsafe_member_metadata(
    tmp_path: Path,
    name: str,
    content: bytes,
    mode: int,
    compression: int,
) -> None:
    project = _write_project(tmp_path / "project")
    source = tmp_path / "valid.flowbundle"
    attack = tmp_path / "attack.flowbundle"
    _create(project, source)

    _rewrite_bundle(source, attack, extra=(name, content, mode, compression))

    with pytest.raises(BundleVerificationError):
        verify_bundle(attack)


def test_verifier_rejects_duplicate_missing_and_tampered_payloads(tmp_path: Path) -> None:
    project = _write_project(tmp_path / "project")
    source = tmp_path / "valid.flowbundle"
    _create(project, source)

    duplicate = tmp_path / "duplicate.flowbundle"
    with pytest.warns(UserWarning, match="Duplicate name"):
        _rewrite_bundle(
            source,
            duplicate,
            extra=("flow.toml", b"x", REGULAR_FILE_MODE, zipfile.ZIP_STORED),
        )
    with pytest.raises(BundleVerificationError, match="duplicate"):
        verify_bundle(duplicate)

    missing = tmp_path / "missing.flowbundle"
    _rewrite_bundle(source, missing, remove={BUNDLE_FILES_MEMBER})
    with pytest.raises(BundleVerificationError, match="missing"):
        verify_bundle(missing)

    tampered_source = tmp_path / "tampered-source.flowbundle"
    _rewrite_bundle(
        source,
        tampered_source,
        replacements={ENTRY_MEMBER_PREFIX + "flows/main.flow": b'print "tampered"\n'},
    )
    with pytest.raises(BundleVerificationError, match="digest"):
        verify_bundle(tampered_source)


def test_verifier_rejects_a_canonical_but_inconsistent_bundle_manifest(tmp_path: Path) -> None:
    project = _write_project(tmp_path / "project")
    source = tmp_path / "valid.flowbundle"
    attack = tmp_path / "manifest-tamper.flowbundle"
    _create(project, source)
    with zipfile.ZipFile(source) as archive:
        raw_manifest = archive.read(BUNDLE_MANIFEST_MEMBER)
    changed = json.loads(raw_manifest)
    changed["project"]["name"] = "other"
    _rewrite_bundle(
        source,
        attack,
        replacements={BUNDLE_MANIFEST_MEMBER: canonical_json_bytes(changed)},
    )

    with pytest.raises(BundleVerificationError, match="identity"):
        verify_bundle(attack)


@pytest.mark.parametrize(
    ("member_attribute", "archive_comment"),
    [
        (("date_time", (1980, 1, 1, 0, 0, 2)), None),
        (("create_system", 0), None),
        (("external_attr", (stat.S_IFREG | 0o600) << 16), None),
        (("internal_attr", 1), None),
        (None, b"untrusted archive comment"),
    ],
)
def test_verifier_rejects_untrusted_zip_metadata(
    tmp_path: Path,
    member_attribute: tuple[str, object] | None,
    archive_comment: bytes | None,
) -> None:
    """Archive header metadata is part of the deterministic bundle contract."""

    project = _write_project(tmp_path / "project")
    source = tmp_path / "valid.flowbundle"
    attack = tmp_path / "metadata-attack.flowbundle"
    _create(project, source)

    _rewrite_bundle(
        source,
        attack,
        member_attribute=member_attribute,
        archive_comment=archive_comment,
    )

    with pytest.raises(BundleVerificationError):
        verify_bundle(attack)


def test_verifier_rejects_noncanonical_metadata_and_inconsistent_file_index(
    tmp_path: Path,
) -> None:
    """Metadata parsing cannot be bypassed by recomputing the manifest hash."""

    project = _write_project(tmp_path / "project")
    source = tmp_path / "valid.flowbundle"
    _create(project, source)
    with zipfile.ZipFile(source) as archive:
        raw_manifest = json.loads(archive.read(BUNDLE_MANIFEST_MEMBER))
        raw_index = json.loads(archive.read(BUNDLE_FILES_MEMBER))

    noncanonical = tmp_path / "noncanonical-manifest.flowbundle"
    _rewrite_bundle(
        source,
        noncanonical,
        replacements={
            BUNDLE_MANIFEST_MEMBER: json.dumps(raw_manifest, indent=2).encode("utf-8")
        },
    )
    with pytest.raises(BundleVerificationError, match="canonical JSON"):
        verify_bundle(noncanonical)

    duplicate_key = tmp_path / "duplicate-key-manifest.flowbundle"
    _rewrite_bundle(
        source,
        duplicate_key,
        replacements={
            BUNDLE_MANIFEST_MEMBER: (
                b'{"schema_version":"1.0","schema_version":"1.0"}\n'
            )
        },
    )
    with pytest.raises(BundleVerificationError, match="not valid JSON"):
        verify_bundle(duplicate_key)

    files = tuple(FileIndexEntry.from_dict(item) for item in raw_index["files"])
    missing_record = tmp_path / "missing-index-record.flowbundle"
    _rewrite_with_file_index(
        source,
        missing_record,
        FileIndex(files=tuple(item for item in files if item.path != "flow.policy.toml")),
    )
    with pytest.raises(BundleVerificationError, match="declare exactly"):
        verify_bundle(missing_record)

    extra_record = tmp_path / "extra-index-record.flowbundle"
    _rewrite_with_file_index(
        source,
        extra_record,
        FileIndex(
            files=tuple(
                sorted(
                    (*files, FileIndexEntry(path="extra.txt", sha256="a" * 64, size=0)),
                    key=lambda item: item.path,
                )
            )
        ),
    )
    with pytest.raises(BundleVerificationError, match="declare exactly"):
        verify_bundle(extra_record)


def test_verifier_rejects_self_consistent_tampered_embedded_artifacts(tmp_path: Path) -> None:
    """Public rehashing cannot make invalid metadata or stale evidence trusted."""

    project = _write_project(tmp_path / "project")
    source = tmp_path / "valid.flowbundle"
    _create(project, source)

    invalid_policy = tmp_path / "invalid-policy.flowbundle"
    _rewrite_with_reindexed_payloads(
        source,
        invalid_policy,
        {"flow.policy.toml": b'[policy]\nschema_version = "9.0"\n'},
    )
    with pytest.raises(BundleVerificationError, match="policy is malformed"):
        verify_bundle(invalid_policy)

    invalid_extension_lock = tmp_path / "invalid-extension-lock.flowbundle"
    _rewrite_with_reindexed_payloads(
        source,
        invalid_extension_lock,
        {"flow.extensions.lock.json": b"{}\n"},
    )
    with pytest.raises(BundleVerificationError, match="extension lock is malformed"):
        verify_bundle(invalid_extension_lock)

    tampered_manifest = tmp_path / "tampered-flow-manifest.flowbundle"
    _rewrite_with_reindexed_payloads(
        source,
        tampered_manifest,
        {MANIFEST_MEMBER: project["manifest"].read_bytes() + b"\n# tampered\n"},
    )
    with pytest.raises(BundleVerificationError, match="project lock manifest digest"):
        verify_bundle(tampered_manifest)

    noncanonical_lock = tmp_path / "noncanonical-project-lock.flowbundle"
    _rewrite_with_reindexed_payloads(
        source,
        noncanonical_lock,
        {"flow.project.lock.json": b'{ "schema_version": "1.0" }\n'},
    )
    with pytest.raises(BundleVerificationError, match="project lock is not canonical JSON"):
        verify_bundle(noncanonical_lock)


def test_verifier_rejects_semantic_bundle_manifest_tampering(tmp_path: Path) -> None:
    """A canonical bundle manifest must agree with the embedded project and lock."""

    project = _write_project(tmp_path / "project")
    source = tmp_path / "valid.flowbundle"
    _create(project, source)
    with zipfile.ZipFile(source) as archive:
        raw_manifest = json.loads(archive.read(BUNDLE_MANIFEST_MEMBER))

    bad_profile = dict(raw_manifest)
    bad_profile["profile"] = "release"
    profile_attack = tmp_path / "profile-attack.flowbundle"
    _rewrite_bundle(
        source,
        profile_attack,
        replacements={BUNDLE_MANIFEST_MEMBER: canonical_json_bytes(bad_profile)},
    )
    with pytest.raises(BundleVerificationError, match=r"profile does not match flow\.toml"):
        verify_bundle(profile_attack)

    bad_version = dict(raw_manifest)
    bad_version["flow_version"] = "9.9.9"
    version_attack = tmp_path / "version-attack.flowbundle"
    _rewrite_bundle(
        source,
        version_attack,
        replacements={BUNDLE_MANIFEST_MEMBER: canonical_json_bytes(bad_version)},
    )
    with pytest.raises(BundleVerificationError, match="Flow version does not match"):
        verify_bundle(version_attack)

    bad_exclusions = dict(raw_manifest)
    bad_exclusions["exclusions"] = {
        "extension_code": False,
        "resolved_secrets": True,
    }
    exclusions_attack = tmp_path / "exclusions-attack.flowbundle"
    _rewrite_bundle(
        source,
        exclusions_attack,
        replacements={BUNDLE_MANIFEST_MEMBER: canonical_json_bytes(bad_exclusions)},
    )
    with pytest.raises(BundleVerificationError, match="must exclude extension code"):
        verify_bundle(exclusions_attack)


def test_create_rejects_cross_project_and_alias_entry_substitution(tmp_path: Path) -> None:
    """Creation only accepts each manifest-declared source at its exact identity."""

    project = _write_project(tmp_path / "project")
    outside = tmp_path / "outside.flow"
    outside.write_text('print "outside"\n', encoding="utf-8")
    with pytest.raises(BundleCreationError, match="escapes the project root"):
        create_bundle(
            project["root"],
            project["manifest"],
            project["project_lock"],
            {"cleanup": project["cleanup"], "main": outside},
            output=tmp_path / "outside.flowbundle",
        )

    alias = project["root"] / "flows" / "alias.flow"
    alias.write_text(project["main"].read_text(encoding="utf-8"), encoding="utf-8")
    with pytest.raises(BundleCreationError, match="does not match its declared project path"):
        create_bundle(
            project["root"],
            project["manifest"],
            project["project_lock"],
            {"cleanup": project["cleanup"], "main": alias},
            output=tmp_path / "alias.flowbundle",
        )


def test_public_file_index_round_trip_is_canonical() -> None:
    entry = FileIndexEntry(path="entries/flows/main.flow", sha256="a" * 64, size=4)
    index = FileIndex(files=(entry,))

    assert FileIndex.from_dict(index.to_dict()) == index
    assert (
        index.to_json()
        == '{"files":[{"path":"entries/flows/main.flow","sha256":"'
        + "a" * 64
        + '","size":4}],"schema_version":"1.0"}\n'
    )
