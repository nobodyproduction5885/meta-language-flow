from __future__ import annotations

import hashlib
import io
import os
import stat
import tarfile
import unicodedata
import zipfile
from pathlib import Path

import pytest

from flow import archive, runtime


def _source_tree(root: Path) -> Path:
    source = root / "source"
    (source / "nested").mkdir(parents=True)
    (source / "nested" / "item.txt").write_text("hello", encoding="utf-8")
    (source / "empty.txt").write_bytes(b"")
    (source / "café.txt").write_text("public", encoding="utf-8")
    return source


def _tree(root: Path) -> dict[str, bytes]:
    return {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.mark.parametrize("kind", ["zip", "tar", "tar-gz", "tar-bz2", "tar-xz"])
def test_archive_creation_is_deterministic_and_round_trips_exact_tree(
    tmp_path: Path, kind: str
) -> None:
    source = _source_tree(tmp_path)
    first = tmp_path / f"first.{kind}"
    second = tmp_path / f"second.{kind}"
    extracted = tmp_path / f"extract-{kind}"

    if kind == "zip":
        runtime.zip_create(str(first), str(source))
        runtime.zip_create(str(second), str(source))
        runtime.zip_extract(str(first), str(extracted))
        expected = _tree(source)
    else:
        compression = {"tar": "", "tar-gz": "gz", "tar-bz2": "bz2", "tar-xz": "xz"}[kind]
        runtime.tar_create(str(first), str(source), compression)  # type: ignore[arg-type]
        runtime.tar_create(str(second), str(source), compression)  # type: ignore[arg-type]
        runtime.tar_extract(str(first), str(extracted))
        expected = {f"source/{name}": data for name, data in _tree(source).items()}

    assert _sha256(first) == _sha256(second)
    assert _tree(extracted) == expected


@pytest.mark.parametrize(
    "name",
    [
        "../outside.txt",
        "/absolute.txt",
        "C:/drive.txt",
        "//server/share.txt",
        "ambiguous\\path.txt",
        unicodedata.normalize("NFD", "café.txt"),
        "NUL.txt",
    ],
)
def test_zip_rejects_nonportable_names_without_exposing_a_destination(
    tmp_path: Path, name: str
) -> None:
    path = tmp_path / "hostile.zip"
    destination = tmp_path / "output"
    with zipfile.ZipFile(path, "w") as archive_file:
        archive_file.writestr("safe.txt", "safe")
        archive_file.writestr(name, "hostile")
    if "\\" in name:
        # ZipInfo normalizes backslashes while writing on Windows. Replace both
        # equal-length local and central directory names to model hostile bytes.
        path.write_bytes(path.read_bytes().replace(name.replace("\\", "/").encode(), name.encode()))

    with pytest.raises(archive.ArchiveError, match=r"portable|ambiguous"):
        runtime.zip_extract(str(path), str(destination))

    assert not destination.exists()
    assert not (tmp_path / "outside.txt").exists()


@pytest.mark.parametrize("names", [("same.txt", "same.txt"), ("A.txt", "a.txt")])
def test_zip_rejects_duplicate_and_casefold_colliding_names(
    tmp_path: Path, names: tuple[str, str]
) -> None:
    path = tmp_path / "collision.zip"
    with zipfile.ZipFile(path, "w") as archive_file:
        archive_file.writestr(names[0], "first")
        archive_file.writestr(names[1], "second")

    with pytest.raises(archive.ArchiveError, match=r"duplicate|colliding"):
        runtime.zip_extract(str(path), str(tmp_path / "output"))


def test_zip_rejects_links_special_entries_and_unsupported_compression(tmp_path: Path) -> None:
    for label, mode, compression in (
        ("symlink", stat.S_IFLNK | 0o777, zipfile.ZIP_STORED),
        ("device", stat.S_IFCHR | 0o600, zipfile.ZIP_STORED),
        ("compression", stat.S_IFREG | 0o644, zipfile.ZIP_BZIP2),
    ):
        path = tmp_path / f"{label}.zip"
        info = zipfile.ZipInfo("entry")
        info.create_system = 3
        info.external_attr = mode << 16
        info.compress_type = compression
        with zipfile.ZipFile(path, "w") as archive_file:
            archive_file.writestr(info, "payload")
        with pytest.raises(archive.ArchiveError):
            runtime.zip_extract(str(path), str(tmp_path / f"output-{label}"))


def test_zip_enforces_count_size_aggregate_and_compression_limits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(archive, "MAX_ARCHIVE_MEMBER_COUNT", 2)
    count_path = tmp_path / "count.zip"
    with zipfile.ZipFile(count_path, "w") as archive_file:
        for index in range(3):
            archive_file.writestr(f"{index}.txt", "x")
    with pytest.raises(archive.ArchiveError, match="member-count"):
        runtime.zip_extract(str(count_path), str(tmp_path / "count"))

    monkeypatch.setattr(archive, "MAX_ARCHIVE_MEMBER_COUNT", 256)
    monkeypatch.setattr(archive, "MAX_ARCHIVE_MEMBER_SIZE", 3)
    size_path = tmp_path / "size.zip"
    with zipfile.ZipFile(size_path, "w") as archive_file:
        archive_file.writestr("large.txt", "xxxx")
    with pytest.raises(archive.ArchiveError, match="size limit"):
        runtime.zip_extract(str(size_path), str(tmp_path / "size"))

    monkeypatch.setattr(archive, "MAX_ARCHIVE_MEMBER_SIZE", 16)
    monkeypatch.setattr(archive, "MAX_ARCHIVE_TOTAL_SIZE", 5)
    aggregate_path = tmp_path / "aggregate.zip"
    with zipfile.ZipFile(aggregate_path, "w") as archive_file:
        archive_file.writestr("one.txt", "xxx")
        archive_file.writestr("two.txt", "xxx")
    with pytest.raises(archive.ArchiveError, match="aggregate"):
        runtime.zip_extract(str(aggregate_path), str(tmp_path / "aggregate"))

    monkeypatch.setattr(archive, "MAX_ARCHIVE_TOTAL_SIZE", 64)
    monkeypatch.setattr(archive, "MAX_ARCHIVE_COMPRESSION_RATIO", 1)
    ratio_path = tmp_path / "ratio.zip"
    with zipfile.ZipFile(ratio_path, "w", compression=zipfile.ZIP_DEFLATED) as archive_file:
        archive_file.writestr("ratio.txt", "x" * 64)
    with pytest.raises(archive.ArchiveError, match="compression-ratio"):
        runtime.zip_extract(str(ratio_path), str(tmp_path / "ratio"))


def _write_tar_member(path: Path, info: tarfile.TarInfo, data: bytes = b"") -> None:
    with tarfile.open(path, "w") as archive_file:
        if info.isfile():
            info.size = len(data)
            archive_file.addfile(info, io.BytesIO(data))
        else:
            archive_file.addfile(info)


@pytest.mark.parametrize(
    "name",
    ["../outside.txt", "/absolute.txt", "C:/drive.txt", "//server/share", "bad\\name"],
)
def test_tar_rejects_nonportable_names_without_partial_output(tmp_path: Path, name: str) -> None:
    path = tmp_path / "hostile.tar"
    with tarfile.open(path, "w") as archive_file:
        safe = tarfile.TarInfo("safe.txt")
        safe.size = 4
        archive_file.addfile(safe, io.BytesIO(b"safe"))
        hostile = tarfile.TarInfo(name)
        hostile.size = 7
        archive_file.addfile(hostile, io.BytesIO(b"hostile"))

    destination = tmp_path / "output"
    with pytest.raises(archive.ArchiveError, match="portable"):
        runtime.tar_extract(str(path), str(destination))
    assert not destination.exists()
    assert not (tmp_path / "outside.txt").exists()


@pytest.mark.parametrize(
    ("member_type", "linkname"),
    [
        (tarfile.SYMTYPE, "target"),
        (tarfile.LNKTYPE, "target"),
        (tarfile.FIFOTYPE, ""),
        (tarfile.CHRTYPE, ""),
        (tarfile.BLKTYPE, ""),
    ],
)
def test_tar_rejects_links_and_special_entries(
    tmp_path: Path, member_type: bytes, linkname: str
) -> None:
    path = tmp_path / f"special-{member_type!r}.tar"
    info = tarfile.TarInfo("entry")
    info.type = member_type
    info.linkname = linkname
    _write_tar_member(path, info)

    with pytest.raises(archive.ArchiveError, match=r"link|special"):
        runtime.tar_extract(str(path), str(tmp_path / "output"))


def test_tar_rejects_collisions_count_and_size_limits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    collision = tmp_path / "collision.tar"
    with tarfile.open(collision, "w") as archive_file:
        for name in ("A.txt", "a.txt"):
            info = tarfile.TarInfo(name)
            info.size = 1
            archive_file.addfile(info, io.BytesIO(b"x"))
    with pytest.raises(archive.ArchiveError, match=r"duplicate|colliding"):
        runtime.tar_extract(str(collision), str(tmp_path / "collision-output"))

    monkeypatch.setattr(archive, "MAX_ARCHIVE_MEMBER_COUNT", 1)
    count = tmp_path / "count.tar"
    with tarfile.open(count, "w") as archive_file:
        for name in ("one", "two"):
            info = tarfile.TarInfo(name)
            info.size = 1
            archive_file.addfile(info, io.BytesIO(b"x"))
    with pytest.raises(archive.ArchiveError, match="member-count"):
        runtime.tar_extract(str(count), str(tmp_path / "count-output"))

    monkeypatch.setattr(archive, "MAX_ARCHIVE_MEMBER_COUNT", 256)
    monkeypatch.setattr(archive, "MAX_ARCHIVE_MEMBER_SIZE", 2)
    size = tmp_path / "size.tar"
    info = tarfile.TarInfo("large")
    _write_tar_member(size, info, b"xxx")
    with pytest.raises(archive.ArchiveError, match="size limit"):
        runtime.tar_extract(str(size), str(tmp_path / "size-output"))


def test_invalid_or_mutated_archives_and_nonempty_destinations_are_preserved(
    tmp_path: Path,
) -> None:
    invalid_zip = tmp_path / "invalid.zip"
    invalid_zip.write_bytes(b"not a ZIP")
    with pytest.raises(archive.ArchiveError, match="cannot be opened"):
        runtime.zip_extract(str(invalid_zip), str(tmp_path / "invalid-output"))

    invalid_tar = tmp_path / "invalid.tar"
    invalid_tar.write_bytes(b"not a TAR")
    with pytest.raises(archive.ArchiveError, match="cannot be opened"):
        runtime.tar_extract(str(invalid_tar), str(tmp_path / "invalid-tar-output"))

    valid = tmp_path / "valid.zip"
    payload = b"known-public-payload"
    with zipfile.ZipFile(valid, "w", compression=zipfile.ZIP_STORED) as archive_file:
        archive_file.writestr("payload.txt", payload)
    valid.write_bytes(valid.read_bytes().replace(payload, b"known-public-payloae"))
    with pytest.raises(archive.ArchiveError):
        runtime.zip_extract(str(valid), str(tmp_path / "mutated-output"))
    assert not (tmp_path / "mutated-output").exists()

    source = _source_tree(tmp_path / "source-parent")
    clean = tmp_path / "clean.zip"
    runtime.zip_create(str(clean), str(source))
    destination = tmp_path / "existing"
    destination.mkdir()
    sentinel = destination / "sentinel.txt"
    sentinel.write_text("preserve", encoding="utf-8")
    with pytest.raises(archive.ArchiveError, match="empty directory"):
        runtime.zip_extract(str(clean), str(destination))
    assert sentinel.read_text(encoding="utf-8") == "preserve"


def _write_simple_zip(path: Path) -> None:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as archive_file:
        archive_file.writestr("payload.txt", "public")


def _archive_work_paths(parent: Path) -> list[Path]:
    return sorted(path for path in parent.iterdir() if path.name.startswith(".flow-archive-"))


def test_absent_archive_destination_publication_failure_exposes_nothing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "valid.zip"
    destination = tmp_path / "output"
    _write_simple_zip(path)

    def fail_publication(_source: Path, _destination: Path) -> None:
        raise PermissionError("injected publication failure")

    monkeypatch.setattr(archive, "_rename_directory", fail_publication)

    with pytest.raises(archive.ArchiveError, match="cannot be published"):
        runtime.zip_extract(str(path), str(destination))

    assert not destination.exists()
    assert _archive_work_paths(tmp_path) == []


@pytest.mark.parametrize("failure", ["allocate", "move"])
def test_existing_empty_archive_destination_preservation_failure_keeps_destination(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    failure: str,
) -> None:
    path = tmp_path / "valid.zip"
    destination = tmp_path / "output"
    destination.mkdir()
    _write_simple_zip(path)

    if failure == "allocate":

        def fail_allocation(_parent: Path) -> Path:
            raise PermissionError("injected backup allocation failure")

        monkeypatch.setattr(archive, "_allocate_backup_path", fail_allocation)
    else:
        original_rename = archive._rename_directory

        def fail_backup_move(source: Path, target: Path) -> None:
            if source == destination:
                raise PermissionError("injected backup move failure")
            original_rename(source, target)

        monkeypatch.setattr(archive, "_rename_directory", fail_backup_move)

    with pytest.raises(archive.ArchiveError, match="cannot be preserved"):
        runtime.zip_extract(str(path), str(destination))

    assert destination.is_dir()
    assert list(destination.iterdir()) == []
    assert _archive_work_paths(tmp_path) == []


def test_existing_empty_archive_destination_is_restored_after_publication_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "valid.zip"
    destination = tmp_path / "output"
    destination.mkdir()
    _write_simple_zip(path)
    original_rename = archive._rename_directory
    calls = 0

    def fail_stage_publication(source: Path, target: Path) -> None:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise PermissionError("injected stage publication failure")
        original_rename(source, target)

    monkeypatch.setattr(archive, "_rename_directory", fail_stage_publication)

    with pytest.raises(archive.ArchiveError, match="cannot be published"):
        runtime.zip_extract(str(path), str(destination))

    assert calls == 3
    assert destination.is_dir()
    assert list(destination.iterdir()) == []
    assert _archive_work_paths(tmp_path) == []


def test_existing_empty_archive_destination_retains_backup_when_recovery_fails(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "valid.zip"
    destination = tmp_path / "output"
    destination.mkdir()
    _write_simple_zip(path)
    original_rename = archive._rename_directory
    calls = 0

    def fail_publication_and_recovery(source: Path, target: Path) -> None:
        nonlocal calls
        calls += 1
        if calls >= 2:
            raise PermissionError("injected publication or recovery failure")
        original_rename(source, target)

    monkeypatch.setattr(archive, "_rename_directory", fail_publication_and_recovery)

    with pytest.raises(archive.ArchiveError, match=r"recovery failed.*prior destination retained"):
        runtime.zip_extract(str(path), str(destination))

    backups = [
        path
        for path in _archive_work_paths(tmp_path)
        if path.name.startswith(".flow-archive-backup-")
    ]
    assert calls == 3
    assert not destination.exists()
    assert len(backups) == 1
    assert backups[0].is_dir()
    assert list(backups[0].iterdir()) == []
    backups[0].rmdir()
    assert _archive_work_paths(tmp_path) == []


def test_existing_empty_archive_destination_success_removes_backup_and_stage(
    tmp_path: Path,
) -> None:
    path = tmp_path / "valid.zip"
    destination = tmp_path / "output"
    destination.mkdir()
    _write_simple_zip(path)

    runtime.zip_extract(str(path), str(destination))

    assert (destination / "payload.txt").read_text(encoding="utf-8") == "public"
    assert _archive_work_paths(tmp_path) == []


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="symlinks are unavailable")
def test_archive_extraction_rejects_symlink_or_reparse_destination(tmp_path: Path) -> None:
    path = tmp_path / "valid.zip"
    target = tmp_path / "target"
    destination = tmp_path / "output"
    target.mkdir()
    _write_simple_zip(path)
    try:
        destination.symlink_to(target, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"directory symlink creation unavailable: {type(exc).__name__}")

    with pytest.raises(archive.ArchiveError, match="absent or an empty directory"):
        runtime.zip_extract(str(path), str(destination))

    assert list(target.iterdir()) == []
    assert _archive_work_paths(tmp_path) == []


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="symlinks are unavailable")
def test_archive_creation_rejects_source_symlinks(tmp_path: Path) -> None:
    source = _source_tree(tmp_path)
    try:
        (source / "link.txt").symlink_to(source / "empty.txt")
    except OSError as exc:
        pytest.skip(f"symlink creation unavailable: {type(exc).__name__}")

    with pytest.raises(archive.ArchiveError, match="link"):
        runtime.zip_create(str(tmp_path / "link.zip"), str(source))
    with pytest.raises(archive.ArchiveError, match="link"):
        runtime.tar_create(str(tmp_path / "link.tar"), str(source), "")


@pytest.mark.parametrize("kind", ["zip", "tar"])
def test_archive_creation_rejects_same_size_source_substitution_after_validation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    kind: str,
) -> None:
    source = _source_tree(tmp_path)
    target = source / "nested" / "item.txt"
    replacement = tmp_path / "replacement.txt"
    replacement.write_bytes(b"other")
    original_source_entries = archive._source_entries

    def substitute_after_validation(
        source_path: str, *, include_root: bool
    ) -> tuple[archive._SourceEntry, ...]:
        entries = original_source_entries(source_path, include_root=include_root)
        os.replace(replacement, target)
        return entries

    monkeypatch.setattr(archive, "_source_entries", substitute_after_validation)
    output = tmp_path / f"substituted.{kind}"

    with pytest.raises(archive.ArchiveError, match=r"changed|identity"):
        if kind == "zip":
            runtime.zip_create(str(output), str(source))
        else:
            runtime.tar_create(str(output), str(source), "")

    assert not output.exists()


def test_tar_extraction_detects_or_prevents_same_size_mutation_after_validation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "mutable.tar"
    destination = tmp_path / "mutated-output"
    payload = b"validated-content"
    replacement = b"substitut-content"
    assert len(payload) == len(replacement)
    info = tarfile.TarInfo("payload.txt")
    _write_tar_member(path, info, payload)
    original_tar_members = archive._tar_members

    def mutate_after_validation(
        archive_file: tarfile.TarFile, archive_size: int
    ) -> tuple[archive._ArchiveMember, ...]:
        members = original_tar_members(archive_file, archive_size)
        original = path.read_bytes()
        mutated = original.replace(payload, replacement)
        assert mutated != original
        try:
            path.write_bytes(mutated)
        except OSError as exc:
            pytest.skip(f"opened TAR handle prevents mutation: {type(exc).__name__}")
        return members

    monkeypatch.setattr(archive, "_tar_members", mutate_after_validation)

    try:
        runtime.tar_extract(str(path), str(destination))
    except archive.ArchiveError as exc:
        assert "changed" in str(exc) or "mutat" in str(exc)
        assert not destination.exists()
    else:
        assert (destination / "payload.txt").read_bytes() == payload


def test_zip_extraction_uses_opened_archive_when_path_is_substituted(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "selected.zip"
    replacement = tmp_path / "replacement.zip"
    destination = tmp_path / "output"
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as archive_file:
        archive_file.writestr("payload.txt", "validated")
    with zipfile.ZipFile(replacement, "w", compression=zipfile.ZIP_STORED) as archive_file:
        archive_file.writestr("payload.txt", "substitute")
    original_zip_members = archive._zip_members

    def substitute_path(
        archive_file: zipfile.ZipFile,
    ) -> tuple[archive._ArchiveMember, ...]:
        members = original_zip_members(archive_file)
        try:
            os.replace(replacement, path)
        except OSError:
            pass  # The opened-handle sharing mode prevented substitution.
        return members

    monkeypatch.setattr(archive, "_zip_members", substitute_path)

    runtime.zip_extract(str(path), str(destination))

    assert (destination / "payload.txt").read_text(encoding="utf-8") == "validated"


def test_tar_extraction_uses_opened_archive_when_path_is_substituted(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "selected.tar"
    replacement = tmp_path / "replacement.tar"
    destination = tmp_path / "output"
    selected_info = tarfile.TarInfo("payload.txt")
    replacement_info = tarfile.TarInfo("payload.txt")
    _write_tar_member(path, selected_info, b"validated")
    _write_tar_member(replacement, replacement_info, b"substitute")
    original_tar_members = archive._tar_members

    def substitute_path(
        archive_file: tarfile.TarFile, archive_size: int
    ) -> tuple[archive._ArchiveMember, ...]:
        members = original_tar_members(archive_file, archive_size)
        try:
            os.replace(replacement, path)
        except OSError:
            pass  # The opened-handle sharing mode prevented substitution.
        return members

    monkeypatch.setattr(archive, "_tar_members", substitute_path)

    runtime.tar_extract(str(path), str(destination))

    assert (destination / "payload.txt").read_text(encoding="utf-8") == "validated"
