"""Deterministic, bounded ZIP and TAR creation and extraction helpers."""

from __future__ import annotations

import bz2
import gzip
import lzma
import os
import shutil
import stat
import tarfile
import tempfile
import unicodedata
import zipfile
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import BinaryIO, Final, Literal, Protocol, cast

from .portability import PortabilityError, path_identity

MAX_ARCHIVE_MEMBER_COUNT: Final = 256
MAX_ARCHIVE_MEMBER_SIZE: Final = 16 * 1024 * 1024
MAX_ARCHIVE_TOTAL_SIZE: Final = 64 * 1024 * 1024
MAX_ARCHIVE_COMPRESSION_RATIO: Final = 100
ARCHIVE_COPY_CHUNK_SIZE: Final = 64 * 1024
FIXED_ZIP_DATE_TIME: Final = (1980, 1, 1, 0, 0, 0)
REGULAR_FILE_MODE: Final = stat.S_IFREG | 0o644
DIRECTORY_MODE: Final = stat.S_IFDIR | 0o755

CompressionMode = Literal["gz", "bz2", "xz", ""]


class ArchiveError(ValueError):
    """A bounded generic-archive validation or publication failure."""


class _BinaryReader(Protocol):
    def read(self, size: int = -1, /) -> bytes: ...


class _BinaryWriter(Protocol):
    def write(self, data: bytes, /) -> object: ...


@dataclass(frozen=True)
class _SourceEntry:
    name: str
    path: Path
    size: int
    is_dir: bool
    identity: _SourceIdentity | None = None


@dataclass(frozen=True)
class _SourceIdentity:
    device: int
    inode: int
    file_type: int
    size: int
    modified_ns: int
    changed_ns: int
    reparse: bool


@dataclass(frozen=True)
class _DirectoryIdentity:
    device: int
    inode: int
    file_type: int
    reparse: bool


@dataclass(frozen=True)
class _ArchiveMember:
    name: str
    size: int
    is_dir: bool
    source: zipfile.ZipInfo | tarfile.TarInfo


def _is_reparse(info: os.stat_result) -> bool:
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(getattr(info, "st_file_attributes", 0) & reparse_flag)


def _source_identity(info: os.stat_result) -> _SourceIdentity:
    return _SourceIdentity(
        device=info.st_dev,
        inode=info.st_ino,
        file_type=stat.S_IFMT(info.st_mode),
        size=info.st_size,
        modified_ns=info.st_mtime_ns,
        changed_ns=info.st_ctime_ns,
        reparse=_is_reparse(info),
    )


def _directory_identity(info: os.stat_result) -> _DirectoryIdentity:
    return _DirectoryIdentity(
        device=info.st_dev,
        inode=info.st_ino,
        file_type=stat.S_IFMT(info.st_mode),
        reparse=_is_reparse(info),
    )


def _is_link_or_reparse(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or _is_reparse(info)


def _portable_member_name(raw_name: str, *, is_dir: bool) -> str:
    if not isinstance(raw_name, str) or not raw_name:
        raise ArchiveError("archive member name is invalid")
    candidate = raw_name[:-1] if is_dir and raw_name.endswith("/") else raw_name
    try:
        return path_identity(candidate, role="artifact")
    except PortabilityError:
        raise ArchiveError("archive member name is not a portable relative path") from None


def _validate_member_set(members: list[_ArchiveMember]) -> tuple[_ArchiveMember, ...]:
    if len(members) > MAX_ARCHIVE_MEMBER_COUNT:
        raise ArchiveError("archive exceeds the member-count limit")
    identities: dict[str, _ArchiveMember] = {}
    total_size = 0
    for member in members:
        key = unicodedata.normalize("NFC", member.name).casefold()
        if key in identities:
            raise ArchiveError("archive contains duplicate or portable-colliding members")
        identities[key] = member
        total_size += member.size
        if member.size < 0 or member.size > MAX_ARCHIVE_MEMBER_SIZE:
            raise ArchiveError("archive member exceeds the size limit")
        if total_size > MAX_ARCHIVE_TOTAL_SIZE:
            raise ArchiveError("archive exceeds the aggregate size limit")

    for member in members:
        parents = PurePosixPath(member.name).parents
        for parent in parents:
            if str(parent) == ".":
                continue
            existing = identities.get(unicodedata.normalize("NFC", str(parent)).casefold())
            if existing is not None and not existing.is_dir:
                raise ArchiveError("archive member hierarchy collides with a regular file")
    return tuple(members)


def _source_entries(  # noqa: PLR0912
    source_path: str, *, include_root: bool
) -> tuple[_SourceEntry, ...]:
    source = Path(source_path)
    try:
        source_stat = source.lstat()
    except OSError as exc:
        raise ArchiveError(f"archive source cannot be inspected ({type(exc).__name__})") from None
    if _is_link_or_reparse(source_stat):
        raise ArchiveError("archive source symlinks are not permitted")
    if stat.S_ISREG(source_stat.st_mode):
        name = _portable_member_name(source.name, is_dir=False)
        entries = [
            _SourceEntry(
                name=name,
                path=source,
                size=source_stat.st_size,
                is_dir=False,
                identity=_source_identity(source_stat),
            )
        ]
    elif stat.S_ISDIR(source_stat.st_mode):
        try:
            root_name = _portable_member_name(source.name, is_dir=True)
        except ArchiveError:
            if include_root:
                raise
            root_name = ""
        entries = []
        if include_root:
            entries.append(_SourceEntry(name=root_name, path=source, size=0, is_dir=True))
        try:
            for root, directories, filenames in os.walk(source, followlinks=False):
                directories.sort()
                filenames.sort()
                root_path = Path(root)
                relative_root = root_path.relative_to(source)
                for directory in directories:
                    path = root_path / directory
                    info = path.lstat()
                    if _is_link_or_reparse(info) or not stat.S_ISDIR(info.st_mode):
                        raise ArchiveError("archive source contains a link or special entry")
                    relative = (relative_root / directory).as_posix()
                    name = f"{root_name}/{relative}" if include_root else relative
                    entries.append(
                        _SourceEntry(
                            name=_portable_member_name(name, is_dir=True),
                            path=path,
                            size=0,
                            is_dir=True,
                        )
                    )
                for filename in filenames:
                    path = root_path / filename
                    info = path.lstat()
                    if _is_link_or_reparse(info) or not stat.S_ISREG(info.st_mode):
                        raise ArchiveError("archive source contains a link or special entry")
                    relative = (relative_root / filename).as_posix()
                    name = f"{root_name}/{relative}" if include_root else relative
                    entries.append(
                        _SourceEntry(
                            name=_portable_member_name(name, is_dir=False),
                            path=path,
                            size=info.st_size,
                            is_dir=False,
                            identity=_source_identity(info),
                        )
                    )
        except ArchiveError:
            raise
        except OSError as exc:
            raise ArchiveError(
                f"archive source cannot be enumerated ({type(exc).__name__})"
            ) from None
    else:
        raise ArchiveError("archive source must be a regular file or directory")

    members = [
        _ArchiveMember(entry.name, entry.size, entry.is_dir, zipfile.ZipInfo()) for entry in entries
    ]
    _validate_member_set(members)
    return tuple(sorted(entries, key=lambda entry: entry.name))


@contextmanager
def _atomic_output(destination_value: str) -> Iterator[Path]:
    destination = Path(destination_value)
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        descriptor, temporary_name = tempfile.mkstemp(
            dir=destination.parent,
            prefix=f".{destination.name}.",
            suffix=".tmp",
        )
        os.close(descriptor)
    except OSError as exc:
        raise ArchiveError(f"archive output cannot be staged ({type(exc).__name__})") from None
    temporary = Path(temporary_name)
    try:
        yield temporary
        os.replace(temporary, destination)
    except ArchiveError:
        raise
    except OSError as exc:
        raise ArchiveError(f"archive output cannot be published ({type(exc).__name__})") from None
    finally:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass


def _copy_exact(source: _BinaryReader, destination: _BinaryWriter, expected_size: int) -> None:
    remaining = expected_size
    while remaining:
        chunk = source.read(min(remaining, ARCHIVE_COPY_CHUNK_SIZE))
        if not chunk:
            raise ArchiveError("archive member ended before its declared size")
        destination.write(chunk)
        remaining -= len(chunk)
    if source.read(1):
        raise ArchiveError("archive source changed while it was being read")


def _validated_source_identity(path: Path) -> _SourceIdentity:
    try:
        info = path.lstat()
    except OSError:
        raise ArchiveError("archive source changed after validation") from None
    if _is_link_or_reparse(info) or not stat.S_ISREG(info.st_mode):
        raise ArchiveError("archive source changed identity or type after validation")
    return _source_identity(info)


def _opened_source_matches(actual: _SourceIdentity, expected: _SourceIdentity) -> bool:
    # Windows exposes creation time through ``lstat().st_ctime_ns`` but may
    # expose a different handle timestamp through ``fstat``.  Compare the
    # stable identity, type, size, modification time, and reparse evidence;
    # path-side checks retain the full lstat evidence including creation time.
    return (
        actual.device,
        actual.inode,
        actual.file_type,
        actual.size,
        actual.modified_ns,
        actual.reparse,
    ) == (
        expected.device,
        expected.inode,
        expected.file_type,
        expected.size,
        expected.modified_ns,
        expected.reparse,
    )


@contextmanager
def _open_validated_source(entry: _SourceEntry) -> Iterator[BinaryIO]:
    expected = entry.identity
    if expected is None or _validated_source_identity(entry.path) != expected:
        raise ArchiveError("archive source changed identity or metadata after validation")
    try:
        source = entry.path.open("rb")
    except OSError:
        raise ArchiveError("archive source changed after validation") from None
    try:
        try:
            opened = _source_identity(os.fstat(source.fileno()))
        except OSError:
            raise ArchiveError("archive source cannot be verified after opening") from None
        if (
            not _opened_source_matches(opened, expected)
            or _validated_source_identity(entry.path) != expected
        ):
            raise ArchiveError("archive source changed identity or metadata after validation")
        try:
            yield source
        except BaseException:
            raise
        else:
            try:
                consumed = _source_identity(os.fstat(source.fileno()))
            except OSError:
                raise ArchiveError("archive source cannot be verified after reading") from None
            if (
                not _opened_source_matches(consumed, expected)
                or _validated_source_identity(entry.path) != expected
            ):
                raise ArchiveError("archive source changed while it was being read")
    finally:
        source.close()


def _opened_archive_identity(source: BinaryIO) -> _SourceIdentity:
    try:
        info = os.fstat(source.fileno())
    except OSError:
        raise ArchiveError("archive file identity cannot be inspected") from None
    if not stat.S_ISREG(info.st_mode):
        raise ArchiveError("archive input must be a regular file")
    return _source_identity(info)


def _require_unchanged_archive(source: BinaryIO, expected: _SourceIdentity) -> None:
    if _opened_archive_identity(source) != expected:
        raise ArchiveError("archive changed during validation or extraction")


def create_zip(zip_path: str, source_path: str) -> str:
    """Create one deterministic, bounded ZIP archive atomically."""

    entries = _source_entries(source_path, include_root=False)
    with _atomic_output(zip_path) as temporary:
        try:
            with zipfile.ZipFile(
                temporary,
                "w",
                compression=zipfile.ZIP_DEFLATED,
                compresslevel=9,
                strict_timestamps=True,
            ) as archive:
                for entry in entries:
                    name = f"{entry.name}/" if entry.is_dir else entry.name
                    info = zipfile.ZipInfo(name, date_time=FIXED_ZIP_DATE_TIME)
                    info.compress_type = zipfile.ZIP_DEFLATED
                    info.create_system = 3
                    info.external_attr = (
                        DIRECTORY_MODE if entry.is_dir else REGULAR_FILE_MODE
                    ) << 16
                    info.flag_bits = 0x800
                    if entry.is_dir:
                        archive.writestr(info, b"")
                    else:
                        with (
                            _open_validated_source(entry) as source,
                            archive.open(info, "w") as target,
                        ):
                            _copy_exact(source, target, entry.size)
        except ArchiveError:
            raise
        except (OSError, RuntimeError, ValueError, zipfile.BadZipFile) as exc:
            raise ArchiveError(f"ZIP creation failed ({type(exc).__name__})") from None
    return zip_path


def _zip_members(archive: zipfile.ZipFile) -> tuple[_ArchiveMember, ...]:
    if archive.comment:
        raise ArchiveError("ZIP archive comments are not permitted")
    members: list[_ArchiveMember] = []
    try:
        infos = archive.infolist()
    except (OSError, RuntimeError, zipfile.BadZipFile) as exc:
        raise ArchiveError(f"ZIP archive cannot be read ({type(exc).__name__})") from None
    if len(infos) > MAX_ARCHIVE_MEMBER_COUNT:
        raise ArchiveError("archive exceeds the member-count limit")
    for info in infos:
        raw_name = getattr(info, "orig_filename", info.filename)
        if not isinstance(raw_name, str) or info.filename != raw_name or "\x00" in raw_name:
            raise ArchiveError("ZIP member name is ambiguous")
        is_dir = info.is_dir() or raw_name.endswith("/")
        name = _portable_member_name(raw_name, is_dir=is_dir)
        if info.flag_bits & 0x1:
            raise ArchiveError("encrypted ZIP members are not permitted")
        if info.compress_type not in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}:
            raise ArchiveError("ZIP member uses unsupported compression")
        mode = info.external_attr >> 16
        file_type = stat.S_IFMT(mode)
        if file_type == stat.S_IFLNK:
            raise ArchiveError("ZIP symlink members are not permitted")
        if file_type not in {0, stat.S_IFREG, stat.S_IFDIR}:
            raise ArchiveError("ZIP special-file members are not permitted")
        if is_dir and file_type not in {0, stat.S_IFDIR}:
            raise ArchiveError("ZIP directory metadata is inconsistent")
        if not is_dir and file_type == stat.S_IFDIR:
            raise ArchiveError("ZIP regular-file metadata is inconsistent")
        if info.file_size > MAX_ARCHIVE_COMPRESSION_RATIO * max(info.compress_size, 1):
            raise ArchiveError("ZIP member exceeds the compression-ratio limit")
        members.append(_ArchiveMember(name, info.file_size, is_dir, info))
    return _validate_member_set(members)


@contextmanager
def _staged_destination(destination_value: str) -> Iterator[Path]:
    destination = Path(destination_value)
    prior_identity = _empty_destination_identity(destination)
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        stage = Path(tempfile.mkdtemp(dir=destination.parent, prefix=".flow-archive-"))
    except OSError as exc:
        raise ArchiveError(f"archive extraction cannot be staged ({type(exc).__name__})") from None
    published = False
    try:
        yield stage
        _publish_staged_tree(stage, destination, prior_identity)
        published = True
    except ArchiveError:
        raise
    except OSError as exc:
        raise ArchiveError(
            f"archive extraction cannot be published ({type(exc).__name__})"
        ) from None
    finally:
        if not published or stage.exists():
            _remove_staged_tree(stage)


def _publish_staged_tree(
    stage: Path,
    destination: Path,
    prior_identity: _DirectoryIdentity | None,
) -> None:
    if prior_identity is None:
        _rename_directory(stage, destination)
        return
    if _empty_destination_identity(destination) != prior_identity:
        raise ArchiveError("archive destination changed after validation")
    try:
        backup = _allocate_backup_path(destination.parent)
        _rename_directory(destination, backup)
    except OSError as exc:
        raise ArchiveError(
            f"archive destination cannot be preserved ({type(exc).__name__})"
        ) from None
    try:
        _rename_directory(stage, destination)
    except OSError as publication_error:
        try:
            _rename_directory(backup, destination)
        except OSError as recovery_error:
            raise ArchiveError(
                "archive extraction recovery failed "
                f"({type(recovery_error).__name__}); prior destination retained"
            ) from None
        raise ArchiveError(
            f"archive extraction cannot be published ({type(publication_error).__name__})"
        ) from None
    try:
        _remove_empty_directory(backup)
    except OSError as exc:
        raise ArchiveError(
            f"archive extraction backup cannot be removed ({type(exc).__name__})"
        ) from None


def _empty_destination_identity(destination: Path) -> _DirectoryIdentity | None:
    try:
        info = destination.lstat()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ArchiveError(
            f"archive destination cannot be inspected ({type(exc).__name__})"
        ) from None
    if _is_link_or_reparse(info) or not stat.S_ISDIR(info.st_mode):
        raise ArchiveError("archive destination must be absent or an empty directory")
    try:
        if any(destination.iterdir()):
            raise ArchiveError("archive destination must be absent or an empty directory")
    except ArchiveError:
        raise
    except OSError as exc:
        raise ArchiveError(
            f"archive destination cannot be inspected ({type(exc).__name__})"
        ) from None
    return _directory_identity(info)


def _allocate_backup_path(parent: Path) -> Path:
    descriptor, name = tempfile.mkstemp(dir=parent, prefix=".flow-archive-backup-")
    os.close(descriptor)
    backup = Path(name)
    try:
        backup.unlink()
    except OSError:
        try:
            backup.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return backup


def _rename_directory(source: Path, destination: Path) -> None:
    os.rename(source, destination)


def _remove_empty_directory(path: Path) -> None:
    path.rmdir()


def _remove_staged_tree(path: Path) -> None:
    shutil.rmtree(path, ignore_errors=True)


def _member_destination(stage: Path, member: _ArchiveMember) -> Path:
    return stage.joinpath(*PurePosixPath(member.name).parts)


def extract_zip(zip_path: str, extract_path: str = ".") -> str:
    """Validate a ZIP, stage its tree, then publish atomically or recoverably."""

    stack = ExitStack()
    try:
        raw = stack.enter_context(Path(zip_path).open("rb"))
        archive_identity = _opened_archive_identity(raw)
        archive = stack.enter_context(zipfile.ZipFile(raw, "r"))
    except (OSError, RuntimeError, zipfile.BadZipFile) as exc:
        stack.close()
        raise ArchiveError(f"ZIP archive cannot be opened ({type(exc).__name__})") from None
    except ArchiveError:
        stack.close()
        raise
    with stack:
        members = _zip_members(archive)
        _require_unchanged_archive(raw, archive_identity)
        with _staged_destination(extract_path) as stage:
            for member in members:
                target = _member_destination(stage, member)
                if member.is_dir:
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                info = member.source
                assert isinstance(info, zipfile.ZipInfo)
                try:
                    with archive.open(info, "r") as source, target.open("xb") as output:
                        _copy_exact(source, output, member.size)
                except ArchiveError:
                    raise
                except (EOFError, OSError, RuntimeError, zipfile.BadZipFile) as exc:
                    raise ArchiveError(
                        f"ZIP member cannot be read ({type(exc).__name__})"
                    ) from None
            _require_unchanged_archive(raw, archive_identity)
    return extract_path


@contextmanager
def _tar_output(path: Path, compress: CompressionMode) -> Iterator[tarfile.TarFile]:
    with ExitStack() as stack:
        raw = stack.enter_context(path.open("wb"))
        stream: BinaryIO
        if compress == "gz":
            stream = cast(
                BinaryIO,
                stack.enter_context(
                    gzip.GzipFile(filename="", mode="wb", compresslevel=9, fileobj=raw, mtime=0)
                ),
            )
        elif compress == "bz2":
            stream = cast(
                BinaryIO,
                stack.enter_context(bz2.BZ2File(raw, mode="w", compresslevel=9)),
            )
        elif compress == "xz":
            stream = cast(
                BinaryIO,
                stack.enter_context(lzma.LZMAFile(raw, mode="w", preset=9)),
            )
        else:
            stream = raw
        archive = stack.enter_context(
            tarfile.open(fileobj=stream, mode="w", format=tarfile.GNU_FORMAT)
        )
        yield archive


def create_tar(tar_path: str, source_path: str, compress: CompressionMode | None = "gz") -> str:
    """Create one deterministic, bounded TAR archive atomically."""

    compression: CompressionMode = "" if compress is None else compress
    if compression not in {"", "gz", "bz2", "xz"}:
        raise ArchiveError("unsupported TAR compression mode")
    entries = _source_entries(source_path, include_root=True)
    with _atomic_output(tar_path) as temporary:
        try:
            with _tar_output(temporary, compression) as archive:
                for entry in entries:
                    info = tarfile.TarInfo(entry.name)
                    info.mtime = 0
                    info.uid = 0
                    info.gid = 0
                    info.uname = ""
                    info.gname = ""
                    if entry.is_dir:
                        info.type = tarfile.DIRTYPE
                        info.mode = 0o755
                        archive.addfile(info)
                    else:
                        info.type = tarfile.REGTYPE
                        info.mode = 0o644
                        info.size = entry.size
                        with _open_validated_source(entry) as source:
                            archive.addfile(info, source)
                            if source.read(1):
                                raise ArchiveError("archive source changed while it was being read")
        except ArchiveError:
            raise
        except (OSError, tarfile.TarError, ValueError) as exc:
            raise ArchiveError(f"TAR creation failed ({type(exc).__name__})") from None
    return tar_path


def _tar_members(archive: tarfile.TarFile, archive_size: int) -> tuple[_ArchiveMember, ...]:
    members: list[_ArchiveMember] = []
    try:
        for info in archive:
            if len(members) == MAX_ARCHIVE_MEMBER_COUNT:
                raise ArchiveError("archive exceeds the member-count limit")
            if info.issym() or info.islnk():
                raise ArchiveError("TAR link members are not permitted")
            if not (info.isfile() or info.isdir()):
                raise ArchiveError("TAR special-file members are not permitted")
            name = _portable_member_name(info.name, is_dir=info.isdir())
            members.append(_ArchiveMember(name, info.size, info.isdir(), info))
    except ArchiveError:
        raise
    except (OSError, tarfile.TarError) as exc:
        raise ArchiveError(f"TAR archive cannot be read ({type(exc).__name__})") from None
    validated = _validate_member_set(members)
    expanded = sum(member.size for member in validated)
    if expanded > MAX_ARCHIVE_COMPRESSION_RATIO * max(archive_size, 1):
        raise ArchiveError("TAR archive exceeds the compression-ratio limit")
    return validated


def extract_tar(tar_path: str, extract_path: str = ".") -> str:
    """Validate a TAR, stage its tree, then publish atomically or recoverably."""

    stack = ExitStack()
    try:
        raw = stack.enter_context(Path(tar_path).open("rb"))
        archive_identity = _opened_archive_identity(raw)
        archive = stack.enter_context(tarfile.open(fileobj=raw, mode="r:*"))
    except (OSError, tarfile.TarError) as exc:
        stack.close()
        raise ArchiveError(f"TAR archive cannot be opened ({type(exc).__name__})") from None
    except ArchiveError:
        stack.close()
        raise
    with stack:
        members = _tar_members(archive, archive_identity.size)
        _require_unchanged_archive(raw, archive_identity)
        with _staged_destination(extract_path) as stage:
            for member in members:
                target = _member_destination(stage, member)
                if member.is_dir:
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                info = member.source
                assert isinstance(info, tarfile.TarInfo)
                source = archive.extractfile(info)
                if source is None:
                    raise ArchiveError("TAR regular member cannot be read")
                try:
                    with source, target.open("xb") as output:
                        _copy_exact(source, output, member.size)
                except ArchiveError:
                    raise
                except (OSError, tarfile.TarError) as exc:
                    raise ArchiveError(
                        f"TAR member cannot be read ({type(exc).__name__})"
                    ) from None
            _require_unchanged_archive(raw, archive_identity)
    return extract_path


__all__ = [
    "ARCHIVE_COPY_CHUNK_SIZE",
    "MAX_ARCHIVE_COMPRESSION_RATIO",
    "MAX_ARCHIVE_MEMBER_COUNT",
    "MAX_ARCHIVE_MEMBER_SIZE",
    "MAX_ARCHIVE_TOTAL_SIZE",
    "ArchiveError",
    "CompressionMode",
    "create_tar",
    "create_zip",
    "extract_tar",
    "extract_zip",
]
