#!/usr/bin/env python3
"""Run DF-014 generic ZIP/TAR acceptance against one exact supplied wheel."""

from __future__ import annotations

import argparse
import hashlib
import importlib
import io
import json
import os
import stat
import subprocess
import sys
import tarfile
import tempfile
import unicodedata
import zipfile
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from smoke_dogfood_upgrade import HarnessFailure as WheelPinFailure
from smoke_dogfood_upgrade import _pin_wheel as pin_wheel
from smoke_dogfood_upgrade import _validate_wheel as validate_wheel

PROJECT_ROOT = Path(__file__).resolve().parents[1]


class HarnessFailure(RuntimeError):
    """A bounded harness failure that never retains archive or command data."""

    def __init__(self, stage: str) -> None:
        super().__init__(stage)
        self.stage = stage


def _environment(*, source: bool = False, expect_installed: bool = False) -> dict[str, str]:
    environment = os.environ.copy()
    environment.pop("PYTHONPATH", None)
    environment.pop("FLOW_EXTENSION_PATH", None)
    environment["PYTHONUTF8"] = "1"
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    environment["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
    environment["PIP_NO_CACHE_DIR"] = "1"
    if source:
        environment["PYTHONPATH"] = str(PROJECT_ROOT / "src")
    if expect_installed:
        environment["FLOW_M10_EXPECT_INSTALLED"] = "1"
    else:
        environment.pop("FLOW_M10_EXPECT_INSTALLED", None)
    return environment


def _run(
    stage: str,
    command: Sequence[str],
    *,
    cwd: Path,
    environment: Mapping[str, str],
) -> subprocess.CompletedProcess[str]:
    completed = subprocess.run(  # noqa: S603 - fixed local harness commands.
        list(command),
        cwd=cwd,
        env=dict(environment),
        check=False,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        text=True,
    )
    if completed.returncode != 0:
        raise HarnessFailure(stage)
    if str(cwd.resolve()) in completed.stdout:
        raise HarnessFailure(f"{stage}-privacy")
    return completed


def _venv_python(venv: Path) -> Path:
    return venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _tree(root: Path) -> dict[str, str]:
    return {
        path.relative_to(root).as_posix(): _sha256(path)
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def _source_tree(root: Path) -> Path:
    source = root / "source"
    (source / "nested").mkdir(parents=True)
    (source / "nested" / "item.txt").write_text("hello\n", encoding="utf-8")
    (source / "empty.txt").write_bytes(b"")
    (source / "café.txt").write_text("public\n", encoding="utf-8")
    return source


def _expect_rejection(
    action: Callable[[str, str], str],
    archive_path: Path,
    destination: Path,
) -> None:
    error_type = importlib.import_module("flow.archive").ArchiveError

    try:
        action(str(archive_path), str(destination))
    except error_type:
        pass
    else:
        raise AssertionError("hostile archive was accepted")
    if destination.exists():
        raise AssertionError("failed extraction exposed a destination")


def _zip_with_name(path: Path, name: str) -> None:
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("safe.txt", "safe")
        archive.writestr(name, "hostile")
    if "\\" in name:
        path.write_bytes(path.read_bytes().replace(name.replace("\\", "/").encode(), name.encode()))


def _zip_negative_corpus(root: Path) -> int:  # noqa: PLR0915
    archive_contract = importlib.import_module("flow.archive")
    runtime = importlib.import_module("flow.runtime")

    count = 0
    names = (
        "../outside.txt",
        "/absolute.txt",
        "C:/drive.txt",
        "//server/share.txt",
        "ambiguous\\path.txt",
        unicodedata.normalize("NFD", "café.txt"),
        "NUL.txt",
    )
    for index, name in enumerate(names):
        path = root / f"zip-name-{index}.zip"
        _zip_with_name(path, name)
        _expect_rejection(runtime.zip_extract, path, root / f"zip-name-output-{index}")
        count += 1

    for index, names_pair in enumerate((("same", "same"), ("A", "a"))):
        path = root / f"zip-collision-{index}.zip"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr(names_pair[0], "first")
            archive.writestr(names_pair[1], "second")
        _expect_rejection(runtime.zip_extract, path, root / f"zip-collision-output-{index}")
        count += 1

    for index, (mode, compression) in enumerate(
        (
            (stat.S_IFLNK | 0o777, zipfile.ZIP_STORED),
            (stat.S_IFCHR | 0o600, zipfile.ZIP_STORED),
            (stat.S_IFREG | 0o644, zipfile.ZIP_BZIP2),
        )
    ):
        path = root / f"zip-type-{index}.zip"
        info = zipfile.ZipInfo("entry")
        info.create_system = 3
        info.external_attr = mode << 16
        info.compress_type = compression
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr(info, "payload")
        _expect_rejection(runtime.zip_extract, path, root / f"zip-type-output-{index}")
        count += 1

    path = root / "zip-count.zip"
    with zipfile.ZipFile(path, "w") as archive:
        for index in range(archive_contract.MAX_ARCHIVE_MEMBER_COUNT + 1):
            archive.writestr(f"{index:03}.txt", "x")
    _expect_rejection(runtime.zip_extract, path, root / "zip-count-output")
    count += 1

    path = root / "zip-member-size.zip"
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("large.bin", b"x" * (archive_contract.MAX_ARCHIVE_MEMBER_SIZE + 1))
    _expect_rejection(runtime.zip_extract, path, root / "zip-member-size-output")
    count += 1

    path = root / "zip-aggregate.zip"
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as archive:
        block = b"x" * archive_contract.MAX_ARCHIVE_MEMBER_SIZE
        for index in range(4):
            archive.writestr(f"block-{index}", block)
        archive.writestr("overflow", b"x")
    _expect_rejection(runtime.zip_extract, path, root / "zip-aggregate-output")
    count += 1

    path = root / "zip-ratio.zip"
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("ratio.bin", b"0" * (1024 * 1024))
    _expect_rejection(runtime.zip_extract, path, root / "zip-ratio-output")
    count += 1

    path = root / "zip-mutated.zip"
    payload = b"known-public-payload"
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("payload.txt", payload)
    path.write_bytes(path.read_bytes().replace(payload, b"known-public-payloae"))
    _expect_rejection(runtime.zip_extract, path, root / "zip-mutated-output")
    count += 1
    return count


def _add_tar_member(
    archive: tarfile.TarFile,
    name: str,
    *,
    data: bytes = b"x",
    member_type: bytes = tarfile.REGTYPE,
    linkname: str = "",
) -> None:
    info = tarfile.TarInfo(name)
    info.type = member_type
    info.linkname = linkname
    if member_type in {tarfile.REGTYPE, tarfile.AREGTYPE}:
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))
    else:
        archive.addfile(info)


def _tar_negative_corpus(root: Path) -> int:
    archive_contract = importlib.import_module("flow.archive")
    runtime = importlib.import_module("flow.runtime")

    count = 0
    names = (
        "../outside.txt",
        "/absolute.txt",
        "C:/drive.txt",
        "//server/share.txt",
        "ambiguous\\path.txt",
        unicodedata.normalize("NFD", "café.txt"),
        "NUL.txt",
    )
    for index, name in enumerate(names):
        path = root / f"tar-name-{index}.tar"
        with tarfile.open(path, "w") as archive:
            _add_tar_member(archive, "safe.txt", data=b"safe")
            _add_tar_member(archive, name, data=b"hostile")
        _expect_rejection(runtime.tar_extract, path, root / f"tar-name-output-{index}")
        count += 1

    path = root / "tar-collision.tar"
    with tarfile.open(path, "w") as archive:
        _add_tar_member(archive, "A.txt")
        _add_tar_member(archive, "a.txt")
    _expect_rejection(runtime.tar_extract, path, root / "tar-collision-output")
    count += 1

    for index, (member_type, linkname) in enumerate(
        (
            (tarfile.SYMTYPE, "target"),
            (tarfile.LNKTYPE, "target"),
            (tarfile.FIFOTYPE, ""),
            (tarfile.CHRTYPE, ""),
            (tarfile.BLKTYPE, ""),
        )
    ):
        path = root / f"tar-type-{index}.tar"
        with tarfile.open(path, "w") as archive:
            _add_tar_member(archive, "entry", member_type=member_type, linkname=linkname)
        _expect_rejection(runtime.tar_extract, path, root / f"tar-type-output-{index}")
        count += 1

    path = root / "tar-count.tar"
    with tarfile.open(path, "w") as archive:
        for index in range(archive_contract.MAX_ARCHIVE_MEMBER_COUNT + 1):
            _add_tar_member(archive, f"{index:03}.txt")
    _expect_rejection(runtime.tar_extract, path, root / "tar-count-output")
    count += 1

    path = root / "tar-member-size.tar"
    with tarfile.open(path, "w") as archive:
        _add_tar_member(
            archive,
            "large.bin",
            data=b"x" * (archive_contract.MAX_ARCHIVE_MEMBER_SIZE + 1),
        )
    _expect_rejection(runtime.tar_extract, path, root / "tar-member-size-output")
    count += 1

    path = root / "tar-aggregate.tar"
    with tarfile.open(path, "w") as archive:
        block = b"x" * archive_contract.MAX_ARCHIVE_MEMBER_SIZE
        for index in range(4):
            _add_tar_member(archive, f"block-{index}", data=block)
        _add_tar_member(archive, "overflow", data=b"x")
    _expect_rejection(runtime.tar_extract, path, root / "tar-aggregate-output")
    count += 1

    path = root / "tar-ratio.tar.gz"
    with tarfile.open(path, "w:gz") as archive:
        _add_tar_member(archive, "ratio.bin", data=b"0" * (1024 * 1024))
    _expect_rejection(runtime.tar_extract, path, root / "tar-ratio-output")
    count += 1

    path = root / "tar-invalid.bin"
    path.write_bytes(b"unsupported archive format")
    _expect_rejection(runtime.tar_extract, path, root / "tar-invalid-output")
    count += 1
    return count


def _normal_archive_evidence(root: Path) -> dict[str, Any]:
    runtime = importlib.import_module("flow.runtime")

    source = _source_tree(root)
    expected = _tree(source)
    hashes: dict[str, str] = {}
    for kind, compression in (
        ("tar", ""),
        ("tar-gz", "gz"),
        ("tar-bz2", "bz2"),
        ("tar-xz", "xz"),
    ):
        first = root / f"first.{kind}"
        second = root / f"second.{kind}"
        extracted = root / f"extracted-{kind}"
        runtime.tar_create(str(first), str(source), compression)
        runtime.tar_create(str(second), str(source), compression)
        if first.read_bytes() != second.read_bytes():
            raise AssertionError("TAR creation is not deterministic")
        runtime.tar_extract(str(first), str(extracted))
        if _tree(extracted) != {f"source/{name}": digest for name, digest in expected.items()}:
            raise AssertionError("TAR tree mismatch")
        hashes[kind] = _sha256(first)

    zip_first = root / "first.zip"
    zip_second = root / "second.zip"
    zip_output = root / "extracted-zip"
    runtime.zip_create(str(zip_first), str(source))
    runtime.zip_create(str(zip_second), str(source))
    if zip_first.read_bytes() != zip_second.read_bytes():
        raise AssertionError("ZIP creation is not deterministic")
    runtime.zip_extract(str(zip_first), str(zip_output))
    if _tree(zip_output) != expected:
        raise AssertionError("ZIP tree mismatch")
    hashes["zip"] = _sha256(zip_first)

    single = root / "single.txt"
    single.write_text("single\n", encoding="utf-8")
    single_zip = root / "single.zip"
    single_tar = root / "single.tar"
    runtime.zip_create(str(single_zip), str(single))
    runtime.tar_create(str(single_tar), str(single), "")
    runtime.zip_extract(str(single_zip), str(root / "single-zip-output"))
    runtime.tar_extract(str(single_tar), str(root / "single-tar-output"))

    existing = root / "existing"
    existing.mkdir()
    sentinel = existing / "sentinel.txt"
    sentinel.write_text("preserved", encoding="utf-8")
    try:
        runtime.zip_extract(str(zip_first), str(existing))
    except ValueError:
        pass
    else:
        raise AssertionError("nonempty archive destination was replaced")
    if sentinel.read_text(encoding="utf-8") != "preserved":
        raise AssertionError("existing destination changed")
    return {"archive_hashes": hashes, "tree": expected}


def _work_paths(root: Path) -> list[Path]:
    return sorted(path for path in root.iterdir() if path.name.startswith(".flow-archive-"))


def _publication_recovery_evidence(root: Path) -> dict[str, bool]:  # noqa: PLR0915
    archive_contract = importlib.import_module("flow.archive")
    runtime = importlib.import_module("flow.runtime")
    error_type = archive_contract.ArchiveError
    root.mkdir(parents=True)
    path = root / "valid.zip"
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("payload.txt", "public")

    original_rename = archive_contract._rename_directory
    absent = root / "absent"

    def fail_absent(_source: Path, _destination: Path) -> None:
        raise PermissionError("injected")

    archive_contract._rename_directory = fail_absent
    try:
        try:
            runtime.zip_extract(str(path), str(absent))
        except error_type:
            pass
        else:
            raise AssertionError("absent publication failure was accepted")
    finally:
        archive_contract._rename_directory = original_rename
    if absent.exists() or _work_paths(root):
        raise AssertionError("absent publication failure exposed state")

    existing = root / "existing"
    existing.mkdir()
    calls = 0

    def fail_publication(source: Path, destination: Path) -> None:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise PermissionError("injected")
        original_rename(source, destination)

    archive_contract._rename_directory = fail_publication
    try:
        try:
            runtime.zip_extract(str(path), str(existing))
        except error_type:
            pass
        else:
            raise AssertionError("existing publication failure was accepted")
    finally:
        archive_contract._rename_directory = original_rename
    if calls != 3 or not existing.is_dir() or list(existing.iterdir()) or _work_paths(root):
        raise AssertionError("existing destination was not restored cleanly")

    runtime.zip_extract(str(path), str(existing))
    if (existing / "payload.txt").read_text(encoding="utf-8") != "public":
        raise AssertionError("existing destination success tree mismatch")
    if _work_paths(root):
        raise AssertionError("successful publication retained work paths")
    return {
        "absent_failure_exposed_nothing": True,
        "existing_empty_restored": True,
        "stage_backup_cleanup": True,
    }


def _substitution_hook(
    original_source_entries: Callable[..., tuple[Any, ...]],
    replacement: Path,
    target: Path,
) -> Callable[..., tuple[Any, ...]]:
    def substitute_after_validation(source_path: str, *, include_root: bool) -> tuple[Any, ...]:
        entries = original_source_entries(source_path, include_root=include_root)
        os.replace(replacement, target)
        return entries

    return substitute_after_validation


def _creation_substitution_evidence(root: Path) -> dict[str, bool]:
    archive_contract = importlib.import_module("flow.archive")
    runtime = importlib.import_module("flow.runtime")
    error_type = archive_contract.ArchiveError
    results: dict[str, bool] = {}
    for kind in ("zip", "tar"):
        case = root / kind
        source = _source_tree(case)
        target = source / "nested" / "item.txt"
        replacement = case / "replacement.txt"
        replacement.write_bytes(b"other\n")
        output = case / f"substituted.{kind}"
        original_source_entries = archive_contract._source_entries

        archive_contract._source_entries = _substitution_hook(
            original_source_entries, replacement, target
        )
        try:
            try:
                if kind == "zip":
                    runtime.zip_create(str(output), str(source))
                else:
                    runtime.tar_create(str(output), str(source), "")
            except error_type:
                pass
            else:
                raise AssertionError("source identity substitution was accepted")
        finally:
            archive_contract._source_entries = original_source_entries
        if output.exists():
            raise AssertionError("source identity substitution published an archive")
        results[kind] = True
    return results


def _opened_tar_mutation_evidence(root: Path) -> str:
    archive_contract = importlib.import_module("flow.archive")
    runtime = importlib.import_module("flow.runtime")
    error_type = archive_contract.ArchiveError
    root.mkdir(parents=True)
    path = root / "mutable.tar"
    destination = root / "output"
    payload = b"validated-content"
    replacement = b"substitut-content"
    with tarfile.open(path, "w") as archive:
        _add_tar_member(archive, "payload.txt", data=payload)
    original_tar_members = archive_contract._tar_members

    def mutate_after_validation(archive: tarfile.TarFile, archive_size: int) -> tuple[Any, ...]:
        members = original_tar_members(archive, archive_size)
        current = path.read_bytes()
        path.write_bytes(current.replace(payload, replacement))
        return members

    archive_contract._tar_members = mutate_after_validation
    try:
        try:
            runtime.tar_extract(str(path), str(destination))
        except error_type:
            if destination.exists():
                raise AssertionError("detected TAR mutation exposed a destination") from None
            result = "detected"
        else:
            if (destination / "payload.txt").read_bytes() != payload:
                raise AssertionError("opened TAR mutation exposed substitute bytes")
            result = "opened-handle-preserved"
    finally:
        archive_contract._tar_members = original_tar_members
    return result


def _worker(workspace: Path) -> dict[str, object]:
    flow = importlib.import_module("flow")

    if os.environ.get("FLOW_M10_EXPECT_INSTALLED") == "1":
        module_path = getattr(flow, "__file__", None)
        if not isinstance(module_path, str) or not Path(module_path).resolve().is_relative_to(
            Path(sys.prefix).resolve()
        ):
            raise AssertionError("Flow was not imported from the supplied-wheel environment")
    normal = _normal_archive_evidence(workspace / "normal")
    negative_root = workspace / "negative"
    negative_root.mkdir()
    zip_rejections = _zip_negative_corpus(negative_root)
    tar_rejections = _tar_negative_corpus(negative_root)
    publication_recovery = _publication_recovery_evidence(workspace / "publication")
    creation_substitution = _creation_substitution_evidence(workspace / "substitution")
    opened_tar_mutation = _opened_tar_mutation_evidence(workspace / "opened-tar")
    return {
        **normal,
        "candidate_version": flow.__version__,
        "failure_atomicity": True,
        "partial_output_cleanup": True,
        "publication_recovery": publication_recovery,
        "creation_substitution": creation_substitution,
        "opened_tar_mutation": opened_tar_mutation,
        "tar_rejections": tar_rejections,
        "zip_rejections": zip_rejections,
    }


def _worker_command(python: Path, workspace: Path, *, source: bool) -> dict[str, object]:
    result = _run(
        "source-worker" if source else "wheel-worker",
        [str(python), str(Path(__file__).resolve()), "--worker", str(workspace)],
        cwd=workspace.parent,
        environment=_environment(source=source, expect_installed=not source),
    )
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise HarnessFailure("worker-json") from exc
    if not isinstance(payload, dict):
        raise HarnessFailure("worker-json")
    return payload


def _validate(wheel_argument: Path, expected_version: str | None) -> dict[str, object]:
    try:
        supplied_wheel = validate_wheel(wheel_argument, stage="candidate-wheel")
    except WheelPinFailure as exc:
        raise HarnessFailure(f"candidate-wheel-{exc.detail}") from None
    temporary_identity = ""
    with tempfile.TemporaryDirectory(prefix="flow-m10-archive-") as raw_temporary:
        temporary = Path(raw_temporary)
        temporary_identity = raw_temporary
        try:
            wheel = pin_wheel(
                supplied_wheel,
                temporary / "supplied-wheel",
                stage="pin-candidate-wheel",
            )
        except WheelPinFailure as exc:
            raise HarnessFailure(f"pin-candidate-wheel-{exc.detail}") from None
        venv = temporary / "venv"
        _run(
            "create-venv",
            [sys.executable, "-m", "venv", str(venv)],
            cwd=temporary,
            environment=_environment(),
        )
        python = _venv_python(venv)
        _run(
            "install-candidate",
            [
                str(python),
                "-m",
                "pip",
                "install",
                "--no-index",
                "--no-deps",
                str(wheel.path),
            ],
            cwd=temporary,
            environment=_environment(),
        )
        wheel_result = _worker_command(python, temporary / "wheel", source=False)
        if (
            expected_version is not None
            and wheel_result.get("candidate_version") != expected_version
        ):
            raise HarnessFailure("candidate-version")
        source_result = _worker_command(Path(sys.executable), temporary / "source", source=True)
        for field in (
            "archive_hashes",
            "creation_substitution",
            "opened_tar_mutation",
            "publication_recovery",
            "tree",
            "tar_rejections",
            "zip_rejections",
        ):
            if wheel_result.get(field) != source_result.get(field):
                raise HarnessFailure(f"source-wheel-{field}")
        evidence = {
            "candidate_version": wheel_result["candidate_version"],
            "candidate_wheel": wheel.filename,
            "candidate_wheel_sha256": wheel.sha256,
            "cleanup": True,
            "deterministic_archive_hashes": wheel_result["archive_hashes"],
            "failure_atomicity": True,
            "creation_substitution": wheel_result["creation_substitution"],
            "opened_tar_mutation": wheel_result["opened_tar_mutation"],
            "publication_recovery": wheel_result["publication_recovery"],
            "source_wheel_parity": True,
            "status": "passed",
            "tar_rejections": wheel_result["tar_rejections"],
            "zip_rejections": wheel_result["zip_rejections"],
        }
    if Path(temporary_identity).exists():
        raise HarnessFailure("cleanup")
    return evidence


def _parse_arguments(arguments: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wheel", nargs="?", type=Path)
    parser.add_argument("--expected-version", help="Optional exact candidate version assertion")
    parser.add_argument("--worker", type=Path, help=argparse.SUPPRESS)
    parsed = parser.parse_args(arguments)
    if parsed.worker is None and parsed.wheel is None:
        parser.error("an exact candidate wheel is required")
    return parsed


def main(arguments: Sequence[str] | None = None) -> int:
    parsed = _parse_arguments(arguments)
    if parsed.worker is not None:
        parsed.worker.mkdir(parents=True)
        print(json.dumps(_worker(parsed.worker), sort_keys=True))
        return 0
    try:
        evidence = _validate(parsed.wheel, parsed.expected_version)
    except HarnessFailure as exc:
        print(json.dumps({"stage": exc.stage, "status": "failed"}, sort_keys=True))
        return 1
    print(json.dumps(evidence, sort_keys=True))
    return 0


if __name__ == "__main__":  # pragma: no cover - CLI wrapper
    raise SystemExit(main())
