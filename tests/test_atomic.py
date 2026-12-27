"""Focused safety coverage for canonical bytes and same-directory replacement."""

from __future__ import annotations

import math
import os
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from flow import atomic
from flow.atomic import (
    AtomicWriteError,
    CanonicalJsonError,
    atomic_read_bytes,
    atomic_write_bytes,
    canonical_json_bytes,
)


def test_canonical_json_bytes_are_sorted_utf8_and_newline_terminated() -> None:
    payload = {"z": ["é", {"b": 2, "a": 1}], "a": True}

    assert canonical_json_bytes(payload) == b'{"a":true,"z":["\xc3\xa9",{"a":1,"b":2}]}\n'


@pytest.mark.parametrize(
    "value",
    [
        {1: "not-a-string-key"},
        {"value": math.nan},
        {"value": math.inf},
        {"unsupported": {"nested-set"}},
    ],
)
def test_canonical_json_bytes_reject_ambiguous_values(value: object) -> None:
    with pytest.raises(CanonicalJsonError):
        canonical_json_bytes(value)


@pytest.mark.parametrize(
    ("data", "mode", "stage"),
    [
        ("not-bytes", 0o600, "validate-data"),
        (b"bytes", True, "validate-mode"),
        (b"bytes", -1, "validate-mode"),
        (b"bytes", 0o10000, "validate-mode"),
    ],
)
def test_atomic_write_rejects_invalid_public_inputs_before_creating_a_temp_file(
    tmp_path: Path,
    data: object,
    mode: object,
    stage: str,
) -> None:
    destination = tmp_path / "flow.project.lock.json"

    with pytest.raises(AtomicWriteError) as excinfo:
        atomic_write_bytes(destination, data, mode=mode)  # type: ignore[arg-type]

    assert excinfo.value.to_dict() == {"exception_type": None, "stage": stage}
    assert not destination.exists()
    assert list(tmp_path.glob(".flow.project.lock.json.*.tmp")) == []


def test_atomic_write_replaces_complete_bytes_and_applies_mode(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    destination = tmp_path / "flow.project.lock.json"
    destination.write_bytes(b"old")
    chmod_calls: list[int] = []
    original_chmod = os.chmod

    def record_chmod(path: object, mode: int) -> None:
        chmod_calls.append(mode)
        original_chmod(path, mode)

    monkeypatch.setattr("flow.atomic.os.chmod", record_chmod)

    assert atomic_write_bytes(destination, b"new", mode=0o600) == destination
    assert destination.read_bytes() == b"new"
    assert chmod_calls == [0o600]
    assert list(tmp_path.glob(".flow.project.lock.json.*.tmp")) == []


@pytest.mark.parametrize("operation", ["fsync", "chmod", "replace"])
def test_atomic_write_failure_preserves_destination_and_cleans_temp(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    operation: str,
) -> None:
    destination = tmp_path / "flow.project.lock.json"
    destination.write_bytes(b"old")

    def fail(*_: object, **__: object) -> None:
        raise OSError("injected failure")

    monkeypatch.setattr(f"flow.atomic.os.{operation}", fail)

    with pytest.raises(AtomicWriteError) as excinfo:
        atomic_write_bytes(destination, b"new")

    expected_stage = "permissions" if operation == "chmod" else operation
    assert excinfo.value.stage == expected_stage
    assert destination.read_bytes() == b"old"
    assert list(tmp_path.glob(".flow.project.lock.json.*.tmp")) == []


def test_atomic_write_wraps_non_os_failures_and_cleans_temp(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    destination = tmp_path / "flow.project.lock.json"
    destination.write_bytes(b"old")

    def fail(*_: object, **__: object) -> None:
        raise RuntimeError("injected failure")

    monkeypatch.setattr("flow.atomic.os.replace", fail)

    with pytest.raises(AtomicWriteError) as excinfo:
        atomic_write_bytes(destination, b"new")

    assert excinfo.value.stage == "replace"
    assert excinfo.value.exception_type == "RuntimeError"
    assert destination.read_bytes() == b"old"
    assert list(tmp_path.glob(".flow.project.lock.json.*.tmp")) == []


def test_atomic_write_create_failure_preserves_existing_destination(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    destination = tmp_path / "flow.project.lock.json"
    destination.write_bytes(b"old")

    def fail_create(*_: object, **__: object) -> tuple[int, str]:
        raise OSError("injected create failure")

    monkeypatch.setattr("flow.atomic.tempfile.mkstemp", fail_create)

    with pytest.raises(AtomicWriteError) as excinfo:
        atomic_write_bytes(destination, b"new")

    assert excinfo.value.stage == "create-temp"
    assert destination.read_bytes() == b"old"


@pytest.mark.parametrize("operation", ["write", "flush"])
def test_atomic_write_pre_replace_failures_clean_temp_and_preserve_destination(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    operation: str,
) -> None:
    destination = tmp_path / "flow.project.lock.json"
    destination.write_bytes(b"old")
    original_fdopen = os.fdopen

    class FailingFile:
        def __init__(self, wrapped: object) -> None:
            self.wrapped = wrapped

        def __enter__(self) -> FailingFile:
            self.wrapped.__enter__()  # type: ignore[union-attr]
            return self

        def __exit__(self, *arguments: object) -> object:
            return self.wrapped.__exit__(*arguments)  # type: ignore[union-attr]

        def write(self, data: bytes) -> int:
            if operation == "write":
                raise OSError("injected write failure")
            return self.wrapped.write(data)  # type: ignore[union-attr,no-any-return]

        def flush(self) -> None:
            if operation == "flush":
                raise OSError("injected flush failure")
            self.wrapped.flush()  # type: ignore[union-attr]

        def fileno(self) -> int:
            return self.wrapped.fileno()  # type: ignore[union-attr,no-any-return]

    def fail_at_selected_stage(descriptor: int, mode: str) -> FailingFile:
        return FailingFile(original_fdopen(descriptor, mode))

    monkeypatch.setattr("flow.atomic.os.fdopen", fail_at_selected_stage)

    with pytest.raises(AtomicWriteError) as excinfo:
        atomic_write_bytes(destination, b"new")

    assert excinfo.value.stage == operation
    assert destination.read_bytes() == b"old"
    assert list(tmp_path.glob(".flow.project.lock.json.*.tmp")) == []


def test_concurrent_replacing_writers_publish_one_complete_result(tmp_path: Path) -> None:
    destination = tmp_path / "state.json"
    destination.write_bytes(b'{"state":"old"}\n')
    payloads = (b'{"state":"first"}\n', b'{"state":"second"}\n')
    barrier = threading.Barrier(2)

    def publish(payload: bytes) -> None:
        barrier.wait(timeout=5)
        atomic_write_bytes(destination, payload)

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(publish, payload) for payload in payloads]
        for future in futures:
            future.result(timeout=10)
    assert destination.read_bytes() in payloads
    assert not list(tmp_path.glob(".*.tmp"))


def test_concurrent_no_replace_has_exactly_one_winner(tmp_path: Path) -> None:
    destination = tmp_path / "state.json"
    payloads = (b'{"winner":1}\n', b'{"winner":2}\n')
    barrier = threading.Barrier(2)

    def publish(payload: bytes) -> bool:
        barrier.wait(timeout=5)
        try:
            atomic_write_bytes(destination, payload, replace=False)
        except AtomicWriteError as exc:
            assert exc.stage == "replace"
            return False
        return True

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(publish, payload) for payload in payloads]
        outcomes = [future.result(timeout=10) for future in futures]
    assert sorted(outcomes) == [False, True]
    assert destination.read_bytes() in payloads
    assert not list(tmp_path.glob(".*.tmp"))


def test_concurrent_readers_never_observe_partial_bytes(tmp_path: Path) -> None:
    destination = tmp_path / "state.json"
    old = b'{"state":"old","padding":"' + b"x" * 4096 + b'"}\n'
    new = b'{"state":"new","padding":"' + b"y" * 4096 + b'"}\n'
    destination.write_bytes(old)
    barrier = threading.Barrier(2)
    observed: list[bytes] = []

    def reader() -> None:
        barrier.wait(timeout=5)
        for _ in range(2_000):
            observed.append(atomic_read_bytes(destination))

    thread = threading.Thread(target=reader)
    thread.start()
    barrier.wait(timeout=5)
    for index in range(20):
        atomic_write_bytes(destination, new if index % 2 else old)
    atomic_write_bytes(destination, new)
    thread.join(timeout=10)
    assert not thread.is_alive()
    assert observed
    assert set(observed) <= {old, new}


def test_directory_sync_requests_posix_metadata_persistence_when_supported(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, object]] = []

    def open_directory(path: object, flags: int) -> int:
        calls.append(("open", (path, flags)))
        return 41

    monkeypatch.setattr(atomic.os, "name", "posix")
    monkeypatch.setattr(atomic.os, "open", open_directory)
    monkeypatch.setattr(atomic.os, "fsync", lambda descriptor: calls.append(("fsync", descriptor)))
    monkeypatch.setattr(atomic.os, "close", lambda descriptor: calls.append(("close", descriptor)))

    atomic._sync_directory_best_effort(tmp_path)

    assert calls == [
        ("open", (tmp_path, atomic.os.O_RDONLY)),
        ("fsync", 41),
        ("close", 41),
    ]


def test_directory_sync_ignores_unsupported_posix_directory_fsync(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(atomic.os, "name", "posix")

    def unsupported_open(*_: object) -> int:
        raise OSError("directory fsync unavailable")

    monkeypatch.setattr(atomic.os, "open", unsupported_open)

    atomic._sync_directory_best_effort(tmp_path)
