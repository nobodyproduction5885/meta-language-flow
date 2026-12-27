"""Small, dependency-free helpers for canonical bytes and atomic replacement.

The writer intentionally operates on bytes.  Callers own their serialization
rules, while this module provides the filesystem boundary shared by lockfiles,
receipts, bundles, and migration output.
"""

from __future__ import annotations

import json
import math
import os
import tempfile
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Final

_MAX_FILE_MODE: Final = 0o7777


class CanonicalJsonError(ValueError):
    """Raised when a value cannot be represented by Flow's canonical JSON."""


class AtomicWriteError(RuntimeError):
    """A bounded failure from :func:`atomic_write_bytes`.

    Filesystem exceptions can include absolute paths or platform details.  The
    public error therefore retains only the failed stage and exception class.
    """

    def __init__(self, stage: str, *, exception_type: str | None = None) -> None:
        self.stage = stage
        self.exception_type = exception_type
        details = [f"stage={stage}"]
        if exception_type is not None:
            details.append(f"exception_type={exception_type}")
        super().__init__("Atomic write failed (" + ", ".join(details) + ")")

    def to_dict(self) -> dict[str, str | None]:
        """Return a safe, deterministic diagnostic representation."""

        return {"exception_type": self.exception_type, "stage": self.stage}


def atomic_read_bytes(path: str | os.PathLike[str]) -> bytes:
    """Read one complete publication, retrying transient Windows sharing races."""

    source = Path(path)
    attempts = 128 if os.name == "nt" else 1
    for attempt in range(attempts):
        try:
            return source.read_bytes()
        except PermissionError:
            if attempt + 1 == attempts:
                raise
            time.sleep(0)
    raise AssertionError("unreachable")


def _canonical_json_value(value: object) -> object:
    """Copy and validate values accepted by canonical JSON serialization."""

    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        if math.isfinite(value):
            return value
        raise CanonicalJsonError("Canonical JSON does not allow non-finite numbers.")
    if isinstance(value, Mapping):
        keys = tuple(value.keys())
        if any(not isinstance(key, str) for key in keys):
            raise CanonicalJsonError("Canonical JSON object keys must be strings.")
        return {key: _canonical_json_value(value[key]) for key in sorted(keys)}
    if isinstance(value, (list, tuple)):
        return [_canonical_json_value(item) for item in value]
    raise CanonicalJsonError("Canonical JSON does not support the supplied value type.")


def canonical_json_bytes(value: object) -> bytes:
    """Return deterministic UTF-8 JSON terminated by exactly one newline.

    Object keys are sorted recursively, sequences retain their declared order,
    and non-finite numbers are rejected instead of producing JavaScript-only
    ``NaN`` or ``Infinity`` tokens.
    """

    try:
        normalized = _canonical_json_value(value)
        text = json.dumps(
            normalized,
            allow_nan=False,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        )
    except (RecursionError, TypeError, ValueError) as exc:
        if isinstance(exc, CanonicalJsonError):
            raise
        raise CanonicalJsonError("Canonical JSON serialization failed.") from None
    return (text + "\n").encode("utf-8")


def _validate_mode(mode: int) -> None:
    if isinstance(mode, bool) or not isinstance(mode, int) or not 0 <= mode <= _MAX_FILE_MODE:
        raise AtomicWriteError("validate-mode")


def _validate_data(data: bytes) -> None:
    if not isinstance(data, bytes):
        raise AtomicWriteError("validate-data")


def _sync_file(file_descriptor: int) -> None:
    """Synchronize an already-written file when the platform exposes fsync."""

    sync = getattr(os, "fsync", None)
    if sync is not None:
        sync(file_descriptor)


def _sync_directory_best_effort(directory: Path) -> None:
    """Request directory metadata persistence where that operation is supported."""

    if os.name == "nt":
        return
    descriptor: int | None = None
    try:
        descriptor = os.open(directory, os.O_RDONLY)
        _sync_file(descriptor)
    except OSError:
        # A replacement has already completed.  Directory fsync support varies
        # across filesystems, so this must not turn a successful replacement
        # into an apparent failed write.
        return
    finally:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                pass


def _replace_with_bounded_windows_retry(source: Path, destination: Path) -> None:
    """Replace once, tolerating only transient Windows reader sharing races."""

    attempts = 128 if os.name == "nt" else 1
    for attempt in range(attempts):
        try:
            os.replace(source, destination)
            return
        except PermissionError:
            if attempt + 1 == attempts:
                raise
            # Yield without a wall-clock delay. Python readers release their
            # short-lived handle between complete read_bytes() operations.
            time.sleep(0)


def atomic_write_bytes(  # noqa: PLR0912, PLR0915
    path: str | os.PathLike[str],
    data: bytes,
    mode: int = 0o600,
    *,
    replace: bool = True,
) -> Path:
    """Atomically replace ``path`` with complete ``data`` from the same directory.

    The temporary file is created beside the destination so ``os.replace`` is
    an atomic same-filesystem operation.  Any failure before replacement leaves
    a pre-existing destination untouched and removes the temporary file.
    """

    _validate_data(data)
    _validate_mode(mode)
    try:
        destination = Path(path)
    except (TypeError, ValueError) as exc:
        raise AtomicWriteError("validate-path", exception_type=type(exc).__name__) from None

    temporary_path: Path | None = None
    descriptor: int | None = None
    stage = "create-temp"
    try:
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=f".{destination.name}.",
            suffix=".tmp",
            dir=destination.parent,
        )
        temporary_path = Path(temporary_name)
        stage = "write"
        with os.fdopen(descriptor, "wb") as temporary_file:
            descriptor = None
            written = temporary_file.write(data)
            if written != len(data):
                raise OSError("incomplete temporary-file write")
            stage = "flush"
            temporary_file.flush()
            stage = "fsync"
            _sync_file(temporary_file.fileno())
            stage = "permissions"
            os.chmod(temporary_path, mode)

        stage = "replace"
        if replace:
            _replace_with_bounded_windows_retry(temporary_path, destination)
        else:
            # Publishing a complete same-directory temporary inode via a hard
            # link gives no-replace callers exactly one atomic winner. Readers
            # never observe a partially written destination.
            os.link(temporary_path, destination)
            temporary_path.unlink()
        temporary_path = None
        _sync_directory_best_effort(destination.parent)
        return destination
    except AtomicWriteError:
        raise
    except OSError as exc:
        raise AtomicWriteError(stage, exception_type=type(exc).__name__) from None
    except Exception as exc:
        raise AtomicWriteError(stage, exception_type=type(exc).__name__) from None
    finally:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                pass
        if temporary_path is not None:
            try:
                temporary_path.unlink()
            except FileNotFoundError:
                pass
            except OSError:
                # Preserve the original failure.  A caller can still inspect a
                # bounded AtomicWriteError rather than a potentially sensitive
                # cleanup-path error.
                pass


__all__ = [
    "AtomicWriteError",
    "CanonicalJsonError",
    "atomic_read_bytes",
    "atomic_write_bytes",
    "canonical_json_bytes",
]
