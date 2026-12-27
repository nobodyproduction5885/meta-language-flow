"""Validate a supplied 2.2.0b3 wheel-to-candidate upgrade in one clean environment."""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import re
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from ctypes import wintypes
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_ASSETS = ROOT / "dogfood"
PRIOR_VERSION = "2.2.0b3"
COMMAND_TIMEOUT_SECONDS = 30
ENVIRONMENT_TIMEOUT_SECONDS = 120
MAX_CAPTURE_BYTES = 1_000_000
MAX_DETAIL_CHARACTERS = 600
MAX_WHEEL_BYTES = 128 * 1024 * 1024
MAX_ARTIFACT_BYTES = 16 * 1024 * 1024
MAX_SMALL_FILE_BYTES = 1 * 1024 * 1024
MAX_TREE_BYTES = 128 * 1024 * 1024
MAX_TREE_DEPTH = 32
MAX_TREE_ENTRIES = 4_096
MAX_THREAD_ENTRIES = 65_536
WINDOWS_CREATE_SUSPENDED = 0x00000004
WINDOWS_JOB_LIMIT_KILL_ON_CLOSE = 0x00002000


class _JobObjectBasicLimitInformation(ctypes.Structure):
    _fields_ = [
        ("per_process_user_time_limit", ctypes.c_longlong),
        ("per_job_user_time_limit", ctypes.c_longlong),
        ("limit_flags", wintypes.DWORD),
        ("minimum_working_set_size", ctypes.c_size_t),
        ("maximum_working_set_size", ctypes.c_size_t),
        ("active_process_limit", wintypes.DWORD),
        ("affinity", ctypes.c_size_t),
        ("priority_class", wintypes.DWORD),
        ("scheduling_class", wintypes.DWORD),
    ]


class _IoCounters(ctypes.Structure):
    _fields_ = [
        ("read_operation_count", ctypes.c_ulonglong),
        ("write_operation_count", ctypes.c_ulonglong),
        ("other_operation_count", ctypes.c_ulonglong),
        ("read_transfer_count", ctypes.c_ulonglong),
        ("write_transfer_count", ctypes.c_ulonglong),
        ("other_transfer_count", ctypes.c_ulonglong),
    ]


class _JobObjectExtendedLimitInformation(ctypes.Structure):
    _fields_ = [
        ("basic_limit_information", _JobObjectBasicLimitInformation),
        ("io_info", _IoCounters),
        ("process_memory_limit", ctypes.c_size_t),
        ("job_memory_limit", ctypes.c_size_t),
        ("peak_process_memory_used", ctypes.c_size_t),
        ("peak_job_memory_used", ctypes.c_size_t),
    ]


class _JobObjectBasicAccountingInformation(ctypes.Structure):
    _fields_ = [
        ("total_user_time", ctypes.c_longlong),
        ("total_kernel_time", ctypes.c_longlong),
        ("this_period_total_user_time", ctypes.c_longlong),
        ("this_period_total_kernel_time", ctypes.c_longlong),
        ("total_page_fault_count", wintypes.DWORD),
        ("total_processes", wintypes.DWORD),
        ("active_processes", wintypes.DWORD),
        ("total_terminated_processes", wintypes.DWORD),
    ]


class _ThreadEntry32(ctypes.Structure):
    _fields_ = [
        ("size", wintypes.DWORD),
        ("usage", wintypes.DWORD),
        ("thread_id", wintypes.DWORD),
        ("owner_process_id", wintypes.DWORD),
        ("base_priority", wintypes.LONG),
        ("delta_priority", wintypes.LONG),
        ("flags", wintypes.DWORD),
    ]


class HarnessFailure(RuntimeError):
    """A bounded, diagnosable upgrade-harness failure."""

    def __init__(self, stage: str, detail: str = "contract-mismatch") -> None:
        self.stage = _token(stage)
        self.detail = _token(detail, limit=MAX_DETAIL_CHARACTERS)
        super().__init__(f"{self.stage}: {self.detail}")


@dataclass(frozen=True)
class WheelEvidence:
    """Public identity for one caller-supplied wheel."""

    path: Path
    filename: str
    sha256: str
    size: int


@dataclass
class InstalledProduct:
    """Paths and sanitized process state for the isolated installation."""

    root: Path
    workspace: Path
    environment: dict[str, str]
    secret_marker: str
    output_validator: Callable[[str, bytes], None] | None = None
    sensitive_markers: tuple[bytes, ...] = ()

    @property
    def python(self) -> Path:
        return self.root / ("Scripts/python.exe" if os.name == "nt" else "bin/python")

    @property
    def launcher(self) -> Path:
        return self.root / ("Scripts/flow.exe" if os.name == "nt" else "bin/flow")

    def flow(
        self,
        stage: str,
        *arguments: str,
        cwd: Path | None = None,
        expected: int | tuple[int, ...] = 0,
    ) -> subprocess.CompletedProcess[bytes]:
        """Invoke the installed console launcher, never the source module."""

        if not self.launcher.is_file():
            raise HarnessFailure(stage, "installed-launcher-missing")
        completed = _run(
            stage,
            [str(self.launcher), *arguments],
            cwd=self.workspace if cwd is None else cwd,
            environment=self.environment,
            expected=expected,
            secret_marker=self.secret_marker,
            sensitive_markers=self.sensitive_markers,
        )
        if self.output_validator is not None:
            self.output_validator(stage, completed.stdout + completed.stderr)
        return completed


def _token(value: object, *, limit: int = 160) -> str:
    """Return one bounded printable token suitable for retained JSON evidence."""

    rendered = str(value).replace("\r", " ").replace("\n", " ")
    rendered = re.sub(r"[\x00-\x1f\x7f]", "?", rendered)
    rendered = re.sub(r"[A-Za-z]:[\\/][^ ]+|/(?:[^ /]+/)+[^ ]+", "<path>", rendered)
    rendered = re.sub(r"\s+", " ", rendered).strip()
    return rendered[:limit] or "unspecified"


def _assert_public_output(stage: str, data: bytes, temporary: Path) -> None:
    """Reject retained CLI output containing a private repository or temp identity."""

    if len(data) > MAX_CAPTURE_BYTES:
        raise HarnessFailure(stage, "public-output-limit")
    rendered = data.decode("utf-8", errors="replace").casefold()
    raw_candidates = {
        str(temporary),
        temporary.as_posix(),
        temporary.name,
        str(ROOT),
        ROOT.as_posix(),
    }
    candidates = {
        variant.casefold()
        for value in raw_candidates
        if value
        for variant in (value, value.replace("\\", "\\\\"))
    }
    if any(value in rendered for value in candidates):
        raise HarnessFailure(stage, "private-path-leak")


def _windows_job_handle(process: subprocess.Popen[bytes], *, stage: str) -> int:
    handle = getattr(process, "_dogfood_job_handle", 0)
    if not isinstance(handle, int) or handle == 0:
        raise HarnessFailure(stage, "owned-job-handle-missing")
    return handle


def _close_windows_job(process: subprocess.Popen[bytes], *, stage: str) -> None:
    handle = _windows_job_handle(process, stage=stage)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    close_api = kernel32.CloseHandle
    close_api.argtypes = (wintypes.HANDLE,)
    close_api.restype = wintypes.BOOL
    if not close_api(handle):
        raise HarnessFailure(stage, "owned-job-close-failed")
    process.__dict__["_dogfood_job_handle"] = 0


def _windows_job_active_processes(process: subprocess.Popen[bytes], *, stage: str) -> int:
    handle = _windows_job_handle(process, stage=stage)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    query_api = kernel32.QueryInformationJobObject
    query_api.argtypes = (
        wintypes.HANDLE,
        ctypes.c_int,
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    )
    query_api.restype = wintypes.BOOL
    accounting = _JobObjectBasicAccountingInformation()
    returned = wintypes.DWORD()
    if not query_api(
        handle,
        1,
        ctypes.byref(accounting),
        ctypes.sizeof(accounting),
        ctypes.byref(returned),
    ):
        raise HarnessFailure(stage, "owned-job-query-failed")
    return int(accounting.active_processes)


def _close_process_stdio(process: subprocess.Popen[bytes], *, stage: str) -> None:
    failure = False
    for stream in (process.stdin, process.stdout, process.stderr):
        if stream is None:
            continue
        try:
            stream.close()
        except OSError:
            failure = True
    if failure:
        raise HarnessFailure(stage, "owned-process-stdio-close-failed")


def _kill_suspended_windows_process(process: subprocess.Popen[bytes], *, stage: str) -> None:
    failure: str | None = None
    try:
        if process.poll() is None:
            process.kill()
        process.wait(timeout=COMMAND_TIMEOUT_SECONDS)
    except (OSError, subprocess.TimeoutExpired) as error:
        failure = f"owned-suspended-process-{type(error).__name__}"
    try:
        _close_process_stdio(process, stage=stage)
    except HarnessFailure as error:
        failure = failure or error.detail
    if failure is not None:
        raise HarnessFailure(stage, failure)


def _resume_suspended_windows_process(  # noqa: PLR0915 - exact Win32 lifecycle is explicit
    process: subprocess.Popen[bytes], *, stage: str
) -> None:
    """Resume only threads owned by the retained, still-suspended exact process."""

    if process.poll() is not None:
        raise HarnessFailure(stage, "owned-process-ended-before-resume")
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    snapshot_api = kernel32.CreateToolhelp32Snapshot
    snapshot_api.argtypes = (wintypes.DWORD, wintypes.DWORD)
    snapshot_api.restype = wintypes.HANDLE
    first_api = kernel32.Thread32First
    first_api.argtypes = (wintypes.HANDLE, ctypes.POINTER(_ThreadEntry32))
    first_api.restype = wintypes.BOOL
    next_api = kernel32.Thread32Next
    next_api.argtypes = (wintypes.HANDLE, ctypes.POINTER(_ThreadEntry32))
    next_api.restype = wintypes.BOOL
    open_api = kernel32.OpenThread
    open_api.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    open_api.restype = wintypes.HANDLE
    resume_api = kernel32.ResumeThread
    resume_api.argtypes = (wintypes.HANDLE,)
    resume_api.restype = wintypes.DWORD
    close_api = kernel32.CloseHandle
    close_api.argtypes = (wintypes.HANDLE,)
    close_api.restype = wintypes.BOOL
    snapshot = snapshot_api(0x00000004, 0)
    if snapshot == wintypes.HANDLE(-1).value:
        raise HarnessFailure(stage, "owned-thread-snapshot-failed")
    resumed = 0
    entries = 0
    entry = _ThreadEntry32()
    entry.size = ctypes.sizeof(entry)
    try:
        success = bool(first_api(snapshot, ctypes.byref(entry)))
        while success:
            entries += 1
            if entries > MAX_THREAD_ENTRIES:
                raise HarnessFailure(stage, "owned-thread-snapshot-limit")
            if int(entry.owner_process_id) == process.pid:
                thread = open_api(0x0002, False, entry.thread_id)
                if not thread:
                    raise HarnessFailure(stage, "owned-thread-open-failed")
                try:
                    previous_count = int(resume_api(thread))
                    if previous_count != 1:
                        raise HarnessFailure(stage, "owned-thread-resume-failed")
                    resumed += 1
                finally:
                    if not close_api(thread):
                        raise HarnessFailure(stage, "owned-thread-handle-close-failed")
            success = bool(next_api(snapshot, ctypes.byref(entry)))
    finally:
        if not close_api(snapshot):
            raise HarnessFailure(stage, "owned-thread-snapshot-close-failed")
    if resumed != 1:
        raise HarnessFailure(stage, "owned-primary-thread-not-resumed")


def _bind_windows_job(process: subprocess.Popen[bytes], *, stage: str) -> None:
    """Assign a suspended exact child to a kill-on-close job, then resume it."""

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    create_api = kernel32.CreateJobObjectW
    create_api.argtypes = (wintypes.LPVOID, wintypes.LPCWSTR)
    create_api.restype = wintypes.HANDLE
    set_api = kernel32.SetInformationJobObject
    set_api.argtypes = (
        wintypes.HANDLE,
        ctypes.c_int,
        wintypes.LPVOID,
        wintypes.DWORD,
    )
    set_api.restype = wintypes.BOOL
    assign_api = kernel32.AssignProcessToJobObject
    assign_api.argtypes = (wintypes.HANDLE, wintypes.HANDLE)
    assign_api.restype = wintypes.BOOL
    close_api = kernel32.CloseHandle
    close_api.argtypes = (wintypes.HANDLE,)
    close_api.restype = wintypes.BOOL
    job = create_api(None, None)
    if not job:
        _kill_suspended_windows_process(process, stage=stage)
        raise HarnessFailure(stage, "owned-job-create-failed")
    information = _JobObjectExtendedLimitInformation()
    information.basic_limit_information.limit_flags = WINDOWS_JOB_LIMIT_KILL_ON_CLOSE
    process_handle = getattr(process, "_handle", None)
    try:
        if not set_api(job, 9, ctypes.byref(information), ctypes.sizeof(information)):
            raise HarnessFailure(stage, "owned-job-configure-failed")
        if not isinstance(process_handle, int) or not assign_api(job, process_handle):
            raise HarnessFailure(stage, "owned-job-assignment-unavailable")
        process.__dict__["_dogfood_job_handle"] = int(job)
        process.__dict__["_dogfood_job_lock"] = threading.RLock()
        _resume_suspended_windows_process(process, stage=stage)
    except HarnessFailure as original:
        cleanup: str | None = None
        if getattr(process, "_dogfood_job_handle", 0):
            try:
                _terminate_windows_job(process, stage=stage)
            except HarnessFailure as error:
                cleanup = error.detail
            try:
                _close_process_stdio(process, stage=stage)
            except HarnessFailure as error:
                cleanup = cleanup or error.detail
        else:
            if not close_api(job):
                cleanup = "owned-job-close-failed"
            try:
                _kill_suspended_windows_process(process, stage=stage)
            except HarnessFailure as error:
                cleanup = cleanup or error.detail
        if cleanup is not None:
            raise HarnessFailure(
                stage,
                f"{original.detail}-cleanup-{cleanup}",
            ) from None
        raise


def _windows_job_lock(process: subprocess.Popen[bytes], *, stage: str) -> Any:
    lock = getattr(process, "_dogfood_job_lock", None)
    if not isinstance(lock, type(threading.RLock())):
        raise HarnessFailure(stage, "owned-job-lock-missing")
    return lock


def _terminate_windows_job(  # noqa: PLR0912 - all cleanup outcomes fail closed
    process: subprocess.Popen[bytes], *, stage: str
) -> None:
    lock = _windows_job_lock(process, stage=stage)
    with lock:
        if getattr(process, "_dogfood_job_handle", 0) == 0:
            if process.poll() is None:
                raise HarnessFailure(stage, "owned-job-handle-missing")
            return
        handle = _windows_job_handle(process, stage=stage)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        terminate_api = kernel32.TerminateJobObject
        terminate_api.argtypes = (wintypes.HANDLE, wintypes.UINT)
        terminate_api.restype = wintypes.BOOL
        failure: str | None = None
        if not terminate_api(handle, 1):
            failure = "owned-job-termination-failed"
        try:
            if process.poll() is None:
                try:
                    process.wait(timeout=COMMAND_TIMEOUT_SECONDS)
                except subprocess.TimeoutExpired:
                    failure = failure or "owned-process-not-reaped"
            if failure is None:
                deadline = time.monotonic() + COMMAND_TIMEOUT_SECONDS
                try:
                    while _windows_job_active_processes(process, stage=stage):
                        if time.monotonic() >= deadline:
                            failure = "owned-job-reap-timeout"
                            break
                        time.sleep(0.01)
                except HarnessFailure as error:
                    failure = error.detail
        finally:
            try:
                _close_windows_job(process, stage=stage)
            except HarnessFailure as error:
                failure = failure or error.detail
        if process.poll() is None:
            try:
                process.wait(timeout=COMMAND_TIMEOUT_SECONDS)
            except subprocess.TimeoutExpired:
                failure = failure or "owned-process-not-reaped"
        if failure is not None:
            raise HarnessFailure(stage, failure)


def _finish_windows_job(process: subprocess.Popen[bytes], *, stage: str) -> None:
    lock = _windows_job_lock(process, stage=stage)
    with lock:
        try:
            active = _windows_job_active_processes(process, stage=stage)
        except HarnessFailure as original:
            try:
                _terminate_windows_job(process, stage=stage)
            except HarnessFailure as cleanup:
                raise HarnessFailure(
                    stage,
                    f"{original.detail}-cleanup-{cleanup.detail}",
                ) from None
            raise
        if active:
            _terminate_windows_job(process, stage=stage)
            raise HarnessFailure(stage, "unexpected-owned-descendant")
        _close_windows_job(process, stage=stage)


def _terminate_owned_process(
    process: subprocess.Popen[bytes],
    *,
    stage: str,
) -> None:
    """Terminate and reap only the exact process tree/group created by the harness."""

    if os.name == "nt":
        _terminate_windows_job(process, stage=stage)
        return
    leader_running = process.poll() is None
    killpg = getattr(os, "killpg", None)
    sigkill = getattr(signal, "SIGKILL", None)
    if not callable(killpg) or not isinstance(sigkill, int):
        raise HarnessFailure(stage, "process-group-api-unavailable")
    try:
        killpg(process.pid, sigkill)
    except ProcessLookupError:
        if leader_running:
            raise HarnessFailure(stage, "owned-process-group-missing") from None
    except OSError as error:
        raise HarnessFailure(stage, f"process-group-{type(error).__name__}") from None
    if process.poll() is None:
        try:
            process.kill()
        except OSError as error:
            raise HarnessFailure(stage, f"process-kill-{type(error).__name__}") from None
    try:
        process.wait(timeout=COMMAND_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired as error:
        raise HarnessFailure(stage, "owned-process-not-reaped") from error


def _reap_unexpected_descendants(
    process: subprocess.Popen[bytes],
    *,
    stage: str,
) -> None:
    if os.name == "nt":
        _finish_windows_job(process, stage=stage)
        return
    killpg = getattr(os, "killpg", None)
    sigkill = getattr(signal, "SIGKILL", None)
    if not callable(killpg) or not isinstance(sigkill, int):
        raise HarnessFailure(stage, "process-group-api-unavailable")
    try:
        killpg(process.pid, 0)
    except ProcessLookupError:
        return
    except OSError as error:
        raise HarnessFailure(stage, f"process-group-{type(error).__name__}") from None
    killpg(process.pid, sigkill)
    raise HarnessFailure(stage, "unexpected-owned-descendant")


def _cleanup_owned_capture(
    process: subprocess.Popen[bytes],
    readers: Sequence[threading.Thread],
    *,
    stage: str,
) -> None:
    """Terminate exact ownership, close parent pipes, and join every started reader."""

    failure: str | None = None
    try:
        _terminate_owned_process(process, stage=stage)
    except HarnessFailure as error:
        failure = error.detail
    for stream in (process.stdout, process.stderr):
        if stream is not None:
            try:
                stream.close()
            except OSError:
                failure = failure or "capture-pipe-close-failed"
    for reader in readers:
        reader.join(timeout=COMMAND_TIMEOUT_SECONDS)
    if any(reader.is_alive() for reader in readers):
        failure = failure or "capture-reader-remained"
    if failure is not None:
        raise HarnessFailure(stage, failure)


def _run(  # noqa: PLR0912, PLR0913, PLR0915 - process boundary is explicit
    stage: str,
    command: Sequence[str],
    *,
    cwd: Path,
    environment: dict[str, str],
    expected: int | tuple[int, ...] = 0,
    timeout: int = COMMAND_TIMEOUT_SECONDS,
    secret_marker: str,
    sensitive_markers: Sequence[bytes] = (),
    wait_for_owned_descendants: bool = False,
    owned_observer: Callable[[subprocess.Popen[bytes]], None] | None = None,
) -> subprocess.CompletedProcess[bytes]:
    """Run one local command with a timeout and bounded retained output."""

    allowed = (expected,) if isinstance(expected, int) else expected
    command_list = list(command)
    try:
        process = subprocess.Popen(  # noqa: S603 - argv is constructed by this harness
            command_list,
            cwd=cwd,
            env=environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            creationflags=(
                (subprocess.CREATE_NEW_PROCESS_GROUP | WINDOWS_CREATE_SUSPENDED)
                if os.name == "nt"
                else 0
            ),
            start_new_session=os.name != "nt",
        )
        if os.name == "nt":
            _bind_windows_job(process, stage=stage)
    except OSError as error:
        raise HarnessFailure(stage, f"process-start-{type(error).__name__}") from None
    assert process.stdout is not None
    assert process.stderr is not None
    stdout = bytearray()
    stderr = bytearray()
    capture_errors: list[str] = []
    readers = [
        threading.Thread(
            target=_read_capped_pipe,
            args=(process.stdout, stdout, capture_errors),
            daemon=True,
        ),
        threading.Thread(
            target=_read_capped_pipe,
            args=(process.stderr, stderr, capture_errors),
            daemon=True,
        ),
    ]
    started: list[threading.Thread] = []
    try:
        for reader in readers:
            reader.start()
            started.append(reader)
    except BaseException as error:
        try:
            _cleanup_owned_capture(process, started, stage=stage)
        except HarnessFailure as cleanup:
            raise HarnessFailure(
                stage,
                f"capture-reader-start-{type(error).__name__}-cleanup-{cleanup.detail}",
            ) from None
        if isinstance(error, (KeyboardInterrupt, SystemExit)):
            raise
        raise HarnessFailure(stage, f"capture-reader-start-{type(error).__name__}") from None
    started_at = time.monotonic()
    try:
        deadline = started_at + timeout
        while True:
            if owned_observer is not None:
                owned_observer(process)
            returncode = process.poll()
            if returncode is not None:
                break
            if time.monotonic() >= deadline:
                raise subprocess.TimeoutExpired(command_list, timeout)
            time.sleep(0.01)
    except subprocess.TimeoutExpired as error:
        try:
            _cleanup_owned_capture(process, readers, stage=stage)
        except HarnessFailure as cleanup:
            raise HarnessFailure(
                stage,
                f"timeout-cleanup-{cleanup.detail}",
            ) from None
        raise HarnessFailure(stage, f"timeout-after-{timeout}-seconds") from error
    except HarnessFailure as original:
        try:
            _cleanup_owned_capture(process, readers, stage=stage)
        except HarnessFailure as cleanup:
            raise HarnessFailure(
                stage,
                f"{original.detail}-cleanup-{cleanup.detail}",
            ) from None
        raise
    except BaseException as error:
        try:
            _cleanup_owned_capture(process, readers, stage=stage)
        except HarnessFailure as cleanup:
            raise HarnessFailure(
                stage,
                f"owned-observer-{type(error).__name__}-cleanup-{cleanup.detail}",
            ) from None
        if isinstance(error, (KeyboardInterrupt, SystemExit)):
            raise
        raise HarnessFailure(stage, f"owned-observer-{type(error).__name__}") from None
    if os.name == "nt" and wait_for_owned_descendants:
        try:
            while _windows_job_active_processes(process, stage=stage):
                if owned_observer is not None:
                    owned_observer(process)
                if time.monotonic() >= deadline:
                    raise subprocess.TimeoutExpired(command_list, timeout)
                time.sleep(0.01)
            if owned_observer is not None:
                owned_observer(process)
        except subprocess.TimeoutExpired as error:
            try:
                _cleanup_owned_capture(process, readers, stage=stage)
            except HarnessFailure as cleanup:
                raise HarnessFailure(
                    stage,
                    f"timeout-cleanup-{cleanup.detail}",
                ) from None
            raise HarnessFailure(stage, f"timeout-after-{timeout}-seconds") from error
        except HarnessFailure as original:
            try:
                _cleanup_owned_capture(process, readers, stage=stage)
            except HarnessFailure as cleanup:
                raise HarnessFailure(
                    stage,
                    f"{original.detail}-cleanup-{cleanup.detail}",
                ) from None
            raise
        except BaseException as error:
            try:
                _cleanup_owned_capture(process, readers, stage=stage)
            except HarnessFailure as cleanup:
                raise HarnessFailure(
                    stage,
                    f"owned-observer-{type(error).__name__}-cleanup-{cleanup.detail}",
                ) from None
            if isinstance(error, (KeyboardInterrupt, SystemExit)):
                raise
            raise HarnessFailure(stage, f"owned-observer-{type(error).__name__}") from None
    for reader in readers:
        reader.join(timeout=COMMAND_TIMEOUT_SECONDS)
    if any(reader.is_alive() for reader in readers):
        try:
            _cleanup_owned_capture(process, readers, stage=stage)
        except HarnessFailure as cleanup:
            raise HarnessFailure(
                stage,
                f"capture-held-by-owned-descendant-cleanup-{cleanup.detail}",
            ) from None
        raise HarnessFailure(stage, "capture-held-by-owned-descendant")
    _reap_unexpected_descendants(process, stage=stage)
    if capture_errors:
        raise HarnessFailure(stage, f"capture-read-{capture_errors[0]}")
    completed = subprocess.CompletedProcess(
        command_list,
        returncode,
        bytes(stdout),
        bytes(stderr),
    )
    if len(completed.stdout) + len(completed.stderr) > MAX_CAPTURE_BYTES:
        raise HarnessFailure(stage, "command-output-limit")
    markers = (secret_marker.encode("utf-8"), *sensitive_markers)
    if any(
        marker and (marker in completed.stdout or marker in completed.stderr) for marker in markers
    ):
        raise HarnessFailure(stage, "sensitive-marker-leak")
    if completed.returncode not in allowed:
        raise HarnessFailure(
            stage,
            f"exit-{completed.returncode}-expected-{'-or-'.join(str(code) for code in allowed)}",
        )
    return completed


def _read_capped_pipe(
    stream: IO[bytes],
    destination: bytearray,
    errors: list[str],
) -> None:
    """Drain a child pipe while retaining at most one bounded prefix."""

    try:
        while chunk := stream.read(64 * 1024):
            remaining = (MAX_CAPTURE_BYTES + 1) - len(destination)
            if remaining > 0:
                destination.extend(chunk[:remaining])
    except OSError as error:
        errors.append(_token(type(error).__name__))
    finally:
        stream.close()


def _json_object(stage: str, output: bytes) -> dict[str, Any]:
    """Decode one bounded CLI JSON object."""

    try:
        value = json.loads(output)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise HarnessFailure(stage, "invalid-json-output") from error
    if not isinstance(value, dict):
        raise HarnessFailure(stage, "json-object-required")
    return value


def _is_reparse(metadata: os.stat_result) -> bool:
    attributes = getattr(metadata, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    return bool(attributes & reparse_flag)


def _stat_identity(metadata: os.stat_result) -> tuple[int, int, int, int, int, int]:
    return (
        metadata.st_mode,
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


def _file_handle_identity(metadata: os.stat_result) -> tuple[int, int, int, int]:
    return (
        metadata.st_mode,
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_size,
    )


def _validated_unlinked_directory(argument: Path, *, stage: str) -> Path:
    """Return one lexical directory only when no path component resolves through a link."""

    lexical = Path(os.path.abspath(argument.expanduser()))
    try:
        metadata = lexical.lstat()
        resolved = lexical.resolve(strict=True)
    except (OSError, ValueError) as error:
        raise HarnessFailure(stage, f"directory-stat-{type(error).__name__}") from None
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or stat.S_ISLNK(metadata.st_mode)
        or _is_reparse(metadata)
    ):
        raise HarnessFailure(stage, "regular-directory-required")
    if os.path.normcase(str(resolved)) != os.path.normcase(str(lexical)):
        raise HarnessFailure(stage, "directory-link-component-rejected")
    return lexical


def _bounded_regular_stat(path: Path, root: Path, *, stage: str) -> os.stat_result:
    lexical_root = Path(os.path.abspath(root))
    lexical_path = Path(os.path.abspath(path))
    try:
        relative = lexical_path.relative_to(lexical_root)
        metadata = lexical_root.lstat()
        if stat.S_ISLNK(metadata.st_mode) or _is_reparse(metadata):
            raise HarnessFailure(stage, "artifact-link-rejected")
        current = lexical_root
        for part in relative.parts:
            current /= part
            metadata = current.lstat()
            if stat.S_ISLNK(metadata.st_mode) or _is_reparse(metadata):
                raise HarnessFailure(stage, "artifact-link-rejected")
        resolved = lexical_path.resolve(strict=True)
    except HarnessFailure:
        raise
    except (OSError, ValueError) as error:
        raise HarnessFailure(stage, f"artifact-stat-{type(error).__name__}") from None
    if not _is_within(resolved, lexical_root) or not stat.S_ISREG(metadata.st_mode):
        raise HarnessFailure(stage, "bounded-regular-file-required")
    return metadata


def _bounded_file_bytes(
    path: Path,
    *,
    root: Path,
    stage: str,
    limit: int = MAX_ARTIFACT_BYTES,
) -> bytes:
    """Read one regular non-symlink file only after enforcing a fixed size cap."""

    metadata = _bounded_regular_stat(path, root, stage=stage)
    size = metadata.st_size
    if size < 0 or size > limit:
        raise HarnessFailure(stage, "artifact-size-limit")
    try:
        with path.open("rb") as source:
            opened = os.fstat(source.fileno())
            if not stat.S_ISREG(opened.st_mode) or _file_handle_identity(
                opened
            ) != _file_handle_identity(metadata):
                raise HarnessFailure(stage, "artifact-changed-before-read")
            data = source.read(limit + 1)
            finished = os.fstat(source.fileno())
    except HarnessFailure:
        raise
    except OSError as error:
        raise HarnessFailure(stage, f"artifact-read-{type(error).__name__}") from None
    if len(data) != size or len(data) > limit or _stat_identity(finished) != _stat_identity(opened):
        raise HarnessFailure(stage, "artifact-changed-during-read")
    return data


def _bounded_file_digest(
    path: Path,
    *,
    root: Path,
    stage: str,
    limit: int = MAX_ARTIFACT_BYTES,
    expected_metadata: os.stat_result | None = None,
) -> tuple[str, int]:
    """Hash one bounded regular file without materializing it in memory."""

    metadata = _bounded_regular_stat(path, root, stage=stage)
    if expected_metadata is not None and _stat_identity(metadata) != _stat_identity(
        expected_metadata
    ):
        raise HarnessFailure(stage, "artifact-changed-before-hash")
    size = metadata.st_size
    if size < 0 or size > limit:
        raise HarnessFailure(stage, "artifact-size-limit")
    try:
        hasher = hashlib.sha256()
        total = 0
        with path.open("rb") as source:
            opened = os.fstat(source.fileno())
            if not stat.S_ISREG(opened.st_mode) or _file_handle_identity(
                opened
            ) != _file_handle_identity(metadata):
                raise HarnessFailure(stage, "artifact-changed-before-hash")
            while chunk := source.read(64 * 1024):
                total += len(chunk)
                if total > limit:
                    raise HarnessFailure(stage, "artifact-size-limit")
                hasher.update(chunk)
            finished = os.fstat(source.fileno())
    except HarnessFailure:
        raise
    except OSError as error:
        raise HarnessFailure(stage, f"artifact-read-{type(error).__name__}") from None
    if total != size or _stat_identity(finished) != _stat_identity(opened):
        raise HarnessFailure(stage, "artifact-changed-during-hash")
    return hasher.hexdigest(), size


def _bounded_regular_files(  # noqa: PLR0912, PLR0913 - all independent caps are explicit
    root: Path,
    *,
    stage: str,
    max_entries: int = MAX_TREE_ENTRIES,
    max_total_bytes: int = MAX_TREE_BYTES,
    max_file_bytes: int = MAX_ARTIFACT_BYTES,
    max_depth: int = MAX_TREE_DEPTH,
) -> list[Path]:
    """Walk one regular-file tree without following links or accepting special files."""

    lexical_root = Path(os.path.abspath(root))
    try:
        root_metadata = lexical_root.lstat()
    except OSError as error:
        raise HarnessFailure(stage, f"tree-stat-{type(error).__name__}") from None
    if (
        not stat.S_ISDIR(root_metadata.st_mode)
        or stat.S_ISLNK(root_metadata.st_mode)
        or _is_reparse(root_metadata)
    ):
        raise HarnessFailure(stage, "regular-directory-required")
    stack: list[tuple[Path, int]] = [(lexical_root, 0)]
    files: list[Path] = []
    entries = 0
    total_bytes = 0
    while stack:
        directory, depth = stack.pop()
        if depth > max_depth:
            raise HarnessFailure(stage, "tree-depth-limit")
        try:
            with os.scandir(directory) as iterator:
                for child in iterator:
                    entries += 1
                    if entries > max_entries:
                        raise HarnessFailure(stage, "tree-entry-limit")
                    try:
                        metadata = child.stat(follow_symlinks=False)
                    except OSError as error:
                        raise HarnessFailure(stage, f"tree-stat-{type(error).__name__}") from None
                    if child.is_symlink() or _is_reparse(metadata):
                        raise HarnessFailure(stage, "tree-link-rejected")
                    child_path = Path(child.path)
                    if stat.S_ISDIR(metadata.st_mode):
                        stack.append((child_path, depth + 1))
                        continue
                    if not stat.S_ISREG(metadata.st_mode):
                        raise HarnessFailure(stage, "tree-special-file-rejected")
                    if metadata.st_size < 0 or metadata.st_size > max_file_bytes:
                        raise HarnessFailure(stage, "tree-file-size-limit")
                    total_bytes += metadata.st_size
                    if total_bytes > max_total_bytes:
                        raise HarnessFailure(stage, "tree-total-size-limit")
                    files.append(child_path)
        except OSError as error:
            raise HarnessFailure(stage, f"tree-read-{type(error).__name__}") from None
    return sorted(files, key=lambda item: item.relative_to(lexical_root).as_posix())


def _bounded_tree_snapshot(root: Path, *, stage: str) -> dict[str, str]:
    return {
        path.relative_to(Path(os.path.abspath(root))).as_posix(): _bounded_file_digest(
            path,
            root=root,
            stage=stage,
        )[0]
        for path in _bounded_regular_files(root, stage=stage)
    }


def _validate_wheel(argument: Path, *, stage: str) -> WheelEvidence:
    """Validate one supplied local wheel without building or modifying it."""

    path = Path(os.path.abspath(argument.expanduser()))
    try:
        initial = path.lstat()
    except OSError as error:
        raise HarnessFailure(stage, f"wheel-unavailable-{type(error).__name__}") from None
    if not stat.S_ISREG(initial.st_mode) or stat.S_ISLNK(initial.st_mode) or _is_reparse(initial):
        raise HarnessFailure(stage, "wheel-link-rejected")
    if path.suffix != ".whl":
        raise HarnessFailure(stage, "wheel-file-required")
    wheel_root = _validated_unlinked_directory(path.parent, stage=stage)
    digest, size = _bounded_file_digest(
        path,
        root=wheel_root,
        stage=stage,
        limit=MAX_WHEEL_BYTES,
        expected_metadata=initial,
    )
    if size <= 0 or size > MAX_WHEEL_BYTES:
        raise HarnessFailure(stage, "wheel-size-out-of-bounds")
    return WheelEvidence(path=path, filename=path.name, sha256=digest, size=size)


def _pin_wheel(wheel: WheelEvidence, directory: Path, *, stage: str) -> WheelEvidence:
    """Copy verified wheel bytes into the harness-owned external temp root."""

    directory.mkdir(parents=True, exist_ok=True)
    target = directory / wheel.filename
    try:
        wheel_root = _validated_unlinked_directory(wheel.path.parent, stage=stage)
        metadata = _bounded_regular_stat(wheel.path, wheel_root, stage=stage)
        if metadata.st_size != wheel.size:
            raise HarnessFailure(stage, "wheel-changed-before-pin")
        hasher = hashlib.sha256()
        total = 0
        with wheel.path.open("rb") as source, target.open("xb") as destination:
            opened = os.fstat(source.fileno())
            if opened.st_size != metadata.st_size or (opened.st_dev, opened.st_ino) != (
                metadata.st_dev,
                metadata.st_ino,
            ):
                raise HarnessFailure(stage, "wheel-changed-before-pin")
            while chunk := source.read(1024 * 1024):
                total += len(chunk)
                if total > MAX_WHEEL_BYTES:
                    raise HarnessFailure(stage, "wheel-size-out-of-bounds")
                hasher.update(chunk)
                destination.write(chunk)
            destination.flush()
            os.fsync(destination.fileno())
    except OSError as error:
        raise HarnessFailure(stage, f"wheel-copy-{type(error).__name__}") from None
    if total != wheel.size or hasher.hexdigest() != wheel.sha256:
        raise HarnessFailure(stage, "wheel-changed-during-pin")
    pinned = _validate_wheel(target, stage=stage)
    if pinned.sha256 != wheel.sha256 or pinned.size != wheel.size:
        raise HarnessFailure(stage, "wheel-changed-during-pin")
    return pinned


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
    except ValueError:
        return False
    return True


def _assert_external_temporary_root(path: Path) -> None:
    if _is_within(path, ROOT):
        raise HarnessFailure("temporary-root", "temporary-workspace-inside-repository")


def _guard_environment(guard: Path, secret_marker: str) -> dict[str, str]:
    """Create a minimal credential-free environment and socket-denying guard."""

    guard.mkdir()
    (guard / "sitecustomize.py").write_text(
        "import socket\n"
        "def _dogfood_socket_blocked(*args, **kwargs):\n"
        "    raise RuntimeError('dogfood-public-network-blocked')\n"
        "class _DogfoodBlockedSocket(socket.socket):\n"
        "    def __init__(self, *args, **kwargs):\n"
        "        _dogfood_socket_blocked()\n"
        "socket.socket = _DogfoodBlockedSocket\n"
        "socket.create_connection = _dogfood_socket_blocked\n",
        encoding="utf-8",
    )
    allowed_names = (
        ("COMSPEC", "PATH", "PATHEXT", "SYSTEMROOT", "WINDIR")
        if os.name == "nt"
        else ("LANG", "LC_ALL", "LC_CTYPE", "PATH")
    )
    environment = {
        name: value for name in allowed_names if (value := os.environ.get(name)) is not None
    }
    process_temp = guard.parent / "process-temp"
    process_temp.mkdir()
    environment.update(
        {
            "FLOW_DOGFOOD_SECRET": secret_marker,
            "PIP_CONFIG_FILE": os.devnull,
            "PIP_DISABLE_PIP_VERSION_CHECK": "1",
            "PIP_NO_INPUT": "1",
            "PIP_NO_CACHE_DIR": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONHASHSEED": "0",
            "PYTHONIOENCODING": "utf-8",
            "PYTHONNOUSERSITE": "1",
            "PYTHONPATH": str(guard),
            "PYTHONUTF8": "1",
            "TEMP": str(process_temp),
            "TMP": str(process_temp),
            "TMPDIR": str(process_temp),
        }
    )
    return environment


def _create_product(temporary: Path, secret_marker: str) -> InstalledProduct:
    """Create one empty venv and disposable compatibility workspace."""

    root = temporary / "venv"
    workspace = temporary / "workspace"
    workspace.mkdir()
    guard = temporary / "guard"
    environment = _guard_environment(guard, secret_marker)
    creation_environment = dict(environment)
    creation_environment.pop("PYTHONPATH", None)
    creation_environment.pop("FLOW_DOGFOOD_SECRET", None)
    venv_arguments = [sys.executable, "-m", "venv"]
    if os.name != "nt":
        venv_arguments.append("--copies")
    venv_arguments.append(str(root))
    _run(
        "create-venv",
        venv_arguments,
        cwd=temporary,
        environment=creation_environment,
        timeout=ENVIRONMENT_TIMEOUT_SECONDS,
        secret_marker=secret_marker,
    )
    product = InstalledProduct(root, workspace, environment, secret_marker)
    if not product.python.is_file():
        raise HarnessFailure("create-venv", "venv-python-missing")
    return product


def _pip(
    product: InstalledProduct,
    stage: str,
    *arguments: str,
    timeout: int = ENVIRONMENT_TIMEOUT_SECONDS,
) -> subprocess.CompletedProcess[bytes]:
    pip_environment = dict(product.environment)
    pip_environment.pop("PYTHONPATH", None)
    pip_environment.pop("FLOW_DOGFOOD_SECRET", None)
    return _run(
        stage,
        [str(product.python), "-m", "pip", *arguments],
        cwd=product.workspace,
        environment=pip_environment,
        timeout=timeout,
        secret_marker=product.secret_marker,
    )


def _install(product: InstalledProduct, wheel: WheelEvidence, *, upgrade: bool) -> None:
    arguments = ["install", "--no-index", "--no-deps"]
    if upgrade:
        arguments.extend(("--upgrade", "--force-reinstall"))
    arguments.append(str(wheel.path))
    _pip(product, "upgrade-candidate" if upgrade else "install-wheel", *arguments)


def _installed_identity(product: InstalledProduct, *, stage: str) -> dict[str, Any]:
    """Read distribution, import, and launcher identity with isolated Python."""

    probe = (
        "import importlib.metadata as m,json,pathlib,sys;"
        "import flow;"
        "d=m.distribution('flow-lang');"
        "eps=sorted(ep.value for ep in d.entry_points "
        "if ep.group=='console_scripts' and ep.name=='flow');"
        "print(json.dumps({'distribution_version':d.version,'entry_points':eps,"
        "'flow_version':flow.__version__,'origin':str(pathlib.Path(flow.__file__).resolve()),"
        "'python':str(pathlib.Path(sys.executable).resolve())},sort_keys=True))"
    )
    completed = _run(
        stage,
        [str(product.python), "-I", "-c", probe],
        cwd=product.workspace,
        environment=product.environment,
        secret_marker=product.secret_marker,
    )
    identity = _json_object(stage, completed.stdout)
    if identity.get("entry_points") != ["flow.cli:main"]:
        raise HarnessFailure(stage, "console-entry-point-mismatch")
    version = identity.get("flow_version")
    if not isinstance(version, str) or identity.get("distribution_version") != version:
        raise HarnessFailure(stage, "package-metadata-version-mismatch")
    for key in ("origin", "python"):
        raw_path = identity.get(key)
        if not isinstance(raw_path, str) or not _is_within(Path(raw_path), product.root):
            raise HarnessFailure(stage, f"{key}-outside-clean-environment")
        if _is_within(Path(raw_path), ROOT):
            raise HarnessFailure(stage, f"{key}-source-tree-fallback")
    version_output = product.flow(f"{stage}-launcher-version", "--version")
    if version_output.stdout.decode("utf-8", errors="strict").strip() != f"flow {version}":
        raise HarnessFailure(stage, "console-launcher-version-mismatch")
    _pip(product, f"{stage}-pip-check", "check", timeout=COMMAND_TIMEOUT_SECONDS)
    return identity


def _assert_uninstalled(product: InstalledProduct) -> None:
    if product.launcher.exists():
        raise HarnessFailure("uninstall", "console-launcher-remained")
    probe = (
        "import importlib.metadata as m,importlib.util;"
        "assert importlib.util.find_spec('flow') is None;"
        "\ntry:m.version('flow-lang');raise AssertionError('distribution-remained')"
        "\nexcept m.PackageNotFoundError:pass"
    )
    _run(
        "uninstall-import-absence",
        [str(product.python), "-I", "-c", probe],
        cwd=product.workspace,
        environment=product.environment,
        secret_marker=product.secret_marker,
    )


def _copy_compatibility_project(assets: Path, destination: Path) -> Path:
    """Copy the committed dogfood lifecycle project into the disposable tree."""

    source = _validated_unlinked_directory(
        assets / "projects" / "lifecycle",
        stage="compatibility-project",
    )
    if not source.is_dir() or not (source / "flow.toml").is_file():
        raise HarnessFailure("compatibility-project", "dogfood-lifecycle-project-missing")
    if not _is_within(source, assets):
        raise HarnessFailure("compatibility-project", "asset-path-escaped")
    source_snapshot = _bounded_tree_snapshot(source, stage="compatibility-project-source")
    project = destination / "lifecycle"
    shutil.copytree(source, project, symlinks=True)
    if _bounded_tree_snapshot(project, stage="compatibility-project-copy") != source_snapshot:
        raise HarnessFailure("compatibility-project", "asset-copy-changed")
    for name in ("flow.project.lock.json", "flow.extensions.lock.json"):
        candidate = project / name
        if candidate.exists():
            candidate.unlink()
    for directory in (project / "workspace", project / "receipts"):
        if directory.exists():
            shutil.rmtree(directory)
    (project / "workspace" / "outputs").mkdir(parents=True)
    (project / "receipts").mkdir()
    return project


def _assert_same_output(stage: str, first: bytes, second: bytes) -> None:
    if first != second:
        raise HarnessFailure(stage, "deterministic-output-mismatch")


def _assert_bundle_verification(stage: str, output: bytes) -> None:
    payload = _json_object(stage, output)
    manifest = payload.get("manifest")
    file_index = payload.get("file_index")
    if not isinstance(manifest, dict) or not isinstance(file_index, dict):
        raise HarnessFailure(stage, "bundle-verification-shape")
    project = manifest.get("project")
    files = file_index.get("files")
    member_count = payload.get("member_count")
    total_size = payload.get("total_uncompressed_size")
    if (
        manifest.get("schema_version") != "1.0"
        or not isinstance(project, dict)
        or project.get("name") != "dogfood-lifecycle"
        or manifest.get("exclusions") != {"extension_code": True, "resolved_secrets": True}
        or file_index.get("schema_version") != "1.0"
        or not isinstance(files, list)
        or not isinstance(member_count, int)
        or member_count != len(files) + 2
        or not isinstance(total_size, int)
        or total_size <= 0
    ):
        raise HarnessFailure(stage, "bundle-verification-contract")


def _assert_receipt_verification(stage: str, output: bytes) -> None:
    payload = _json_object(stage, output)
    digest = payload.get("receipt_sha256")
    if (
        payload.get("valid") is not True
        or payload.get("reasons") != []
        or not isinstance(digest, str)
        or re.fullmatch(r"[0-9a-f]{64}", digest) is None
    ):
        raise HarnessFailure(stage, "receipt-verification-contract")


def _prior_artifacts(
    product: InstalledProduct,
    project: Path,
) -> dict[str, Path | bytes]:
    """Generate b3 direct-file, authoring, lock, policy, bundle, and receipt evidence."""

    direct = product.workspace / "upgrade-direct.flow"
    direct.write_text('message = "upgrade-compatible"\nprint message\n', encoding="utf-8")
    first_inspection = product.flow(
        "prior-direct-inspect", "inspect", str(direct), "--format", "json"
    ).stdout
    second_inspection = product.flow(
        "prior-direct-inspect-repeat", "inspect", str(direct), "--format", "json"
    ).stdout
    _assert_same_output("prior-direct-inspect", first_inspection, second_inspection)
    first_plan = product.flow("prior-direct-plan", "plan", str(direct), "--format", "json").stdout
    second_plan = product.flow(
        "prior-direct-plan-repeat", "plan", str(direct), "--format", "json"
    ).stdout
    _assert_same_output("prior-direct-plan", first_plan, second_plan)
    direct_run = product.flow("prior-direct-run", "run", str(direct)).stdout
    if direct_run.decode("utf-8", errors="strict").strip() != "upgrade-compatible":
        raise HarnessFailure("prior-direct-run", "unexpected-output")
    authoring_probe = product.workspace / "prior-authoring-probe.flow"
    authoring_marker = product.workspace / "prior-authoring-executed.txt"
    authoring_probe.write_text(
        'write("prior-authoring-executed.txt", "must-not-run")\n', encoding="utf-8"
    )
    prior_check = product.flow(
        "prior-authoring-check",
        "check",
        authoring_probe.name,
        "--format",
        "json",
    )
    if _json_object("prior-authoring-check", prior_check.stdout).get("result") != "ok":
        raise HarnessFailure("prior-authoring-check", "authoring-errors")
    prior_lsp_contract = product.flow(
        "prior-lsp-contract",
        "contracts",
        "describe",
        "lsp-capability",
        "--format",
        "json",
    )
    if (
        _json_object("prior-lsp-contract", prior_lsp_contract.stdout).get("current_version")
        != "1.0"
    ):
        raise HarnessFailure("prior-lsp-contract", "lsp-1.0-contract-missing")
    if authoring_marker.exists():
        raise HarnessFailure("prior-authoring-check", "authoring-probe-executed")

    product.flow("prior-project-validate", "project", "validate", "--format", "json", cwd=project)
    product.flow("prior-project-lock", "project", "lock", "--format", "json", cwd=project)
    product.flow(
        "prior-project-lock-check",
        "project",
        "lock",
        "--check",
        "--format",
        "json",
        cwd=project,
    )
    prior_policy_check = product.flow(
        "prior-policy-check", "policy", "check", "--entry", "main", "--format", "json", cwd=project
    ).stdout
    prior_policy_explain = product.flow(
        "prior-policy-explain",
        "policy",
        "explain",
        "--entry",
        "main",
        "--format",
        "json",
        cwd=project,
    ).stdout
    if prior_policy_check != prior_policy_explain:
        raise HarnessFailure("prior-policy", "check-explain-differ")
    bundle = project / "prior.flowbundle"
    product.flow(
        "prior-bundle",
        "project",
        "bundle",
        "--output",
        str(bundle),
        "--format",
        "json",
        cwd=project,
    )
    prior_bundle_verification = product.flow(
        "prior-bundle-verify", "project", "verify", str(bundle), "--format", "json", cwd=project
    )
    _assert_bundle_verification("prior-bundle-verify", prior_bundle_verification.stdout)
    receipt = project / "receipts" / "prior.receipt.json"
    product.flow(
        "prior-project-run",
        "run",
        "--entry",
        "main",
        "--receipt",
        str(receipt),
        cwd=project,
    )
    project_output = project / "workspace" / "outputs" / "main.csv"
    try:
        project_output_bytes = _bounded_file_bytes(
            project_output,
            root=project,
            stage="prior-project-run",
        )
    except HarnessFailure:
        raise
    prior_receipt_verification = product.flow(
        "prior-receipt-verify", "receipt", "verify", str(receipt), "--format", "json", cwd=project
    )
    _assert_receipt_verification(
        "prior-receipt-verify",
        prior_receipt_verification.stdout,
    )

    extension_lock = product.workspace / "prior.extensions.lock.json"
    product.flow(
        "prior-extension-lock",
        "extensions",
        "lock",
        "--extension",
        "flow.extensions.sqlite",
        "--lockfile",
        str(extension_lock),
        "--format",
        "json",
    )
    product.flow(
        "prior-extension-list",
        "extensions",
        "list",
        "--lockfile",
        str(extension_lock),
        "--format",
        "json",
    )
    return {
        "bundle": bundle,
        "direct_inspection": first_inspection,
        "direct_plan": first_plan,
        "direct_run": direct_run,
        "extension_lock": extension_lock,
        "project_output": project_output_bytes,
        "prior_policy": prior_policy_check,
        "receipt": receipt,
    }


def _artifact_bytes(artifacts: Mapping[str, Path | bytes], key: str) -> bytes:
    value = artifacts.get(key)
    if not isinstance(value, bytes):
        raise HarnessFailure("upgrade-artifacts", f"missing-{key}")
    return value


def _assert_upgrade_compatibility(  # noqa: PLR0912, PLR0915
    product: InstalledProduct,
    project: Path,
    artifacts: dict[str, Path | bytes],
) -> None:
    """Validate old data artifacts and explicit lock refresh under the candidate."""

    direct = product.workspace / "upgrade-direct.flow"
    candidate_check = product.flow(
        "candidate-direct-check", "check", str(direct), "--format", "json"
    ).stdout
    candidate_inspection = product.flow(
        "candidate-direct-inspect", "inspect", direct.name, "--format", "json"
    ).stdout
    candidate_plan = product.flow(
        "candidate-direct-plan", "plan", direct.name, "--format", "json"
    ).stdout
    if _json_object("candidate-direct-check", candidate_check).get("result") != "ok":
        raise HarnessFailure("candidate-direct-check", "authoring-errors")
    prior_inspection = _json_object(
        "prior-direct-inspection", _artifact_bytes(artifacts, "direct_inspection")
    )
    prior_plan = _json_object("prior-direct-plan", _artifact_bytes(artifacts, "direct_plan"))
    current_inspection = _json_object("candidate-direct-inspection", candidate_inspection)
    current_plan = _json_object("candidate-direct-plan", candidate_plan)
    if current_inspection.get("file") != direct.name or current_plan.get("file") != direct.name:
        raise HarnessFailure("candidate-direct-identity", "bounded-basename-not-reported")
    for prior, current, stage in (
        (prior_inspection, current_inspection, "inspection"),
        (prior_plan, current_plan, "plan"),
    ):
        prior_file = prior.pop("file", None)
        current.pop("file", None)
        if prior_file != direct.name:
            raise HarnessFailure("prior-direct-identity", f"unexpected-b3-{stage}-identity")
        if prior != current:
            raise HarnessFailure("candidate-direct-compatibility", f"{stage}-contract-changed")
    candidate_run = product.flow("candidate-direct-run", "run", str(direct)).stdout
    if candidate_run != _artifact_bytes(artifacts, "direct_run"):
        raise HarnessFailure("candidate-direct-run", "direct-output-changed")
    lsp_contract = product.flow(
        "candidate-lsp-contract",
        "contracts",
        "describe",
        "lsp-capability",
        "--format",
        "json",
    )
    if _json_object("candidate-lsp-contract", lsp_contract.stdout).get("current_version") != "1.0":
        raise HarnessFailure("candidate-lsp-contract", "lsp-1.0-contract-missing")

    bundle = artifacts["bundle"]
    receipt = artifacts["receipt"]
    extension_lock = artifacts["extension_lock"]
    assert isinstance(bundle, Path)
    assert isinstance(receipt, Path)
    assert isinstance(extension_lock, Path)
    candidate_bundle_verification = product.flow(
        "candidate-prior-bundle-verify",
        "project",
        "verify",
        bundle.relative_to(project).as_posix(),
        "--format",
        "json",
        cwd=project,
    )
    _assert_bundle_verification(
        "candidate-prior-bundle-verify",
        candidate_bundle_verification.stdout,
    )
    candidate_receipt_verification = product.flow(
        "candidate-prior-receipt-verify",
        "receipt",
        "verify",
        receipt.relative_to(project).as_posix(),
        "--format",
        "json",
        cwd=project,
    )
    _assert_receipt_verification(
        "candidate-prior-receipt-verify",
        candidate_receipt_verification.stdout,
    )

    stale = product.flow(
        "candidate-prior-project-lock",
        "project",
        "lock",
        "--check",
        "--format",
        "json",
        cwd=project,
        expected=1,
    )
    stale_payload = _json_object("candidate-prior-project-lock", stale.stdout)
    if stale_payload.get("lock") != {
        "reasons": ["flow_version"],
        "status": "stale",
    }:
        raise HarnessFailure("candidate-prior-project-lock", "version-staleness-not-reported")
    stale_extension = product.flow(
        "candidate-prior-extension-lock",
        "extensions",
        "list",
        "--lockfile",
        extension_lock.name,
        "--format",
        "json",
        expected=1,
    )
    if "stale-lock-flow-version" not in (stale_extension.stdout + stale_extension.stderr).decode(
        "utf-8", errors="replace"
    ):
        raise HarnessFailure("candidate-prior-extension-lock", "version-staleness-not-reported")

    product.flow(
        "candidate-project-lock-refresh",
        "project",
        "lock",
        "--format",
        "json",
        cwd=project,
    )
    product.flow(
        "candidate-project-lock-check",
        "project",
        "lock",
        "--check",
        "--format",
        "json",
        cwd=project,
    )
    product.flow(
        "candidate-extension-lock-refresh",
        "extensions",
        "lock",
        "--extension",
        "flow.extensions.sqlite",
        "--lockfile",
        str(extension_lock),
        "--format",
        "json",
    )
    product.flow(
        "candidate-extension-list",
        "extensions",
        "list",
        "--lockfile",
        extension_lock.name,
        "--format",
        "json",
    )
    policy = product.flow(
        "candidate-policy-check",
        "policy",
        "check",
        "--entry",
        "main",
        "--format",
        "json",
        cwd=project,
    )
    policy_payload = _json_object("candidate-policy-check", policy.stdout)
    if (
        policy_payload.get("decision") != "allow"
        or policy_payload.get("plan_complete") is not True
        or policy_payload.get("schema_version") != "1.0"
        or policy_payload.get("plan_file") != "flows/main.flow"
        or policy_payload.get("destructive_acknowledgement_required") is not False
    ):
        raise HarnessFailure("candidate-policy-check", "canonical-policy-contract")
    prior_policy = _json_object(
        "prior-policy-check",
        _artifact_bytes(artifacts, "prior_policy"),
    )
    prior_plan_file = prior_policy.pop("plan_file", None)
    candidate_stable_policy = dict(policy_payload)
    candidate_stable_policy.pop("plan_file", None)
    if prior_plan_file != "flows/main.flow":
        raise HarnessFailure("prior-policy-check", "b3-policy-identity-changed")
    if prior_policy != candidate_stable_policy:
        raise HarnessFailure("candidate-policy-check", "stable-policy-contract-changed")
    project_output = project / "workspace" / "outputs" / "main.csv"
    project_output.unlink(missing_ok=True)
    product.flow("candidate-project-run", "run", "--entry", "main", cwd=project)
    if _bounded_file_bytes(
        project_output,
        root=project,
        stage="candidate-project-run",
    ) != _artifact_bytes(artifacts, "project_output"):
        raise HarnessFailure("candidate-project-run", "canonical-output-changed")


def _assert_reinstalled(
    product: InstalledProduct,
    project: Path,
    bundle: Path,
    receipt: Path,
    artifacts: Mapping[str, Path | bytes],
) -> None:
    """Prove the clean candidate reinstall still consumes refreshed and prior artifacts."""

    direct = product.workspace / "upgrade-direct.flow"
    product.flow("reinstall-direct-check", "check", str(direct), "--format", "json")
    reinstall_run = product.flow("reinstall-direct-run", "run", str(direct)).stdout
    if reinstall_run != _artifact_bytes(artifacts, "direct_run"):
        raise HarnessFailure("reinstall-direct-run", "direct-output-changed")
    extension_lock = artifacts.get("extension_lock")
    if not isinstance(extension_lock, Path):
        raise HarnessFailure("reinstall-extension-lock", "extension-lock-missing")
    extension_list = product.flow(
        "reinstall-extension-lock",
        "extensions",
        "list",
        "--lockfile",
        extension_lock.name,
        "--format",
        "json",
    )
    extension_payload = _json_object("reinstall-extension-lock", extension_list.stdout)
    if extension_payload.get("extension_code_imported") is not False or extension_payload.get(
        "extensions"
    ) != [
        {
            "name": "flow.sqlite",
            "namespace": "sqlite",
            "source": {"kind": "module", "value": "flow.extensions.sqlite"},
            "version": "1.0.0",
        }
    ]:
        raise HarnessFailure("reinstall-extension-lock", "sqlite-lock-contract-changed")
    product.flow(
        "reinstall-project-lock-check",
        "project",
        "lock",
        "--check",
        "--format",
        "json",
        cwd=project,
    )
    reinstall_bundle_verification = product.flow(
        "reinstall-bundle-verify",
        "project",
        "verify",
        bundle.relative_to(project).as_posix(),
        "--format",
        "json",
        cwd=project,
    )
    _assert_bundle_verification(
        "reinstall-bundle-verify",
        reinstall_bundle_verification.stdout,
    )
    reinstall_receipt_verification = product.flow(
        "reinstall-receipt-verify",
        "receipt",
        "verify",
        receipt.relative_to(project).as_posix(),
        "--format",
        "json",
        cwd=project,
    )
    _assert_receipt_verification(
        "reinstall-receipt-verify",
        reinstall_receipt_verification.stdout,
    )
    project_output = project / "workspace" / "outputs" / "main.csv"
    project_output.unlink(missing_ok=True)
    product.flow("reinstall-project-run", "run", "--entry", "main", cwd=project)
    if _bounded_file_bytes(
        project_output,
        root=project,
        stage="reinstall-project-run",
    ) != _artifact_bytes(artifacts, "project_output"):
        raise HarnessFailure("reinstall-project-run", "canonical-output-changed")


def _validate(
    prior_wheel: WheelEvidence,
    candidate_wheel: WheelEvidence,
    assets: Path,
    expected_version: str | None,
) -> dict[str, object]:
    """Execute and clean the complete supplied-wheel upgrade lifecycle."""

    if prior_wheel.sha256 == candidate_wheel.sha256:
        raise HarnessFailure("wheel-identity", "prior-and-candidate-wheels-identical")
    assets = _validated_unlinked_directory(assets, stage="assets")
    if assets.name != "dogfood":
        raise HarnessFailure("assets", "dogfood-assets-directory-required")
    temporary_path: Path | None = None
    evidence: dict[str, object]
    with tempfile.TemporaryDirectory(prefix="flow-dogfood-upgrade-") as temporary_name:
        temporary_path = Path(temporary_name).resolve()
        _assert_external_temporary_root(temporary_path)
        secret_marker = f"dogfood-upgrade-secret-{secrets.token_hex(12)}"
        product = _create_product(temporary_path, secret_marker)
        project = _copy_compatibility_project(assets, product.workspace / "projects")
        wheel_cache = temporary_path / "supplied-wheels"
        pinned_prior = _pin_wheel(
            prior_wheel,
            wheel_cache / "prior",
            stage="pin-prior-wheel",
        )
        pinned_candidate = _pin_wheel(
            candidate_wheel,
            wheel_cache / "candidate",
            stage="pin-candidate-wheel",
        )

        _install(product, pinned_prior, upgrade=False)
        prior_identity = _installed_identity(product, stage="prior-installed-identity")
        if prior_identity.get("flow_version") != PRIOR_VERSION:
            raise HarnessFailure("prior-installed-identity", "prior-wheel-must-be-2.2.0b3")
        artifacts = _prior_artifacts(product, project)

        _install(product, pinned_candidate, upgrade=True)
        product.output_validator = lambda stage, data: _assert_public_output(
            stage, data, temporary_path
        )
        candidate_identity = _installed_identity(product, stage="candidate-installed-identity")
        candidate_version = candidate_identity.get("flow_version")
        if not isinstance(candidate_version, str) or candidate_version == PRIOR_VERSION:
            raise HarnessFailure(
                "candidate-installed-identity",
                "candidate-version-must-differ-from-b3",
            )
        if expected_version is not None and candidate_version != expected_version:
            raise HarnessFailure(
                "candidate-installed-identity",
                "candidate-version-does-not-match-expected-version",
            )
        _assert_upgrade_compatibility(product, project, artifacts)

        _pip(product, "uninstall-candidate", "uninstall", "--yes", "flow-lang")
        _assert_uninstalled(product)
        _install(product, pinned_candidate, upgrade=False)
        reinstall_identity = _installed_identity(product, stage="reinstalled-candidate-identity")
        if reinstall_identity.get("flow_version") != candidate_version:
            raise HarnessFailure("reinstalled-candidate-identity", "candidate-version-changed")
        bundle = artifacts["bundle"]
        receipt = artifacts["receipt"]
        assert isinstance(bundle, Path)
        assert isinstance(receipt, Path)
        _assert_reinstalled(
            product,
            project,
            bundle,
            receipt,
            artifacts,
        )
        evidence = {
            "candidate_version": candidate_version,
            "console_launcher": True,
            "direct_file_compatible": True,
            "direct_identity_change": "unchanged-bounded-basename",
            "extension_lock_version_staleness": "reported-and-refreshed",
            "no_source_fallback": True,
            "pip_check": True,
            "prior_bundle_verified": True,
            "prior_editor_server_compatibility": "authoring-and-lsp-1.0-present",
            "prior_project_lock_version_staleness": "reported-and-refreshed",
            "prior_receipt_verified": True,
            "prior_version": PRIOR_VERSION,
            "policy_identity_change": "unchanged-project-relative",
            "project_policy_compatibility": "stable-fields-equal",
            "uninstall_reinstall": True,
        }
    if temporary_path is None or temporary_path.exists():
        raise HarnessFailure("cleanup", "temporary-workspace-remained")
    return {**evidence, "temporary_workspace_removed": True}


def _parse_arguments(arguments: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("prior_wheel", type=Path, help="Exact caller-supplied 2.2.0b3 wheel")
    parser.add_argument("candidate_wheel", type=Path, help="Exact caller-supplied candidate wheel")
    parser.add_argument(
        "--assets",
        type=Path,
        default=DEFAULT_ASSETS,
        help="Committed dogfood asset root (default: repository dogfood directory)",
    )
    parser.add_argument(
        "--expected-version",
        help="Optional exact candidate version assertion (otherwise use installed metadata)",
    )
    return parser.parse_args(arguments)


def main(arguments: Sequence[str] | None = None) -> int:
    parsed = _parse_arguments(arguments)
    try:
        prior = _validate_wheel(parsed.prior_wheel, stage="prior-wheel")
        candidate = _validate_wheel(parsed.candidate_wheel, stage="candidate-wheel")
        evidence = _validate(prior, candidate, parsed.assets, parsed.expected_version)
    except HarnessFailure as error:
        print(
            json.dumps(
                {
                    "detail": error.detail,
                    "harness": "dogfood-upgrade-v1",
                    "result": "failed",
                    "stage": error.stage,
                },
                sort_keys=True,
                separators=(",", ":"),
            ),
            file=sys.stderr,
        )
        return 1
    except Exception as error:
        print(
            json.dumps(
                {
                    "detail": f"unexpected-{_token(type(error).__name__)}",
                    "harness": "dogfood-upgrade-v1",
                    "result": "failed",
                    "stage": "harness-internal",
                },
                sort_keys=True,
                separators=(",", ":"),
            ),
            file=sys.stderr,
        )
        return 1
    print(
        json.dumps(
            {
                **evidence,
                "candidate_wheel": {
                    "filename": candidate.filename,
                    "sha256": candidate.sha256,
                    "size": candidate.size,
                },
                "harness": "dogfood-upgrade-v1",
                "prior_wheel": {
                    "filename": prior.filename,
                    "sha256": prior.sha256,
                    "size": prior.size,
                },
                "result": "passed",
            },
            sort_keys=True,
            separators=(",", ":"),
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
