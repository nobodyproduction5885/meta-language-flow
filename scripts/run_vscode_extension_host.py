#!/usr/bin/env python3
"""Run tracked VS Code Extension Host acceptance with exact owned processes."""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import re
import secrets
import stat
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from ctypes import wintypes
from dataclasses import dataclass, field
from pathlib import Path

from smoke_dogfood_upgrade import (
    HarnessFailure as OwnershipFailure,
)
from smoke_dogfood_upgrade import (
    _run as run_owned,
)
from smoke_dogfood_upgrade import (
    _token as bounded_token,
)
from smoke_dogfood_upgrade import (
    _windows_job_handle,
)

ROOT = Path(__file__).resolve().parents[1]
EDITOR = ROOT / "editors" / "vscode"
EXTENSION_TESTS = EDITOR / "dist" / "src" / "test" / "suite" / "index.js"
TOTAL_TIMEOUT_SECONDS = 180
MAX_STATE_ENTRIES = 8_192
MAX_STATE_FILE_BYTES = 16 * 1024 * 1024
MAX_STATE_TOTAL_BYTES = 64 * 1024 * 1024
# The two prior M11 recovery cycles each completed at 31 whole-job identities.
# Forty-eight retains 17 identities of deterministic VS Code startup headroom;
# the exact 13-identity post-activation allowance below remains unchanged.
MAX_OWNED_PROCESS_IDENTITIES = 48
MAX_CONCURRENT_OWNED_PROCESSES = 16
BASELINE_SETTLE_SECONDS = 5.0
OWNED_MONITOR_INTERVAL_SECONDS = 0.01
OWNED_PROCESS_OBSERVATION = "job-completion-event-sequence-plus-active-pid-snapshot"
OWNED_ENDPOINT_IDENTITY = "protocol-current-event-identity-address-port"
MAX_OWNED_ENDPOINTS = 32
MAX_IP_TABLE_BYTES = 16 * 1024 * 1024
EXPECTED_FLOW_SERVER_LAUNCHES = 3
MAX_CONCURRENT_FLOW_SERVERS = 1
MAX_EXPECTED_CONSOLE_HOSTS = 3
MAX_CONCURRENT_CONSOLE_HOSTS = 1
MAX_EXPECTED_FLOW_RUNTIMES = 3
MAX_CONCURRENT_FLOW_RUNTIMES = 1
MAX_EXPECTED_FLOW_BASE_RUNTIMES = 3
MAX_CONCURRENT_FLOW_BASE_RUNTIMES = 1
MAX_EXPECTED_EDITOR_HELPERS = 1
MAX_CONCURRENT_EDITOR_HELPERS = 1
EXPECTED_EDITOR_HELPER_CATEGORY = "exact-installed-vscode-or-bundled-ripgrep"
RESULT_PATTERN = re.compile(rb"FLOW_EXTENSION_HOST_RESULT=(\{[^\r\n]+\})")
REDACTION_MARKERS = (
    b"M10_EXTENSION_HOST_PRIVATE_ARGUMENT",
    b"M10_EXTENSION_HOST_SOURCE_COMMENT",
)

_AF_INET = 2
_AF_INET6 = 23
_ERROR_INSUFFICIENT_BUFFER = 122
_TCP_TABLE_OWNER_PID_LISTENER = 3
_UDP_TABLE_OWNER_PID = 1
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_ERROR_INVALID_HANDLE = 6
_WAIT_TIMEOUT = 258
_JOB_OBJECT_MSG_NEW_PROCESS = 6
_JOB_OBJECT_ASSOCIATE_COMPLETION_PORT_INFORMATION = 7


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


class _JobObjectBasicProcessIdList(ctypes.Structure):
    _fields_ = [
        ("number_of_assigned_processes", wintypes.DWORD),
        ("number_of_process_ids_in_list", wintypes.DWORD),
        ("process_id_list", ctypes.c_size_t * MAX_OWNED_PROCESS_IDENTITIES),
    ]


class _JobObjectAssociateCompletionPort(ctypes.Structure):
    _fields_ = [
        ("completion_key", wintypes.LPVOID),
        ("completion_port", wintypes.HANDLE),
    ]


class _Tcp4OwnerPidRow(ctypes.Structure):
    _fields_ = [
        ("state", wintypes.DWORD),
        ("local_address", wintypes.DWORD),
        ("local_port", wintypes.DWORD),
        ("remote_address", wintypes.DWORD),
        ("remote_port", wintypes.DWORD),
        ("owning_pid", wintypes.DWORD),
    ]


class _Tcp6OwnerPidRow(ctypes.Structure):
    _fields_ = [
        ("local_address", ctypes.c_ubyte * 16),
        ("local_scope_id", wintypes.DWORD),
        ("local_port", wintypes.DWORD),
        ("remote_address", ctypes.c_ubyte * 16),
        ("remote_scope_id", wintypes.DWORD),
        ("remote_port", wintypes.DWORD),
        ("state", wintypes.DWORD),
        ("owning_pid", wintypes.DWORD),
    ]


class _Udp4OwnerPidRow(ctypes.Structure):
    _fields_ = [
        ("local_address", wintypes.DWORD),
        ("local_port", wintypes.DWORD),
        ("owning_pid", wintypes.DWORD),
    ]


class _Udp6OwnerPidRow(ctypes.Structure):
    _fields_ = [
        ("local_address", ctypes.c_ubyte * 16),
        ("local_scope_id", wintypes.DWORD),
        ("local_port", wintypes.DWORD),
        ("owning_pid", wintypes.DWORD),
    ]


_RawOwnedEndpoint = tuple[str, int, bytes, int]
_OwnedEndpoint = tuple[str, int, bytes, int]


class ExtensionHostFailure(RuntimeError):
    """A bounded Extension Host failure without private paths or raw output."""

    def __init__(self, stage: str, detail: str) -> None:
        super().__init__(f"{stage}:{detail}")
        self.stage = stage
        self.detail = detail


def _query_job(
    process: subprocess.Popen[bytes],
    information_class: int,
    value: ctypes.Structure,
) -> None:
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
    returned = wintypes.DWORD()
    if not query_api(
        _windows_job_handle(process, stage="owned-process-sentinel"),
        information_class,
        ctypes.byref(value),
        ctypes.sizeof(value),
        ctypes.byref(returned),
    ):
        raise OwnershipFailure("owned-process-sentinel", "owned-job-query-failed")


def _windows_job_snapshot(
    process: subprocess.Popen[bytes],
) -> tuple[int, frozenset[int]]:
    for _attempt in range(10):
        identifiers = _JobObjectBasicProcessIdList()
        _query_job(process, 3, identifiers)
        accounting = _JobObjectBasicAccountingInformation()
        _query_job(process, 1, accounting)
        assigned = int(identifiers.number_of_assigned_processes)
        listed = int(identifiers.number_of_process_ids_in_list)
        if assigned > MAX_OWNED_PROCESS_IDENTITIES or listed > MAX_OWNED_PROCESS_IDENTITIES:
            raise OwnershipFailure("owned-process-sentinel", "owned-process-count-bound")
        process_ids = frozenset(int(identifiers.process_id_list[index]) for index in range(listed))
        if (
            len(process_ids) == listed
            and assigned == listed
            and listed == int(accounting.active_processes)
        ):
            return int(accounting.total_processes), process_ids
        time.sleep(0.001)
    raise OwnershipFailure("owned-process-sentinel", "owned-process-list-mismatch")


def _windows_process_image(process_id: int) -> str:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    open_api = kernel32.OpenProcess
    open_api.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    open_api.restype = wintypes.HANDLE
    close_api = kernel32.CloseHandle
    close_api.argtypes = (wintypes.HANDLE,)
    close_api.restype = wintypes.BOOL
    query_api = kernel32.QueryFullProcessImageNameW
    query_api.argtypes = (
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
    )
    query_api.restype = wintypes.BOOL
    handle = open_api(_PROCESS_QUERY_LIMITED_INFORMATION, False, process_id)
    if not handle:
        raise OwnershipFailure("owned-process-sentinel", "owned-process-image-open-failed")
    try:
        size = wintypes.DWORD(32_767)
        buffer = ctypes.create_unicode_buffer(size.value)
        if not query_api(handle, 0, buffer, ctypes.byref(size)):
            raise OwnershipFailure("owned-process-sentinel", "owned-process-image-query-failed")
        return os.path.normcase(os.path.abspath(buffer.value))
    finally:
        if not close_api(handle):
            raise OwnershipFailure("owned-process-sentinel", "owned-process-image-close-failed")


class _WindowsJobEventObserver:
    """Capture every post-association Job process identity from an IOCP."""

    def __init__(self) -> None:
        self._port = 0
        self._images: dict[int, str] = {}
        self._latest_identity_by_pid: dict[int, int] = {}
        self._next_identity = 0
        self._failure: str | None = None
        self._lock = threading.Lock()
        self._stopping = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self, process: subprocess.Popen[bytes]) -> None:
        if self._port:
            return
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        create_api = kernel32.CreateIoCompletionPort
        create_api.argtypes = (
            wintypes.HANDLE,
            wintypes.HANDLE,
            ctypes.c_size_t,
            wintypes.DWORD,
        )
        create_api.restype = wintypes.HANDLE
        set_api = kernel32.SetInformationJobObject
        set_api.argtypes = (
            wintypes.HANDLE,
            ctypes.c_int,
            wintypes.LPVOID,
            wintypes.DWORD,
        )
        set_api.restype = wintypes.BOOL
        invalid_handle = wintypes.HANDLE(-1)
        port = create_api(invalid_handle, None, 0, 1)
        if not port:
            raise OwnershipFailure("owned-process-sentinel", "completion-port-create-failed")
        association = _JobObjectAssociateCompletionPort(
            ctypes.c_void_p(1),
            port,
        )
        if not set_api(
            _windows_job_handle(process, stage="owned-process-sentinel"),
            _JOB_OBJECT_ASSOCIATE_COMPLETION_PORT_INFORMATION,
            ctypes.byref(association),
            ctypes.sizeof(association),
        ):
            self._close_handle(int(port))
            raise OwnershipFailure("owned-process-sentinel", "completion-port-associate-failed")
        self._port = int(port)
        self._thread = threading.Thread(
            target=self._consume,
            name="flow-owned-job-events",
            daemon=True,
        )
        self._thread.start()

    @staticmethod
    def _close_handle(handle: int) -> None:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        close_api = kernel32.CloseHandle
        close_api.argtypes = (wintypes.HANDLE,)
        close_api.restype = wintypes.BOOL
        if handle and not close_api(handle):
            raise OwnershipFailure("owned-process-sentinel", "completion-port-close-failed")

    def _consume(self) -> None:  # noqa: PLR0911 - Win32 messages fail closed
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        wait_api = kernel32.GetQueuedCompletionStatus
        wait_api.argtypes = (
            wintypes.HANDLE,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(ctypes.c_size_t),
            ctypes.POINTER(ctypes.c_void_p),
            wintypes.DWORD,
        )
        wait_api.restype = wintypes.BOOL
        while True:
            message = wintypes.DWORD()
            completion_key = ctypes.c_size_t()
            overlapped = ctypes.c_void_p()
            completed = bool(
                wait_api(
                    self._port,
                    ctypes.byref(message),
                    ctypes.byref(completion_key),
                    ctypes.byref(overlapped),
                    100,
                )
            )
            if not completed:
                error = ctypes.get_last_error()
                if error == _WAIT_TIMEOUT:
                    if self._stopping.is_set():
                        return
                    continue
                if self._stopping.is_set() and error == _ERROR_INVALID_HANDLE:
                    return
                with self._lock:
                    self._failure = "completion-port-wait-failed"
                return
            if self._stopping.is_set() and int(message.value) == 0:
                return
            if int(message.value) != _JOB_OBJECT_MSG_NEW_PROCESS:
                continue
            process_id = int(overlapped.value or 0)
            if process_id <= 0:
                with self._lock:
                    self._failure = "completion-port-process-id-invalid"
                return
            image: str | None = None
            for _attempt in range(50):
                try:
                    image = _windows_process_image(process_id)
                    break
                except OwnershipFailure as exc:
                    if exc.detail not in {
                        "owned-process-image-open-failed",
                        "owned-process-image-query-failed",
                    }:
                        with self._lock:
                            self._failure = exc.detail
                        return
                    time.sleep(0.001)
            if image is None:
                with self._lock:
                    self._failure = "completion-port-process-image-unavailable"
                return
            self._record_process_event(process_id, image)

    def _record_process_event(self, process_id: int, image: str) -> None:
        with self._lock:
            self._next_identity -= 1
            identity = self._next_identity
            self._images[identity] = image
            self._latest_identity_by_pid[process_id] = identity

    def active_snapshot(
        self, process_ids: frozenset[int]
    ) -> tuple[dict[int, str], dict[int, int]]:
        for _attempt in range(50):
            with self._lock:
                if self._failure is not None:
                    raise OwnershipFailure("owned-process-sentinel", self._failure)
                if all(process_id in self._latest_identity_by_pid for process_id in process_ids):
                    identity_by_pid = {
                        process_id: self._latest_identity_by_pid[process_id]
                        for process_id in process_ids
                    }
                    identities = set(identity_by_pid.values())
                    if len(identities) != len(process_ids):
                        raise OwnershipFailure(
                            "owned-process-sentinel",
                            "completion-port-active-identity-collision",
                        )
                    return (
                        {identity: self._images[identity] for identity in identities},
                        identity_by_pid,
                    )
            time.sleep(0.001)
        raise OwnershipFailure(
            "owned-process-sentinel",
            "completion-port-active-identity-unavailable",
        )

    def active_images(self, process_ids: frozenset[int]) -> dict[int, str]:
        images, _identity_by_pid = self.active_snapshot(process_ids)
        return images

    def images(self) -> dict[int, str]:
        with self._lock:
            if self._failure is not None:
                raise OwnershipFailure("owned-process-sentinel", self._failure)
            return dict(self._images)

    def close(self) -> None:
        if not self._port:
            return
        self._stopping.set()
        failure: str | None = None
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        post_api = kernel32.PostQueuedCompletionStatus
        post_api.argtypes = (
            wintypes.HANDLE,
            wintypes.DWORD,
            ctypes.c_size_t,
            ctypes.c_void_p,
        )
        post_api.restype = wintypes.BOOL
        if not post_api(self._port, 0, 0, None):
            failure = "completion-port-stop-failed"
        assert self._thread is not None
        self._thread.join(timeout=5.0)
        if self._thread.is_alive():
            failure = failure or "completion-port-thread-remained"
        try:
            self.images()
        except OwnershipFailure as exc:
            failure = failure or exc.detail
        port = self._port
        self._port = 0
        try:
            self._close_handle(port)
        except OwnershipFailure as exc:
            failure = failure or exc.detail
        if failure is not None:
            raise OwnershipFailure("owned-process-sentinel", failure)


def _ip_helper_rows(
    function_name: str,
    family: int,
    table_class: int,
    row_type: type[ctypes.Structure],
) -> tuple[ctypes.Structure, ...]:
    iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)
    function = getattr(iphlpapi, function_name)
    function.argtypes = (
        wintypes.LPVOID,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.BOOL,
        wintypes.ULONG,
        ctypes.c_int,
        wintypes.ULONG,
    )
    function.restype = wintypes.DWORD
    size = wintypes.DWORD()
    result = int(function(None, ctypes.byref(size), True, family, table_class, 0))
    if result not in {0, _ERROR_INSUFFICIENT_BUFFER}:
        raise OwnershipFailure("owned-listener-sentinel", "owned-listener-query-failed")
    if size.value < ctypes.sizeof(wintypes.DWORD) or size.value > MAX_IP_TABLE_BYTES:
        raise OwnershipFailure("owned-listener-sentinel", "owned-listener-table-bound")
    buffer = ctypes.create_string_buffer(size.value)
    result = int(function(buffer, ctypes.byref(size), True, family, table_class, 0))
    if result != 0:
        raise OwnershipFailure("owned-listener-sentinel", "owned-listener-query-failed")
    count = int(ctypes.cast(buffer, ctypes.POINTER(wintypes.DWORD)).contents.value)
    offset = ctypes.sizeof(wintypes.DWORD)
    row_size = ctypes.sizeof(row_type)
    if count > 65_536 or offset + count * row_size > size.value:
        raise OwnershipFailure("owned-listener-sentinel", "owned-listener-row-bound")
    return tuple(
        row_type.from_buffer_copy(buffer, offset + index * row_size) for index in range(count)
    )


def _event_owned_endpoints(
    endpoints: frozenset[_RawOwnedEndpoint],
    current_event_identity_by_pid: Mapping[int, int],
) -> frozenset[_OwnedEndpoint]:
    translated: set[_OwnedEndpoint] = set()
    for protocol, process_id, address, port in endpoints:
        event_identity = current_event_identity_by_pid.get(process_id)
        if event_identity is None:
            raise OwnershipFailure(
                "owned-listener-sentinel",
                "owned-listener-current-event-identity-unavailable",
            )
        translated.add((protocol, event_identity, address, port))
    if len(translated) != len(endpoints):
        raise OwnershipFailure("owned-listener-sentinel", "owned-listener-identity-collision")
    return frozenset(translated)


def _windows_owned_endpoints(
    process_ids: frozenset[int],
    current_event_identity_by_pid: Mapping[int, int],
) -> tuple[frozenset[_OwnedEndpoint], frozenset[_OwnedEndpoint]]:
    raw_tcp: set[_RawOwnedEndpoint] = set()
    raw_udp: set[_RawOwnedEndpoint] = set()
    for family, label, row_type in (
        (_AF_INET, "tcp4", _Tcp4OwnerPidRow),
        (_AF_INET6, "tcp6", _Tcp6OwnerPidRow),
    ):
        for row in _ip_helper_rows(
            "GetExtendedTcpTable", family, _TCP_TABLE_OWNER_PID_LISTENER, row_type
        ):
            process_id = int(row.owning_pid)
            if process_id in process_ids:
                address = (
                    int(row.local_address).to_bytes(4, "little")
                    if family == _AF_INET
                    else bytes(row.local_address)
                )
                raw_tcp.add((label, process_id, address, int(row.local_port)))
    for family, label, udp_row_type in (
        (_AF_INET, "udp4", _Udp4OwnerPidRow),
        (_AF_INET6, "udp6", _Udp6OwnerPidRow),
    ):
        for row in _ip_helper_rows(
            "GetExtendedUdpTable", family, _UDP_TABLE_OWNER_PID, udp_row_type
        ):
            process_id = int(row.owning_pid)
            if process_id in process_ids:
                address = (
                    int(row.local_address).to_bytes(4, "little")
                    if family == _AF_INET
                    else bytes(row.local_address)
                )
                raw_udp.add((label, process_id, address, int(row.local_port)))
    if len(raw_tcp) > MAX_OWNED_ENDPOINTS or len(raw_udp) > MAX_OWNED_ENDPOINTS:
        raise OwnershipFailure("owned-listener-sentinel", "owned-listener-count-bound")
    return (
        _event_owned_endpoints(frozenset(raw_tcp), current_event_identity_by_pid),
        _event_owned_endpoints(frozenset(raw_udp), current_event_identity_by_pid),
    )


@dataclass
class _OwnedIntervalTracker:
    expected_flow_image: str
    expected_flow_runtime_image: str
    expected_flow_base_runtime_image: str
    expected_console_host_image: str
    expected_editor_helper_images: Mapping[str, str] = field(default_factory=dict)
    armed: bool = False
    baseline_total_processes: int = 0
    baseline_process_ids: frozenset[int] = frozenset()
    baseline_tcp: frozenset[_OwnedEndpoint] = frozenset()
    baseline_udp: frozenset[_OwnedEndpoint] = frozenset()
    distinct_process_ids: set[int] = field(default_factory=set)
    flow_process_ids: set[int] = field(default_factory=set)
    flow_runtime_process_ids: set[int] = field(default_factory=set)
    flow_base_runtime_process_ids: set[int] = field(default_factory=set)
    console_host_process_ids: set[int] = field(default_factory=set)
    editor_helper_process_ids: set[int] = field(default_factory=set)
    editor_helper_categories: set[str] = field(default_factory=set)
    active_processes: int = 0
    peak_active_processes: int = 0
    total_processes: int = 0

    def observe(  # noqa: PLR0912,PLR0913,PLR0915 - ownership categories are explicit
        self,
        *,
        total_processes: int,
        processes: Mapping[int, str],
        observed_processes: Mapping[int, str] | None = None,
        tcp: frozenset[_OwnedEndpoint],
        udp: frozenset[_OwnedEndpoint],
        arm: bool,
    ) -> None:
        if total_processes > MAX_OWNED_PROCESS_IDENTITIES:
            raise OwnershipFailure("owned-process-sentinel", "owned-process-count-bound")
        self.total_processes = max(self.total_processes, total_processes)
        self.active_processes = len(processes)
        self.peak_active_processes = max(self.peak_active_processes, len(processes))
        if self.peak_active_processes > MAX_CONCURRENT_OWNED_PROCESSES:
            raise OwnershipFailure("owned-process-sentinel", "owned-process-peak-bound")
        observed = dict(processes if observed_processes is None else observed_processes)
        if any(observed.get(process_id) != image for process_id, image in processes.items()):
            raise OwnershipFailure("owned-process-sentinel", "owned-process-observation-mismatch")
        self.distinct_process_ids.update(observed)
        if not self.armed:
            if arm:
                self.armed = True
                self.baseline_total_processes = total_processes
                self.baseline_process_ids = frozenset(self.distinct_process_ids)
                self.baseline_tcp = tcp
                self.baseline_udp = udp
            return
        if tcp - self.baseline_tcp:
            raise OwnershipFailure("owned-listener-sentinel", "unexpected-owned-tcp-listener")
        if udp - self.baseline_udp:
            raise OwnershipFailure("owned-listener-sentinel", "unexpected-owned-udp-listener")
        new_processes = {
            process_id: image
            for process_id, image in observed.items()
            if process_id not in self.baseline_process_ids
        }
        observed_flow_process_ids = {
            process_id
            for process_id, image in new_processes.items()
            if image == self.expected_flow_image
        }
        observed_flow_runtime_process_ids = {
            process_id
            for process_id, image in new_processes.items()
            if image == self.expected_flow_runtime_image
        }
        observed_flow_base_runtime_process_ids = {
            process_id
            for process_id, image in new_processes.items()
            if image == self.expected_flow_base_runtime_image
        }
        active_editor_helper_process_ids = {
            process_id
            for process_id, image in new_processes.items()
            if image in self.expected_editor_helper_images
        }
        self.flow_process_ids.update(observed_flow_process_ids)
        self.flow_runtime_process_ids.update(observed_flow_runtime_process_ids)
        self.flow_base_runtime_process_ids.update(observed_flow_base_runtime_process_ids)
        self.editor_helper_process_ids.update(active_editor_helper_process_ids)
        self.editor_helper_categories.update(
            self.expected_editor_helper_images[observed[process_id]]
            for process_id in active_editor_helper_process_ids
        )
        for process_id, image in new_processes.items():
            if image == self.expected_flow_image:
                continue
            if image == self.expected_flow_runtime_image and (
                observed_flow_process_ids
                or len(self.flow_runtime_process_ids) <= len(self.flow_process_ids)
            ):
                continue
            if image == self.expected_flow_base_runtime_image and (
                observed_flow_process_ids
                or observed_flow_runtime_process_ids
                or len(self.flow_base_runtime_process_ids) <= len(self.flow_process_ids)
            ):
                continue
            if process_id in self.editor_helper_process_ids:
                continue
            if process_id in self.console_host_process_ids:
                continue
            if image == self.expected_console_host_image and (
                observed_flow_process_ids
                or observed_flow_runtime_process_ids
                or observed_flow_base_runtime_process_ids
                or self.flow_process_ids
            ):
                self.console_host_process_ids.add(process_id)
                continue
            if image != self.expected_flow_image:
                raise OwnershipFailure(
                    "owned-process-sentinel",
                    f"unexpected-owned-process-{os.path.basename(image)}",
                )
        if len(self.flow_process_ids & set(processes)) > MAX_CONCURRENT_FLOW_SERVERS:
            raise OwnershipFailure("owned-process-sentinel", "overlapping-flow-processes")
        if len(self.flow_runtime_process_ids) > MAX_EXPECTED_FLOW_RUNTIMES:
            raise OwnershipFailure("owned-process-sentinel", "flow-runtime-total-bound")
        if len(self.flow_runtime_process_ids & set(processes)) > MAX_CONCURRENT_FLOW_RUNTIMES:
            raise OwnershipFailure("owned-process-sentinel", "flow-runtime-peak-bound")
        if len(self.flow_base_runtime_process_ids) > MAX_EXPECTED_FLOW_BASE_RUNTIMES:
            raise OwnershipFailure("owned-process-sentinel", "flow-base-runtime-total-bound")
        if (
            len(self.flow_base_runtime_process_ids & set(processes))
            > MAX_CONCURRENT_FLOW_BASE_RUNTIMES
        ):
            raise OwnershipFailure("owned-process-sentinel", "flow-base-runtime-peak-bound")
        if len(self.console_host_process_ids) > MAX_EXPECTED_CONSOLE_HOSTS:
            raise OwnershipFailure("owned-process-sentinel", "console-host-total-bound")
        if len(self.console_host_process_ids & set(processes)) > MAX_CONCURRENT_CONSOLE_HOSTS:
            raise OwnershipFailure("owned-process-sentinel", "console-host-peak-bound")
        if len(self.editor_helper_process_ids) > MAX_EXPECTED_EDITOR_HELPERS:
            raise OwnershipFailure(
                "owned-process-sentinel",
                "editor-helper-total-bound-"
                f"{len(self.editor_helper_process_ids)}-{MAX_EXPECTED_EDITOR_HELPERS}",
            )
        if len(self.editor_helper_process_ids & set(processes)) > MAX_CONCURRENT_EDITOR_HELPERS:
            raise OwnershipFailure("owned-process-sentinel", "editor-helper-peak-bound")
        post_activation_processes = total_processes - self.baseline_total_processes
        post_activation_limit = (
            EXPECTED_FLOW_SERVER_LAUNCHES
            + MAX_EXPECTED_FLOW_RUNTIMES
            + MAX_EXPECTED_FLOW_BASE_RUNTIMES
            + MAX_EXPECTED_CONSOLE_HOSTS
            + MAX_EXPECTED_EDITOR_HELPERS
        )
        if post_activation_processes > post_activation_limit:
            raise OwnershipFailure(
                "owned-process-sentinel",
                f"owned-process-total-bound-{post_activation_processes}-{post_activation_limit}",
            )

    def evidence(self) -> dict[str, object]:
        if not self.armed:
            raise OwnershipFailure("owned-process-sentinel", "sentinel-never-armed")
        post_activation_total = self.total_processes - self.baseline_total_processes
        if post_activation_total != (
            len(self.flow_process_ids)
            + len(self.console_host_process_ids)
            + len(self.flow_runtime_process_ids)
            + len(self.flow_base_runtime_process_ids)
            + len(self.editor_helper_process_ids)
        ):
            raise OwnershipFailure("owned-process-sentinel", "unobserved-owned-process")
        if len(self.flow_process_ids) != EXPECTED_FLOW_SERVER_LAUNCHES:
            raise OwnershipFailure("owned-process-sentinel", "flow-launch-count-mismatch")
        if len(self.flow_runtime_process_ids) != MAX_EXPECTED_FLOW_RUNTIMES:
            raise OwnershipFailure("owned-process-sentinel", "flow-runtime-count-mismatch")
        if len(self.flow_base_runtime_process_ids) != MAX_EXPECTED_FLOW_BASE_RUNTIMES:
            raise OwnershipFailure("owned-process-sentinel", "flow-base-runtime-count-mismatch")
        if self.active_processes != 0:
            raise OwnershipFailure("owned-process-sentinel", "owned-process-cleanup-failed")
        return {
            "baseline_owned_processes": self.baseline_total_processes,
            "baseline_tcp_listeners": len(self.baseline_tcp),
            "baseline_udp_listeners": len(self.baseline_udp),
            "flow_language_server_launches": len(self.flow_process_ids),
            "flow_runtime_processes": len(self.flow_runtime_process_ids),
            "flow_base_runtime_processes": len(self.flow_base_runtime_process_ids),
            "expected_console_hosts": len(self.console_host_process_ids),
            "expected_editor_helper_categories": sorted(self.editor_helper_categories),
            "expected_editor_helpers": len(self.editor_helper_process_ids),
            "owned_tcp_listeners": 0,
            "owned_udp_listeners": 0,
            "peak_owned_processes": self.peak_active_processes,
            "total_owned_process_identities": self.total_processes,
            "unexpected_owned_processes": 0,
        }


class _WindowsOwnedIntervalMonitor:
    def __init__(
        self,
        expected_flow: Path,
        expected_editor: Path,
        expected_ripgrep: Path,
        request: Path,
        ready: Path,
    ) -> None:
        windows = Path(os.environ.get("SystemRoot", r"C:\Windows"))
        self._tracker = _OwnedIntervalTracker(
            os.path.normcase(str(expected_flow)),
            os.path.normcase(str(expected_flow.parent / "python.exe")),
            os.path.normcase(str(_venv_base_executable(expected_flow))),
            os.path.normcase(str(windows / "System32" / "conhost.exe")),
            {
                os.path.normcase(str(expected_editor)): "installed-vscode",
                os.path.normcase(str(expected_ripgrep)): "vscode-bundled-ripgrep",
            },
        )
        self._request = request
        self._ready = ready
        self._job_events = _WindowsJobEventObserver()
        self._baseline_signature: (
            tuple[
                int,
                frozenset[int],
                frozenset[_OwnedEndpoint],
                frozenset[_OwnedEndpoint],
            ]
            | None
        ) = None
        self._baseline_stable_since = 0.0
        self._next_sample = 0.0
        self._closed = False

    def __call__(self, process: subprocess.Popen[bytes]) -> None:
        self._job_events.start(process)
        now = time.monotonic()
        if process.poll() is None and now < self._next_sample:
            return
        self._next_sample = now + OWNED_MONITOR_INTERVAL_SECONDS
        total_processes, process_ids = _windows_job_snapshot(process)
        processes, current_event_identity_by_pid = self._job_events.active_snapshot(process_ids)
        tcp, udp = _windows_owned_endpoints(process_ids, current_event_identity_by_pid)
        observed_processes = self._job_events.images()
        observed_processes.update(processes)
        was_armed = self._tracker.armed
        arm = was_armed
        if self._request.is_file() and not was_armed:
            signature = (total_processes, frozenset(processes), tcp, udp)
            if signature != self._baseline_signature:
                self._baseline_signature = signature
                self._baseline_stable_since = now
            elif now - self._baseline_stable_since >= BASELINE_SETTLE_SECONDS:
                arm = True
        self._tracker.observe(
            total_processes=total_processes,
            processes=processes,
            observed_processes=observed_processes,
            tcp=tcp,
            udp=udp,
            arm=arm,
        )
        if arm and not was_armed:
            self._ready.write_text("ready\n", encoding="utf-8")

    def close(self) -> None:
        if not self._closed:
            self._job_events.close()
            self._closed = True

    def evidence(self) -> dict[str, object]:
        self.close()
        event_images = self._job_events.images()
        self._tracker.observe(
            total_processes=self._tracker.total_processes,
            processes={},
            observed_processes=event_images,
            tcp=self._tracker.baseline_tcp,
            udp=self._tracker.baseline_udp,
            arm=False,
        )
        evidence = self._tracker.evidence()
        evidence["job_completion_processes"] = len(event_images)
        return evidence


def _regular_file(path: Path, *, stage: str) -> Path:
    try:
        lexical = Path(os.path.abspath(path.expanduser()))
        metadata = lexical.lstat()
        resolved = lexical.resolve(strict=True)
    except (OSError, ValueError) as exc:
        raise ExtensionHostFailure(stage, f"stat-{type(exc).__name__}") from None
    reparse = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    attributes = getattr(metadata, "st_file_attributes", 0)
    if (
        not stat.S_ISREG(metadata.st_mode)
        or stat.S_ISLNK(metadata.st_mode)
        or bool(attributes & reparse)
        or os.path.normcase(str(lexical)) != os.path.normcase(str(resolved))
    ):
        raise ExtensionHostFailure(stage, "regular-unlinked-file-required")
    return lexical


def _venv_base_executable(flow_executable: Path) -> Path:
    configuration = flow_executable.parent.parent / "pyvenv.cfg"
    try:
        lines = configuration.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise ExtensionHostFailure("flow-base-runtime", f"config-{type(exc).__name__}") from None
    values = [
        line.partition("=")[2].strip()
        for line in lines
        if line.partition("=")[0].strip().casefold() == "executable"
    ]
    if len(values) != 1:
        raise ExtensionHostFailure("flow-base-runtime", "exact-executable-required")
    executable = _regular_file(Path(values[0]), stage="flow-base-runtime")
    if executable.name.casefold() != "python.exe":
        raise ExtensionHostFailure("flow-base-runtime", "python-executable-required")
    return executable


def _environment(secret_marker: str) -> dict[str, str]:
    environment = os.environ.copy()
    for name in (
        "ELECTRON_RUN_AS_NODE",
        "FLOW_EXTENSION_PATH",
        "PYTHONPATH",
        "VSCODE_DEV",
        "VSCODE_EXTENSIONS",
        "VSCODE_PORTABLE",
    ):
        environment.pop(name, None)
    environment["PYTHONUTF8"] = "1"
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    environment["M10_EXTENSION_HOST_SECRET"] = secret_marker
    return environment


def _owned(  # noqa: PLR0913 - ownership controls are intentionally explicit
    stage: str,
    command: Sequence[str],
    *,
    cwd: Path,
    environment: dict[str, str],
    timeout: int = 30,
    wait_for_owned_descendants: bool = False,
    expected: int | tuple[int, ...] = 0,
    owned_observer: Callable[[subprocess.Popen[bytes]], None] | None = None,
) -> subprocess.CompletedProcess[bytes]:
    try:
        return run_owned(
            stage,
            command,
            cwd=cwd,
            environment=environment,
            expected=expected,
            timeout=timeout,
            secret_marker=environment["M10_EXTENSION_HOST_SECRET"],
            sensitive_markers=REDACTION_MARKERS,
            wait_for_owned_descendants=wait_for_owned_descendants,
            owned_observer=owned_observer,
        )
    except OwnershipFailure as exc:
        raise ExtensionHostFailure(stage, exc.detail) from None


def _vscode_version(executable: Path, expected: str) -> str:
    install_root = executable.parent
    candidates = sorted(install_root.glob("*/resources/app/package.json"))
    versions: list[str] = []
    for candidate in candidates:
        try:
            payload = json.loads(candidate.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(payload, dict) and isinstance(payload.get("version"), str):
            versions.append(payload["version"])
    if versions.count(expected) != 1:
        raise ExtensionHostFailure("vscode-version", "installed-version-mismatch")
    return expected


def _vscode_ripgrep(executable: Path) -> Path:
    candidates = sorted(
        executable.parent.glob(
            "*/resources/app/node_modules.asar.unpacked/"
            "@vscode/ripgrep-universal/bin/win32-x64/rg.exe"
        )
    )
    if len(candidates) != 1:
        raise ExtensionHostFailure("vscode-ripgrep", "exact-installed-helper-required")
    return _regular_file(candidates[0], stage="vscode-ripgrep")


def _canonical_json(value: object) -> str:
    return json.dumps(value, indent=2, sort_keys=True) + "\n"


def _extension_lock(version: str) -> dict[str, object]:
    return {
        "extensions": [
            {
                "manifest": {
                    "configuration_keys": [],
                    "description": "Static Extension Host sentinel metadata.",
                    "flow_compatibility": ">=2.2.0rc1,<3.0",
                    "hooks": [
                        {
                            "arguments": [
                                {
                                    "description": "Opaque private test value.",
                                    "name": "value",
                                    "position": 0,
                                    "required": True,
                                    "roles": ["opaque"],
                                    "sensitive": True,
                                }
                            ],
                            "capability": "testing",
                            "description": "Static sentinel hook.",
                            "destructive": False,
                            "executes_callable": False,
                            "maturity": "preview",
                            "name": "ping",
                            "optional_dependency": None,
                            "side_effects": ["none"],
                        }
                    ],
                    "name": "sentinel.extension",
                    "namespace": "fixture",
                    "schema_version": "2.0",
                    "version": "1.0.0",
                },
                "source": {"kind": "module", "value": "sentinel_extension"},
            }
        ],
        "flow_version": version,
        "schema_version": "2.0",
    }


def _m11_authoring_fixture(path: Path) -> tuple[bytes, str]:
    fixture = _regular_file(path, stage="m11-authoring-fixture")
    manifest_path = _regular_file(
        ROOT / "dogfood" / "m11" / "corpus.json",
        stage="m11-corpus-manifest",
    )
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ExtensionHostFailure("m11-corpus-manifest", f"read-{type(exc).__name__}") from None
    profiles = manifest.get("profiles") if isinstance(manifest, dict) else None
    authoring = [
        profile
        for profile in profiles or []
        if isinstance(profile, dict) and profile.get("id") == "authoring-lsp-editor-workspace"
    ]
    if len(authoring) != 1:
        raise ExtensionHostFailure("m11-corpus-manifest", "authoring-profile-count")
    profile = authoring[0]
    if (
        profile.get("path") != "authoring/workspace.flow"
        or profile.get("surface_harnesses")
        != {
            "actual-extension-host": ["vscode"],
            "installed-corpus": ["check", "format", "language-service", "lsp"],
        }
        or set(profile.get("surfaces", []))
        != {"check", "format", "language-service", "lsp", "vscode"}
    ):
        raise ExtensionHostFailure("m11-corpus-manifest", "authoring-surface-contract")
    tracked = _regular_file(
        manifest_path.parent / "authoring" / "workspace.flow",
        stage="m11-tracked-authoring-fixture",
    )
    try:
        data = fixture.read_bytes()
        tracked_data = tracked.read_bytes()
    except OSError as exc:
        raise ExtensionHostFailure("m11-authoring-fixture", f"read-{type(exc).__name__}") from None
    if data != tracked_data:
        raise ExtensionHostFailure("m11-authoring-fixture", "tracked-bytes-mismatch")
    return data, hashlib.sha256(data).hexdigest()


def _write_workspace(
    root: Path,
    flow_executable: Path,
    version: str,
    m11_authoring: bytes,
) -> Path:
    flows = root / "flows"
    flows.mkdir(parents=True)
    m11 = root / "m11" / "authoring"
    m11.mkdir(parents=True)
    (root / ".vscode").mkdir()
    (flows / "main.flow").write_text(
        "workflow greet(name):\n"
        "  return name\n\n"
        'result = greet("Ada")\n'
        'value = read("data.txt")\n'
        'fixture.ping("M10_EXTENSION_HOST_PRIVATE_ARGUMENT")\n'
        "# M10_EXTENSION_HOST_SOURCE_COMMENT\n"
        'write("runtime-output.marker", "must not execute")\n',
        encoding="utf-8",
    )
    (flows / "diagnostic.flow").write_text("missing_operation()\n", encoding="utf-8")
    (flows / "format.flow").write_text("value = 1", encoding="utf-8")
    m11_document = m11 / "workspace.flow"
    m11_document.write_bytes(m11_authoring)
    (root / "flow.toml").write_text(
        """[project]
schema_version = "1.0"
name = "extension-host-m10"
default_entry = "main"

[entries]
main = "flows/main.flow"

[locking]
required = true
path = "flow.project.lock.json"

[extensions]
lockfile = "flow.extensions.lock.json"
sources = ["sentinel_extension"]

[policy]
path = "flow.policy.toml"

[runtime]
working_dir = "."
shell_timeout = 10

[environment.M10_EXTENSION_HOST_SECRET]
from_env = "M10_EXTENSION_HOST_SECRET"
secret = true
required = true
""",
        encoding="utf-8",
    )
    (root / "flow.policy.toml").write_text(
        """[policy]
destructive = "deny"
incomplete_plan = "deny"
schema_version = "1.0"

[filesystem]
read_roots = []
write_roots = []
""",
        encoding="utf-8",
    )
    (root / "flow.extensions.lock.json").write_text(
        _canonical_json(_extension_lock(version)), encoding="utf-8"
    )
    (root / "sentinel_extension.py").write_text(
        "from pathlib import Path\n"
        "Path('extension-import.marker').write_text('imported', encoding='utf-8')\n"
        "raise RuntimeError('static editor activity imported extension code')\n",
        encoding="utf-8",
    )
    settings = {
        "chat.disableAIFeatures": True,
        "extensions.autoCheckUpdates": False,
        "extensions.autoUpdate": False,
        "git.enabled": False,
        "flow.executablePath": str(flow_executable),
        "flow.format.enable": True,
        "flow.previewCompletions": True,
        "flow.trace.server": "off",
        "security.workspace.trust.enabled": False,
        "telemetry.telemetryLevel": "off",
        "update.mode": "none",
        "workbench.startupEditor": "none",
    }
    (root / ".vscode" / "settings.json").write_text(_canonical_json(settings), encoding="utf-8")
    return m11_document


def _project_lock(flow_executable: Path, workspace: Path, environment: dict[str, str]) -> None:
    result = _owned(
        "project-lock",
        [
            str(flow_executable),
            "project",
            "lock",
            "--path",
            str(workspace),
            "--format",
            "json",
        ],
        cwd=workspace,
        environment=environment,
    )
    try:
        payload = json.loads(result.stdout)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ExtensionHostFailure("project-lock", "invalid-json") from exc
    if not isinstance(payload, Mapping) or payload.get("result") != "written":
        raise ExtensionHostFailure("project-lock", "unexpected-result")
    if (workspace / "extension-import.marker").exists():
        raise ExtensionHostFailure("project-lock", "extension-imported")


def _bounded_state(root: Path) -> tuple[int, int]:
    entries = 0
    total = 0
    for path in root.rglob("*"):
        entries += 1
        if entries > MAX_STATE_ENTRIES:
            raise ExtensionHostFailure("state-bounds", "entry-limit")
        metadata = path.lstat()
        if stat.S_ISLNK(metadata.st_mode):
            raise ExtensionHostFailure("state-bounds", "link-rejected")
        if path.is_file():
            if metadata.st_size > MAX_STATE_FILE_BYTES:
                raise ExtensionHostFailure(
                    "state-bounds",
                    f"file-size-limit-{path.name[:80]}-{metadata.st_size}",
                )
            total += metadata.st_size
            if total > MAX_STATE_TOTAL_BYTES:
                raise ExtensionHostFailure("state-bounds", "aggregate-size-limit")
    return entries, total


def _result(output: bytes, expected: Mapping[str, object]) -> dict[str, object]:
    matches = RESULT_PATTERN.findall(output)
    if len(matches) != 1:
        raise ExtensionHostFailure("extension-host-result", "result-record-count")
    try:
        payload = json.loads(matches[0])
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ExtensionHostFailure("extension-host-result", "invalid-json") from exc
    if not isinstance(payload, dict):
        raise ExtensionHostFailure("extension-host-result", "object-required")
    for name, value in expected.items():
        if payload.get(name) != value:
            raise ExtensionHostFailure("extension-host-result", f"mismatch-{name}")
    return payload


def _validate(arguments: argparse.Namespace) -> dict[str, object]:  # noqa: PLR0915
    if os.name != "nt":
        raise ExtensionHostFailure("owned-process-sentinel", "platform-blocked")
    vscode = _regular_file(arguments.vscode_executable, stage="vscode-executable")
    flow = _regular_file(arguments.flow_executable, stage="flow-executable")
    vscode_ripgrep = _vscode_ripgrep(vscode)
    m11_authoring, m11_authoring_sha256 = _m11_authoring_fixture(arguments.m11_corpus_workspace)
    if not EXTENSION_TESTS.is_file():
        raise ExtensionHostFailure("editor-build", "extension-tests-missing")
    vscode_version = _vscode_version(vscode, arguments.expected_vscode_version)
    environment = _environment(secrets.token_hex(24))
    version_result = _owned(
        "flow-version",
        [str(flow), "--version"],
        cwd=ROOT,
        environment=environment,
    )
    if version_result.stdout.decode("utf-8", errors="replace").strip() != (
        f"flow {arguments.expected_flow_version}"
    ):
        raise ExtensionHostFailure("flow-version", "candidate-version-mismatch")

    temporary_identity = ""
    with tempfile.TemporaryDirectory(prefix="flow-extension-host-") as raw_temporary:
        temporary = Path(raw_temporary)
        temporary_identity = raw_temporary
        workspace = temporary / "workspace"
        user_data = temporary / "user-data"
        extensions = temporary / "extensions"
        workspace.mkdir()
        user_data.mkdir()
        extensions.mkdir()
        m11_document = _write_workspace(
            workspace,
            flow,
            arguments.expected_flow_version,
            m11_authoring,
        )
        _project_lock(flow, workspace, environment)
        environment["FLOW_EH_EXPECTED_FLOW_PATH"] = str(flow)
        environment["FLOW_EH_EXPECTED_FLOW_VERSION"] = arguments.expected_flow_version
        environment["FLOW_EH_EXPECTED_M11_SHA256"] = m11_authoring_sha256
        environment["FLOW_EH_M11_RELATIVE_PATH"] = m11_document.relative_to(workspace).as_posix()
        sentinel_request = workspace / ".flow-sentinel-request"
        sentinel_ready = workspace / ".flow-sentinel-ready"
        owned_monitor = _WindowsOwnedIntervalMonitor(
            flow,
            vscode,
            vscode_ripgrep,
            sentinel_request,
            sentinel_ready,
        )
        command = [
            str(vscode),
            "--disable-extensions",
            "--disable-extension=vscode.git",
            "--disable-gpu",
            "--disable-workspace-trust",
            "--no-sandbox",
            "--new-window",
            "--skip-release-notes",
            "--skip-welcome",
            "--sync=off",
            "--wait",
            f"--extensionDevelopmentPath={EDITOR}",
            f"--extensionTestsPath={EXTENSION_TESTS}",
            f"--extensions-dir={extensions}",
            f"--user-data-dir={user_data}",
            str(workspace),
        ]
        try:
            completed = _owned(
                "extension-host",
                command,
                cwd=workspace,
                environment=environment,
                timeout=TOTAL_TIMEOUT_SECONDS,
                wait_for_owned_descendants=True,
                expected=(0, 1),
                owned_observer=owned_monitor,
            )
        finally:
            owned_monitor.close()
        if completed.returncode != 0:
            output = (completed.stdout + completed.stderr).decode(
                "utf-8",
                errors="replace",
            )
            diagnostic_lines = [
                line
                for line in output.splitlines()
                if re.search(
                    r"error|fail|assert|extension host test|exthost|flow_",
                    line,
                    flags=re.IGNORECASE,
                )
            ]
            assertion_index = output.rfind("AssertionError")
            diagnostic_excerpt = (
                output[assertion_index : assertion_index + 4_000]
                if assertion_index >= 0
                else " | ".join(diagnostic_lines[-20:]) or output[-8_000:]
            )
            summary = bounded_token(
                diagnostic_excerpt,
                limit=800,
            )
            raise ExtensionHostFailure(
                "extension-host",
                f"exit-{completed.returncode}-{summary}",
            )
        payload = _result(
            completed.stdout + completed.stderr,
            {
                "activation": True,
                "candidateFlowVersion": arguments.expected_flow_version,
                "diagnostics": True,
                "extensionVersion": "0.0.0-private.1",
                "failedRestartCleanup": True,
                "formatting": True,
                "flowLanguageServerLaunches": EXPECTED_FLOW_SERVER_LAUNCHES,
                "languageFeatures": 6,
                "maxConcurrentFlowLanguageServers": 1,
                "m11DocumentSha256": m11_authoring_sha256,
                "m11Provider": "document-symbols",
                "nonExecution": True,
                "outputCommand": True,
                "recovery": True,
                "restart": True,
                "serverActiveAfterRecovery": 1,
                "serverActiveAfterFailedRestart": 0,
                "tcpListenerAttempts": 0,
                "udpListenerAttempts": 0,
                "unexpectedChildProcessAttempts": 0,
                "vscodeVersion": vscode_version,
                "watchedRefreshes": 5,
            },
        )
        interval_evidence = owned_monitor.evidence()
        for marker in (
            "extension-import.marker",
            "runtime-output.marker",
            "secret-resolution.marker",
        ):
            if (workspace / marker).exists():
                raise ExtensionHostFailure("non-execution", f"marker-{marker}")
        sentinel_request.unlink(missing_ok=True)
        sentinel_ready.unlink(missing_ok=True)
        entries, state_bytes = _bounded_state(temporary)
        evidence = {
            "activation": payload["activation"],
            "baseline_owned_processes": interval_evidence["baseline_owned_processes"],
            "baseline_tcp_listeners": interval_evidence["baseline_tcp_listeners"],
            "baseline_udp_listeners": interval_evidence["baseline_udp_listeners"],
            "candidate_flow_version": arguments.expected_flow_version,
            "cleanup": True,
            "diagnostics": payload["diagnostics"],
            "extension_version": payload["extensionVersion"],
            "failed_restart_cleanup": payload["failedRestartCleanup"],
            "expected_console_hosts": interval_evidence["expected_console_hosts"],
            "expected_editor_helper_categories": interval_evidence[
                "expected_editor_helper_categories"
            ],
            "expected_editor_helpers": interval_evidence["expected_editor_helpers"],
            "formatting": payload["formatting"],
            "flow_base_runtime_processes": interval_evidence["flow_base_runtime_processes"],
            "flow_language_server_launches": interval_evidence["flow_language_server_launches"],
            "flow_runtime_processes": interval_evidence["flow_runtime_processes"],
            "language_features": payload["languageFeatures"],
            "job_completion_processes": interval_evidence["job_completion_processes"],
            "max_concurrent_flow_language_servers": payload["maxConcurrentFlowLanguageServers"],
            "m11_document_sha256": payload["m11DocumentSha256"],
            "m11_provider": payload["m11Provider"],
            "non_execution": payload["nonExecution"],
            "output_command": payload["outputCommand"],
            "owned_process_cleanup": True,
            "owned_tcp_listeners": interval_evidence["owned_tcp_listeners"],
            "owned_udp_listeners": interval_evidence["owned_udp_listeners"],
            "peak_owned_processes": interval_evidence["peak_owned_processes"],
            "recovery": payload["recovery"],
            "restart": payload["restart"],
            "server_active_after_recovery": payload["serverActiveAfterRecovery"],
            "server_active_after_failed_restart": payload["serverActiveAfterFailedRestart"],
            "state_bytes": state_bytes,
            "state_entries": entries,
            "status": "passed",
            "tcp_listener_attempts": payload["tcpListenerAttempts"],
            "total_owned_process_identities": interval_evidence["total_owned_process_identities"],
            "udp_listener_attempts": payload["udpListenerAttempts"],
            "unexpected_child_process_attempts": payload["unexpectedChildProcessAttempts"],
            "unexpected_owned_processes": interval_evidence["unexpected_owned_processes"],
            "vscode_executable": vscode.name,
            "vscode_version": vscode_version,
            "watched_refreshes": payload["watchedRefreshes"],
        }
    if Path(temporary_identity).exists():
        raise ExtensionHostFailure("cleanup", "temporary-state-remained")
    return evidence


def _parse_arguments(arguments: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vscode-executable", required=True, type=Path)
    parser.add_argument("--expected-vscode-version", required=True)
    parser.add_argument("--flow-executable", required=True, type=Path)
    parser.add_argument("--expected-flow-version", required=True)
    parser.add_argument(
        "--m11-corpus-workspace",
        default=ROOT / "dogfood" / "m11" / "authoring" / "workspace.flow",
        type=Path,
    )
    return parser.parse_args(arguments)


def main(arguments: Sequence[str] | None = None) -> int:
    parsed = _parse_arguments(arguments)
    try:
        evidence = _validate(parsed)
    except ExtensionHostFailure as exc:
        print(
            json.dumps(
                {"detail": exc.detail, "stage": exc.stage, "status": "failed"},
                sort_keys=True,
            )
        )
        return 1
    print(json.dumps(evidence, sort_keys=True))
    return 0


if __name__ == "__main__":  # pragma: no cover - CLI wrapper
    raise SystemExit(main())
