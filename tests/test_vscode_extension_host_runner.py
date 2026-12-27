from __future__ import annotations

import os
import secrets
import sys
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))

import run_vscode_extension_host as runner  # noqa: E402
import smoke_dogfood_upgrade as ownership  # noqa: E402
from smoke_dogfood_upgrade import HarnessFailure  # noqa: E402

FLOW_IMAGE = "candidate-flow.exe"
FLOW_RUNTIME_IMAGE = "candidate-venv-python.exe"
FLOW_BASE_RUNTIME_IMAGE = "candidate-base-python.exe"
CONSOLE_HOST_IMAGE = "windows-conhost.exe"
EDITOR_HELPER_IMAGE = "vscode-ripgrep.exe"


def _tracker() -> runner._OwnedIntervalTracker:
    return runner._OwnedIntervalTracker(
        FLOW_IMAGE,
        FLOW_RUNTIME_IMAGE,
        FLOW_BASE_RUNTIME_IMAGE,
        CONSOLE_HOST_IMAGE,
    )


def _arm(tracker: runner._OwnedIntervalTracker) -> None:
    tracker.observe(
        total_processes=2,
        processes={1: "code.exe", 2: "code.exe"},
        tcp=frozenset(),
        udp=frozenset(),
        arm=True,
    )


def test_owned_interval_tracker_accepts_three_exact_sequential_flow_launches() -> None:
    tracker = _tracker()
    _arm(tracker)
    tracker.observe(
        total_processes=6,
        processes={
            1: "code.exe",
            2: "code.exe",
            3: FLOW_IMAGE,
            4: FLOW_RUNTIME_IMAGE,
            5: FLOW_BASE_RUNTIME_IMAGE,
            6: CONSOLE_HOST_IMAGE,
        },
        tcp=frozenset(),
        udp=frozenset(),
        arm=True,
    )
    tracker.observe(
        total_processes=10,
        processes={
            1: "code.exe",
            2: "code.exe",
            7: FLOW_IMAGE,
            8: FLOW_RUNTIME_IMAGE,
            9: FLOW_BASE_RUNTIME_IMAGE,
            10: CONSOLE_HOST_IMAGE,
        },
        tcp=frozenset(),
        udp=frozenset(),
        arm=True,
    )
    tracker.observe(
        total_processes=14,
        processes={
            1: "code.exe",
            2: "code.exe",
            11: FLOW_IMAGE,
            12: FLOW_RUNTIME_IMAGE,
            13: FLOW_BASE_RUNTIME_IMAGE,
            14: CONSOLE_HOST_IMAGE,
        },
        tcp=frozenset(),
        udp=frozenset(),
        arm=True,
    )
    tracker.observe(
        total_processes=14,
        processes={},
        tcp=frozenset(),
        udp=frozenset(),
        arm=True,
    )

    assert tracker.evidence() == {
        "baseline_owned_processes": 2,
        "baseline_tcp_listeners": 0,
        "baseline_udp_listeners": 0,
        "expected_console_hosts": 3,
        "expected_editor_helper_categories": [],
        "expected_editor_helpers": 0,
        "flow_base_runtime_processes": 3,
        "flow_language_server_launches": 3,
        "flow_runtime_processes": 3,
        "owned_tcp_listeners": 0,
        "owned_udp_listeners": 0,
        "peak_owned_processes": 6,
        "total_owned_process_identities": 14,
        "unexpected_owned_processes": 0,
    }


def test_owned_interval_tracker_accepts_event_observed_transient_launch_chains() -> None:
    tracker = _tracker()
    _arm(tracker)
    for offset, total in ((3, 6), (7, 10), (11, 14)):
        observed = {
            1: "code.exe",
            2: "code.exe",
            offset: FLOW_IMAGE,
            offset + 1: FLOW_RUNTIME_IMAGE,
            offset + 2: FLOW_BASE_RUNTIME_IMAGE,
            offset + 3: CONSOLE_HOST_IMAGE,
        }
        tracker.observe(
            total_processes=total,
            processes={1: "code.exe", 2: "code.exe"},
            observed_processes=observed,
            tcp=frozenset(),
            udp=frozenset(),
            arm=True,
        )
    tracker.observe(
        total_processes=14,
        processes={},
        observed_processes={
            process_id: image
            for process_id, image in {
                3: FLOW_IMAGE,
                4: FLOW_RUNTIME_IMAGE,
                5: FLOW_BASE_RUNTIME_IMAGE,
                6: CONSOLE_HOST_IMAGE,
                7: FLOW_IMAGE,
                8: FLOW_RUNTIME_IMAGE,
                9: FLOW_BASE_RUNTIME_IMAGE,
                10: CONSOLE_HOST_IMAGE,
                11: FLOW_IMAGE,
                12: FLOW_RUNTIME_IMAGE,
                13: FLOW_BASE_RUNTIME_IMAGE,
                14: CONSOLE_HOST_IMAGE,
            }.items()
        },
        tcp=frozenset(),
        udp=frozenset(),
        arm=True,
    )

    evidence = tracker.evidence()
    assert evidence["total_owned_process_identities"] == 14
    assert evidence["flow_language_server_launches"] == 3
    assert evidence["flow_runtime_processes"] == 3
    assert evidence["flow_base_runtime_processes"] == 3
    assert evidence["expected_console_hosts"] == 3


def test_owned_interval_tracker_rejects_event_observed_unlisted_transient() -> None:
    tracker = _tracker()
    _arm(tracker)
    with pytest.raises(HarnessFailure, match=r"unexpected-owned-process-other\.exe"):
        tracker.observe(
            total_processes=3,
            processes={1: "code.exe", 2: "code.exe"},
            observed_processes={1: "code.exe", 2: "code.exe", 3: "other.exe"},
            tcp=frozenset(),
            udp=frozenset(),
            arm=True,
        )


def test_job_event_observer_assigns_unique_identities_when_pid_is_reused() -> None:
    observer = runner._WindowsJobEventObserver()
    observer._record_process_event(4000, FLOW_IMAGE)
    observer._record_process_event(4000, FLOW_RUNTIME_IMAGE)

    assert observer.images() == {-1: FLOW_IMAGE, -2: FLOW_RUNTIME_IMAGE}
    images, identity_by_pid = observer.active_snapshot(frozenset({4000}))
    assert images == {-2: FLOW_RUNTIME_IMAGE}
    assert identity_by_pid == {4000: -2}


@pytest.mark.parametrize("protocol", ["tcp4", "udp4"])
def test_owned_endpoint_accepts_unchanged_baseline_event_identity(protocol: str) -> None:
    tracker = _tracker()
    raw_endpoint = frozenset({(protocol, 4000, b"\0\0\0\0", 1234)})
    baseline = runner._event_owned_endpoints(raw_endpoint, {4000: -1})
    tracker.observe(
        total_processes=1,
        processes={-1: "code.exe"},
        tcp=baseline if protocol == "tcp4" else frozenset(),
        udp=baseline if protocol == "udp4" else frozenset(),
        arm=True,
    )
    tracker.observe(
        total_processes=1,
        processes={-1: "code.exe"},
        tcp=baseline if protocol == "tcp4" else frozenset(),
        udp=baseline if protocol == "udp4" else frozenset(),
        arm=True,
    )


@pytest.mark.parametrize(
    ("protocol", "later_port", "detail"),
    [
        ("tcp4", 1234, "unexpected-owned-tcp-listener"),
        ("tcp4", 4321, "unexpected-owned-tcp-listener"),
        ("udp4", 1234, "unexpected-owned-udp-listener"),
        ("udp4", 4321, "unexpected-owned-udp-listener"),
    ],
)
def test_owned_endpoint_rejects_reused_pid_with_new_event_identity(
    protocol: str, later_port: int, detail: str
) -> None:
    tracker = _tracker()
    baseline_raw = frozenset({(protocol, 4000, b"\0\0\0\0", 1234)})
    baseline = runner._event_owned_endpoints(baseline_raw, {4000: -1})
    tracker.observe(
        total_processes=1,
        processes={-1: "code.exe"},
        tcp=baseline if protocol == "tcp4" else frozenset(),
        udp=baseline if protocol == "udp4" else frozenset(),
        arm=True,
    )
    later_raw = frozenset({(protocol, 4000, b"\0\0\0\0", later_port)})
    later = runner._event_owned_endpoints(later_raw, {4000: -2})
    with pytest.raises(HarnessFailure) as excinfo:
        tracker.observe(
            total_processes=2,
            processes={-2: "code.exe"},
            observed_processes={-1: "code.exe", -2: "code.exe"},
            tcp=later if protocol == "tcp4" else frozenset(),
            udp=later if protocol == "udp4" else frozenset(),
            arm=True,
        )
    assert excinfo.value.detail == detail


@pytest.mark.parametrize("protocol", ["tcp4", "udp4"])
def test_owned_endpoint_rejects_missing_current_event_identity(protocol: str) -> None:
    raw_endpoint = frozenset({(protocol, 4000, b"\0\0\0\0", 1234)})
    with pytest.raises(HarnessFailure) as excinfo:
        runner._event_owned_endpoints(raw_endpoint, {})
    assert excinfo.value.detail == "owned-listener-current-event-identity-unavailable"


def test_m11_authoring_fixture_is_manifest_bound_and_exact(tmp_path: Path) -> None:
    tracked = (
        Path(__file__).resolve().parents[1] / "dogfood" / "m11" / "authoring" / "workspace.flow"
    )
    data, digest = runner._m11_authoring_fixture(tracked)

    assert data == tracked.read_bytes()
    assert len(digest) == 64

    altered = tmp_path / "workspace.flow"
    altered.write_bytes(data + b"\n")
    with pytest.raises(runner.ExtensionHostFailure, match="tracked-bytes-mismatch"):
        runner._m11_authoring_fixture(altered)


def test_owned_interval_tracker_accepts_one_bounded_late_editor_helper() -> None:
    tracker = runner._OwnedIntervalTracker(
        FLOW_IMAGE,
        FLOW_RUNTIME_IMAGE,
        FLOW_BASE_RUNTIME_IMAGE,
        CONSOLE_HOST_IMAGE,
        {EDITOR_HELPER_IMAGE: "vscode-bundled-ripgrep"},
    )
    _arm(tracker)
    tracker.observe(
        total_processes=3,
        processes={1: "code.exe", 2: "code.exe"},
        observed_processes={1: "code.exe", 2: "code.exe", 3: EDITOR_HELPER_IMAGE},
        tcp=frozenset(),
        udp=frozenset(),
        arm=True,
    )
    assert tracker.editor_helper_categories == {"vscode-bundled-ripgrep"}
    tracker = runner._OwnedIntervalTracker(
        FLOW_IMAGE,
        FLOW_RUNTIME_IMAGE,
        FLOW_BASE_RUNTIME_IMAGE,
        CONSOLE_HOST_IMAGE,
        {EDITOR_HELPER_IMAGE: "vscode-bundled-ripgrep"},
    )
    _arm(tracker)
    with pytest.raises(HarnessFailure, match="editor-helper-total-bound"):
        tracker.observe(
            total_processes=4,
            processes={
                1: "code.exe",
                2: "code.exe",
                3: EDITOR_HELPER_IMAGE,
                4: EDITOR_HELPER_IMAGE,
            },
            tcp=frozenset(),
            udp=frozenset(),
            arm=True,
        )


def test_owned_interval_tracker_rejects_unlisted_late_editor_process() -> None:
    tracker = runner._OwnedIntervalTracker(
        FLOW_IMAGE,
        FLOW_RUNTIME_IMAGE,
        FLOW_BASE_RUNTIME_IMAGE,
        CONSOLE_HOST_IMAGE,
        {EDITOR_HELPER_IMAGE: "vscode-bundled-ripgrep"},
    )
    _arm(tracker)

    with pytest.raises(HarnessFailure, match=r"unexpected-owned-process-other\.exe"):
        tracker.observe(
            total_processes=3,
            processes={1: "code.exe", 2: "code.exe", 3: "other.exe"},
            tcp=frozenset(),
            udp=frozenset(),
            arm=True,
        )


def test_m11_process_model_uses_tight_evidence_supported_limits() -> None:
    assert runner.BASELINE_SETTLE_SECONDS == 5.0
    assert runner.OWNED_MONITOR_INTERVAL_SECONDS == 0.01
    assert (
        runner.OWNED_PROCESS_OBSERVATION
        == "job-completion-event-sequence-plus-active-pid-snapshot"
    )
    assert runner.OWNED_ENDPOINT_IDENTITY == "protocol-current-event-identity-address-port"
    assert runner.MAX_OWNED_PROCESS_IDENTITIES == 48
    assert runner.MAX_CONCURRENT_OWNED_PROCESSES == 16
    assert runner.EXPECTED_FLOW_SERVER_LAUNCHES == 3
    assert runner.MAX_CONCURRENT_FLOW_SERVERS == 1
    assert runner.MAX_EXPECTED_FLOW_RUNTIMES == 3
    assert runner.MAX_EXPECTED_FLOW_BASE_RUNTIMES == 3
    assert runner.MAX_EXPECTED_CONSOLE_HOSTS == 3
    assert runner.MAX_EXPECTED_EDITOR_HELPERS == 1
    assert (
        runner.EXPECTED_EDITOR_HELPER_CATEGORY
        == "exact-installed-vscode-or-bundled-ripgrep"
    )
    assert (
        runner.EXPECTED_FLOW_SERVER_LAUNCHES
        + runner.MAX_EXPECTED_FLOW_RUNTIMES
        + runner.MAX_EXPECTED_FLOW_BASE_RUNTIMES
        + runner.MAX_EXPECTED_CONSOLE_HOSTS
        + runner.MAX_EXPECTED_EDITOR_HELPERS
        == 13
    )


@pytest.mark.parametrize(
    ("processes", "tcp", "udp", "detail"),
    [
        (
            {1: "code.exe", 2: "code.exe", 3: "other.exe"},
            frozenset(),
            frozenset(),
            "unexpected-owned-process-other.exe",
        ),
        (
            {1: "code.exe", 2: "code.exe"},
            frozenset({("tcp4", 1, b"\0\0\0\0", 1234)}),
            frozenset(),
            "unexpected-owned-tcp-listener",
        ),
        (
            {1: "code.exe", 2: "code.exe"},
            frozenset(),
            frozenset({("udp4", 2, b"\0\0\0\0", 1234)}),
            "unexpected-owned-udp-listener",
        ),
    ],
)
def test_owned_interval_tracker_rejects_process_and_listener_violations(
    processes: dict[int, str],
    tcp: frozenset[runner._OwnedEndpoint],
    udp: frozenset[runner._OwnedEndpoint],
    detail: str,
) -> None:
    tracker = _tracker()
    _arm(tracker)

    with pytest.raises(HarnessFailure) as excinfo:
        tracker.observe(
            total_processes=3 if 3 in processes else 2,
            processes=processes,
            tcp=tcp,
            udp=udp,
            arm=True,
        )

    assert excinfo.value.detail == detail


def test_owned_interval_tracker_rejects_peak_and_unobserved_transient_bounds() -> None:
    tracker = _tracker()
    _arm(tracker)
    with pytest.raises(HarnessFailure, match="owned-process-peak-bound"):
        active = runner.MAX_CONCURRENT_OWNED_PROCESSES + 1
        tracker.observe(
            total_processes=active,
            processes={index: "code.exe" for index in range(1, active + 1)},
            tcp=frozenset(),
            udp=frozenset(),
            arm=True,
        )

    tracker = _tracker()
    _arm(tracker)
    with pytest.raises(HarnessFailure, match="owned-process-count-bound"):
        tracker.observe(
            total_processes=runner.MAX_OWNED_PROCESS_IDENTITIES + 1,
            processes={},
            tcp=frozenset(),
            udp=frozenset(),
            arm=True,
        )

    tracker = _tracker()
    _arm(tracker)
    tracker.observe(
        total_processes=3,
        processes={1: "code.exe", 2: "code.exe"},
        tcp=frozenset(),
        udp=frozenset(),
        arm=True,
    )
    tracker.observe(
        total_processes=3,
        processes={},
        tcp=frozenset(),
        udp=frozenset(),
        arm=True,
    )
    with pytest.raises(HarnessFailure, match="unobserved-owned-process"):
        tracker.evidence()


def test_owned_command_observer_runs_and_failure_cleans_exact_child(tmp_path: Path) -> None:
    observations = 0
    marker = f"bounded-{secrets.token_hex(8)}"

    def observe(_process: object) -> None:
        nonlocal observations
        observations += 1

    completed = ownership._run(
        "observer-pass",
        [sys.executable, "-c", "print('ready')"],
        cwd=tmp_path,
        environment=dict(os.environ),
        secret_marker=marker,
        owned_observer=observe,
    )
    expected_output = b"ready\r\n" if os.name == "nt" else b"ready\n"
    assert completed.stdout == expected_output
    assert observations > 0

    def reject(_process: object) -> None:
        raise HarnessFailure("observer-negative", "injected-observer-failure")

    with pytest.raises(HarnessFailure, match="injected-observer-failure"):
        ownership._run(
            "observer-negative",
            [sys.executable, "-c", "import time; time.sleep(10)"],
            cwd=tmp_path,
            environment=dict(os.environ),
            secret_marker=marker,
            owned_observer=reject,
        )
