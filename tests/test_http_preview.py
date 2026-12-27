from __future__ import annotations

import json
import socket
import subprocess
from pathlib import Path
from typing import Any

import pytest

from flow import cli, runtime
from flow.extensions import loader as extension_loader
from flow.telemetry import get_global_telemetry
from tests.fake_http import FakeHttpCall, FakeHttpResponse, FakeRequests

PROJECT_ROOT = Path(__file__).resolve().parents[1]
PREVIEW_EXAMPLES = PROJECT_ROOT / "examples" / "preview"


def _forbidden(*_args: object, **_kwargs: object) -> None:
    raise AssertionError("network, process, or extension side effect escaped the test sentinel")


@pytest.fixture
def no_public_network(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(socket, "socket", _forbidden)
    monkeypatch.setattr(socket, "create_connection", _forbidden)
    real_requests = runtime.requests
    if real_requests is not None and hasattr(real_requests, "sessions"):
        monkeypatch.setattr(real_requests.sessions.Session, "request", _forbidden)


def _run_preview(
    name: str,
    result_name: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> dict[str, Any]:
    workflow = tmp_path / name
    workflow.write_text((PREVIEW_EXAMPLES / name).read_text(encoding="utf-8"), encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    cli.run_file(str(workflow))
    return json.loads((tmp_path / result_name).read_text(encoding="utf-8"))


def _invoke_cli(arguments: list[str], capsys: pytest.CaptureFixture[str]) -> bytes:
    cli.main(arguments)
    return capsys.readouterr().out.encode("utf-8")


def test_http_get_and_post_contract_is_symmetric(
    monkeypatch: pytest.MonkeyPatch,
    no_public_network: None,
) -> None:
    get_default = FakeHttpResponse(
        200,
        '{"message":"hello"}',
        {"Content-Type": "Application/JSON; Charset=UTF-8"},
        {"message": "hello"},
    )
    get_explicit = FakeHttpResponse(200, "hello\nflow", {"CONTENT-TYPE": "text/plain"})
    post = FakeHttpResponse(
        201,
        '{"created":true}',
        {"content-type": "application/problem+json; charset=utf-8"},
        {"created": True},
    )
    fake = FakeRequests(get_default, get_explicit, post)
    monkeypatch.setattr(runtime, "requests", fake)

    default_result = runtime.http_get("https://preview.invalid/default")
    explicit_result = runtime.http_get(
        "https://preview.invalid/text", {"page": 2}, timeout=2.5
    )
    post_result = runtime.http_post(
        "https://preview.invalid/items", {"name": "Flow"}, timeout=7
    )

    assert default_result == {
        "status": 200,
        "text": '{"message":"hello"}',
        "json": {"message": "hello"},
    }
    assert explicit_result == {"status": 200, "text": "hello\nflow", "json": None}
    assert post_result == {
        "status": 201,
        "text": '{"created":true}',
        "json": {"created": True},
    }
    assert fake.calls == [
        FakeHttpCall("GET", "https://preview.invalid/default", None, 10.0),
        FakeHttpCall("GET", "https://preview.invalid/text", {"page": 2}, 2.5),
        FakeHttpCall("POST", "https://preview.invalid/items", {"name": "Flow"}, 7.0),
    ]
    assert get_default.json_call_count == 1
    assert get_explicit.json_call_count == 0
    assert post.json_call_count == 1
    assert [exchange.outcome for exchange in fake.exchanges] == [
        get_default,
        get_explicit,
        post,
    ]
    assert fake.exchanges[0].outcome.headers == {
        "Content-Type": "Application/JSON; Charset=UTF-8"
    }
    fake.assert_exhausted()


@pytest.mark.parametrize(
    ("method", "status"),
    [("GET", 404), ("POST", 503)],
)
def test_http_non_success_status_is_preserved(
    method: str,
    status: int,
    monkeypatch: pytest.MonkeyPatch,
    no_public_network: None,
) -> None:
    response = FakeHttpResponse(status, "service unavailable", {"content-type": "text/plain"})
    fake = FakeRequests(response)
    monkeypatch.setattr(runtime, "requests", fake)

    if method == "GET":
        result = runtime.http_get("https://preview.invalid/missing")
    else:
        result = runtime.http_post("https://preview.invalid/unavailable", {"secret": False})

    assert result == {"status": status, "text": "service unavailable", "json": None}
    assert fake.calls[0].method == method


def test_http_malformed_json_preserves_status_and_text(
    monkeypatch: pytest.MonkeyPatch,
    no_public_network: None,
) -> None:
    response = FakeHttpResponse(
        200,
        "{malformed",
        {"CONTENT-TYPE": "APPLICATION/JSON; CHARSET=UTF-8"},
        json_error=ValueError("malformed JSON"),
    )
    monkeypatch.setattr(runtime, "requests", FakeRequests(response))

    assert runtime.http_get("https://preview.invalid/malformed") == {
        "status": 200,
        "text": "{malformed",
        "json": None,
    }
    assert response.json_call_count == 1


@pytest.mark.parametrize("method", ["GET", "POST"])
def test_http_transport_failure_is_bounded_and_deterministic(
    method: str,
    monkeypatch: pytest.MonkeyPatch,
    no_public_network: None,
) -> None:
    fake = FakeRequests(TimeoutError("deterministic timeout"))
    monkeypatch.setattr(runtime, "requests", fake)

    if method == "GET":
        result = runtime.http_get("https://preview.invalid/timeout", timeout=1.25)
    else:
        result = runtime.http_post(
            "https://preview.invalid/timeout", {"name": "Flow"}, timeout=1.25
        )

    assert result == {
        "status": 0,
        "text": "HTTP transport failed (TimeoutError)",
        "json": None,
    }
    assert fake.calls[0].timeout == 1.25
    assert isinstance(fake.exchanges[0].outcome, TimeoutError)


@pytest.mark.parametrize("method", ["GET", "POST"])
def test_http_missing_dependency_response_is_exact(
    method: str,
    monkeypatch: pytest.MonkeyPatch,
    no_public_network: None,
) -> None:
    monkeypatch.setattr(runtime, "requests", None)

    if method == "GET":
        result = runtime.http_get("https://preview.invalid/dependency")
    else:
        result = runtime.http_post("https://preview.invalid/dependency", {"ok": True})

    assert result == {
        "status": 0,
        "text": "requests library not installed",
        "json": None,
    }


def test_http_telemetry_excludes_secrets_and_bodies(
    monkeypatch: pytest.MonkeyPatch,
    no_public_network: None,
) -> None:
    telemetry = get_global_telemetry()
    before = telemetry.snapshot()
    query_marker = "query-secret-dgf002"
    body_marker = "body-secret-dgf002"
    sensitive_url = f"https://api.invalid/items?token={query_marker}"
    failure = RuntimeError(f"failed {sensitive_url} payload={body_marker}")
    monkeypatch.setattr(runtime, "requests", FakeRequests(failure))

    result = runtime.http_post(sensitive_url, {"authorization": body_marker}, timeout=3)
    after = telemetry.snapshot()
    evidence = {
        "events": after["events"][len(before["events"]) :],
        "spans": after["spans"][len(before["spans"]) :],
        "counter_keys": sorted(after["counters"]),
        "histogram_keys": sorted(after["histograms"]),
    }
    serialized = json.dumps(evidence, sort_keys=True)
    public_response = json.dumps(result, sort_keys=True)

    assert result == {
        "status": 0,
        "text": "HTTP transport failed (RuntimeError)",
        "json": None,
    }
    assert str(failure) not in public_response
    assert query_marker not in public_response
    assert body_marker not in public_response
    assert sensitive_url not in public_response
    assert query_marker not in serialized
    assert body_marker not in serialized
    assert "authorization" not in serialized.lower()
    assert sensitive_url not in serialized
    assert "api.invalid" in serialized
    assert "RuntimeError" in serialized
    assert "POST" in serialized


def test_preview_workflows_execute_with_exact_fake_results(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    no_public_network: None,
) -> None:
    fake = FakeRequests(
        FakeHttpResponse(
            200,
            '{"message":"hello"}',
            {"content-type": "application/json; charset=utf-8"},
            {"message": "hello"},
        ),
        FakeHttpResponse(200, "hello\nflow", {"content-type": "text/plain"}),
        FakeHttpResponse(
            201,
            '{"created":true}',
            {"content-type": "application/json"},
            {"created": True},
        ),
    )
    monkeypatch.setattr(runtime, "requests", fake)

    get_json = _run_preview(
        "http_get_json.flow", "http-get-json-result.json", tmp_path, monkeypatch
    )
    get_text = _run_preview(
        "http_get_text.flow", "http-get-text-result.json", tmp_path, monkeypatch
    )
    post_json = _run_preview(
        "http_post_json.flow", "http-post-json-result.json", tmp_path, monkeypatch
    )

    assert get_json == {
        "status": 200,
        "text": '{"message":"hello"}',
        "json": {"message": "hello"},
    }
    assert get_text == {"status": 200, "text": "hello\nflow", "json": None}
    assert post_json == {
        "status": 201,
        "text": '{"created":true}',
        "json": {"created": True},
    }
    assert fake.calls == [
        FakeHttpCall("GET", "https://preview.invalid/api/message", None, 5.0),
        FakeHttpCall("GET", "https://preview.invalid/readme", None, 10.0),
        FakeHttpCall(
            "POST",
            "https://preview.invalid/api/items",
            {"name": "Flow", "tier": "preview"},
            7.0,
        ),
    ]
    fake.assert_exhausted()


@pytest.mark.parametrize(
    ("outcome", "expected"),
    [
        (
            FakeHttpResponse(503, "unavailable", {"content-type": "text/plain"}),
            {"status": 503, "text": "unavailable", "json": None},
        ),
        (
            FakeHttpResponse(
                200,
                "{broken",
                {"content-type": "application/json"},
                json_error=ValueError("broken"),
            ),
            {"status": 200, "text": "{broken", "json": None},
        ),
        (
            TimeoutError("deterministic timeout"),
            {
                "status": 0,
                "text": "HTTP transport failed (TimeoutError)",
                "json": None,
            },
        ),
    ],
)
def test_get_preview_workflow_covers_failure_contracts(
    outcome: FakeHttpResponse | Exception,
    expected: dict[str, Any],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    no_public_network: None,
) -> None:
    monkeypatch.setattr(runtime, "requests", FakeRequests(outcome))

    result = _run_preview(
        "http_get_json.flow", "http-get-json-result.json", tmp_path, monkeypatch
    )

    assert result == expected


def test_get_preview_workflow_covers_missing_dependency(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    no_public_network: None,
) -> None:
    monkeypatch.setattr(runtime, "requests", None)

    result = _run_preview(
        "http_get_json.flow", "http-get-json-result.json", tmp_path, monkeypatch
    )

    assert result == {
        "status": 0,
        "text": "requests library not installed",
        "json": None,
    }


def test_preview_inspection_plan_and_dry_run_are_byte_repeatable_and_side_effect_free(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    no_public_network: None,
) -> None:
    forbidden_requests = type(
        "ForbiddenRequests",
        (),
        {"get": staticmethod(_forbidden), "post": staticmethod(_forbidden)},
    )()
    monkeypatch.setattr(runtime, "requests", forbidden_requests)
    monkeypatch.setattr(extension_loader, "load_extensions", _forbidden)
    monkeypatch.setattr(extension_loader.ExtensionManager, "discover", _forbidden)
    monkeypatch.setattr(subprocess, "run", _forbidden)
    monkeypatch.setattr(subprocess, "Popen", _forbidden)
    monkeypatch.setattr(subprocess, "check_output", _forbidden)

    for workflow in sorted(PREVIEW_EXAMPLES.glob("*.flow")):
        for output_format in ("text", "json"):
            format_args = [] if output_format == "text" else ["--format", "json"]
            first_inspection = _invoke_cli(
                ["inspect", str(workflow), *format_args], capsys
            )
            second_inspection = _invoke_cli(
                ["inspect", str(workflow), *format_args], capsys
            )
            first_plan = _invoke_cli(["plan", str(workflow), *format_args], capsys)
            second_plan = _invoke_cli(["plan", str(workflow), *format_args], capsys)
            dry_run = _invoke_cli(
                ["run", str(workflow), "--dry-run", *format_args], capsys
            )

            assert first_inspection == second_inspection
            assert first_plan == second_plan == dry_run
