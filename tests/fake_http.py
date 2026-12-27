"""Deterministic requests-compatible fake used by preview HTTP tests and smoke checks."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Any

_UNSET = object()


@dataclass(frozen=True)
class FakeHttpCall:
    """One exact request observed by the fake client."""

    method: str
    url: str
    json: Any
    timeout: float


@dataclass
class FakeHttpResponse:
    """Minimal requests-compatible response with explicit JSON behavior."""

    status_code: int
    text: str
    headers: dict[str, str] = field(default_factory=dict)
    json_value: Any = _UNSET
    json_error: ValueError | None = None
    json_call_count: int = 0

    def json(self) -> Any:
        self.json_call_count += 1
        if self.json_error is not None:
            raise self.json_error
        if self.json_value is _UNSET:
            raise ValueError("fake response has no JSON value")
        return self.json_value


@dataclass(frozen=True)
class FakeHttpExchange:
    """One recorded call paired with its returned response or raised exception."""

    call: FakeHttpCall
    outcome: FakeHttpResponse | Exception


class FakeRequests:
    """Queue-driven fake implementing the requests surface used by Flow."""

    def __init__(self, *outcomes: FakeHttpResponse | Exception) -> None:
        self._outcomes = deque(outcomes)
        self.calls: list[FakeHttpCall] = []
        self.exchanges: list[FakeHttpExchange] = []

    def get(self, url: str, json: Any = None, timeout: float = 10.0) -> FakeHttpResponse:
        return self._request("GET", url, json, timeout)

    def post(self, url: str, json: Any = None, timeout: float = 10.0) -> FakeHttpResponse:
        return self._request("POST", url, json, timeout)

    def _request(
        self,
        method: str,
        url: str,
        json: Any,
        timeout: float,
    ) -> FakeHttpResponse:
        call = FakeHttpCall(method, url, json, float(timeout))
        self.calls.append(call)
        if not self._outcomes:
            raise AssertionError(f"unexpected {method} request to {url}")
        outcome = self._outcomes.popleft()
        self.exchanges.append(FakeHttpExchange(call, outcome))
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    def assert_exhausted(self) -> None:
        """Fail when a declared deterministic response was not consumed."""

        if self._outcomes:
            raise AssertionError(f"{len(self._outcomes)} fake HTTP outcomes were not consumed")
