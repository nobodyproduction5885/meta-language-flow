from __future__ import annotations

import logging

import pytest

from flow.logging_utils import configure_logging, get_correlation_id, log_context


def test_log_context_sets_correlation_id(caplog: pytest.LogCaptureFixture) -> None:
    configure_logging(level=logging.INFO)
    caplog.set_level(logging.INFO)
    with log_context(correlation_id="cid-123", command="demo"):
        logging.getLogger("flow.test").info("hello")
        assert get_correlation_id() == "cid-123"
    assert any(record.correlation_id == "cid-123" for record in caplog.records)
