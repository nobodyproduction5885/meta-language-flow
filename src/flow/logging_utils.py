"""Structured logging helpers for Flow CLI and runtime."""

from __future__ import annotations

import contextlib
import contextvars
import functools
import logging
import os
import uuid
from collections.abc import Iterator

_CORRELATION_ID = contextvars.ContextVar("flow_correlation_id", default="unknown")

def _filter(record: logging.LogRecord) -> bool:
    record.correlation_id = _CORRELATION_ID.get()
    return True


@functools.cache
def _configure_logging(level: int | None) -> None:
    resolved_level = (
        level
        if level is not None
        else getattr(
            logging,
            os.getenv("FLOW_LOG_LEVEL", "INFO").upper(),
            logging.INFO,
        )
    )
    root = logging.getLogger()
    if not root.handlers:
        logging.basicConfig(
            level=resolved_level,
            format="%(asctime)s | %(levelname)s | %(name)s | cid=%(correlation_id)s | %(message)s",
        )
    else:
        root.setLevel(resolved_level)
    for handler in root.handlers:
        handler.addFilter(_filter)
    root.addFilter(_filter)


def configure_logging(level: int | None = None) -> None:
    """Configure root logging handlers with correlation-id awareness."""

    _configure_logging(level)


@contextlib.contextmanager
def log_context(*, correlation_id: str | None = None, **fields: object) -> Iterator[str]:
    """Context manager that sets correlation id and logs entry/exit."""

    token = _CORRELATION_ID.set(correlation_id or uuid.uuid4().hex)
    logger = logging.getLogger("flow.context")
    if fields:
        logger.debug("Entering context: %s", {k: v for k, v in fields.items() if k != "func"})
    try:
        yield _CORRELATION_ID.get()
    finally:
        if fields:
            logger.debug("Exiting context: %s", {k: v for k, v in fields.items() if k != "func"})
        _CORRELATION_ID.reset(token)


def get_correlation_id() -> str:
    """Return the current correlation id."""

    return _CORRELATION_ID.get()


__all__ = ["configure_logging", "get_correlation_id", "log_context"]
