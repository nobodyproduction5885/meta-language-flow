"""Explicit, local SQLite reference extension for Flow.

The module provides a deliberately narrow database boundary.  It does not
maintain connections between calls, interpolate values into SQL, or contact a
network service.  Extension loading is handled elsewhere; importing this module
only defines the extension and its data-only manifest.
"""

from __future__ import annotations

import os
import sqlite3
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Final, TypeAlias, cast

from ..telemetry import FlowTelemetry
from .base import FlowExtension, RuntimeRegistrar
from .contracts import ExtensionArgument, ExtensionHook, ExtensionManifest, validate_manifest

DatabasePath: TypeAlias = str | os.PathLike[str]
SqlParameters: TypeAlias = Sequence[object] | Mapping[str, object] | None
ExecutionResult: TypeAlias = dict[str, int | None]
TransactionStatement: TypeAlias = Mapping[str, object] | Sequence[object]

_EXTENSION_NAME: Final = "flow.sqlite"
_NAMESPACE: Final = "sqlite"
_FLOW_COMPATIBILITY: Final = ">=2.2.0rc1,<3.0"
_QUERY_AUTHORIZER_ACTIONS: Final[frozenset[int]] = frozenset(
    action
    for action in (
        getattr(sqlite3, "SQLITE_FUNCTION", None),
        getattr(sqlite3, "SQLITE_READ", None),
        getattr(sqlite3, "SQLITE_RECURSIVE", None),
        getattr(sqlite3, "SQLITE_SELECT", None),
    )
    if isinstance(action, int)
)


def _normalise_parameters(params: SqlParameters) -> tuple[object, ...] | dict[str, object]:
    """Return SQLite-compatible bound parameters without evaluating SQL text."""

    if params is None:
        return ()
    if isinstance(params, Mapping):
        if not all(isinstance(key, str) for key in params):
            raise TypeError("SQLite named parameter keys must be strings")
        return dict(params)
    if isinstance(params, (bytes, bytearray, str)) or not isinstance(params, Sequence):
        raise TypeError("SQLite parameters must be a sequence, mapping, or None")
    return tuple(params)


def _existing_database_path(path: DatabasePath) -> Path:
    """Require a file-backed database before opening its read-only URI."""

    database_path = Path(path)
    if not database_path.is_file():
        raise FileNotFoundError("SQLite query requires an existing database file")
    return database_path.resolve()


def _read_only_connection(path: DatabasePath) -> sqlite3.Connection:
    """Open an existing file database with a query-only authorizer.

    SQLite's ``mode=ro`` protects the source database but does not prevent all
    filesystem writes: for example, ``VACUUM INTO`` can create another file.
    The authorizer therefore permits only actions needed to evaluate a query.
    """

    database_path = _existing_database_path(path)
    connection = sqlite3.connect(f"{database_path.as_uri()}?mode=ro", uri=True)

    def authorize(
        action: int,
        _argument_one: str | None,
        _argument_two: str | None,
        _database: str | None,
        _trigger: str | None,
    ) -> int:
        return sqlite3.SQLITE_OK if action in _QUERY_AUTHORIZER_ACTIONS else sqlite3.SQLITE_DENY

    connection.set_authorizer(authorize)
    return connection


def _write_connection(path: DatabasePath) -> sqlite3.Connection:
    """Open a short-lived writable SQLite connection for one call."""

    return sqlite3.connect(os.fspath(path))


def _execution_result(cursor: sqlite3.Cursor) -> ExecutionResult:
    """Normalize SQLite cursor metadata into a small deterministic result."""

    last_row_id = cursor.lastrowid
    return {
        "last_row_id": last_row_id if isinstance(last_row_id, int) else None,
        "row_count": int(cursor.rowcount),
    }


def query(
    path: DatabasePath,
    sql: str,
    params: SqlParameters = (),
) -> list[dict[str, object]]:
    """Execute a parameterized read-only query and return its rows as dictionaries.

    Row order is the database order. Callers that require a particular order must
    include an ``ORDER BY`` clause in their SQL.
    """

    connection = _read_only_connection(path)
    try:
        cursor = connection.execute(sql, _normalise_parameters(params))
        columns = tuple(str(description[0]) for description in (cursor.description or ()))
        return [
            {
                column: cast(object, row[index])
                for index, column in sorted(enumerate(columns), key=lambda item: item[1])
            }
            for row in cursor.fetchall()
        ]
    finally:
        connection.close()


def execute(
    path: DatabasePath,
    sql: str,
    params: SqlParameters = (),
) -> ExecutionResult:
    """Execute one parameterized write statement with commit/rollback/close."""

    connection = _write_connection(path)
    try:
        cursor = connection.execute(sql, _normalise_parameters(params))
        result = _execution_result(cursor)
        connection.commit()
        return result
    except BaseException:
        connection.rollback()
        raise
    finally:
        connection.close()


def _transaction_statement(statement: TransactionStatement) -> tuple[str, SqlParameters]:
    """Normalize one deterministic SQL/parameter statement descriptor."""

    if isinstance(statement, Mapping):
        if set(statement) - {"params", "sql"} or "sql" not in statement:
            raise ValueError("SQLite transaction statements require sql and optional params")
        sql = statement["sql"]
        params = statement.get("params", ())
    else:
        if isinstance(statement, (bytes, bytearray, str)) or not isinstance(statement, Sequence):
            raise TypeError("SQLite transaction statements must pair SQL with parameters")
        if len(statement) != 2:
            raise ValueError("SQLite transaction statements must contain SQL and parameters")
        sql, params = statement
    if not isinstance(sql, str):
        raise TypeError("SQLite transaction SQL must be a string")
    _normalise_parameters(cast(SqlParameters, params))
    return sql, cast(SqlParameters, params)


def transaction(
    path: DatabasePath,
    statements: Sequence[TransactionStatement],
) -> list[ExecutionResult]:
    """Execute ordered parameterized statements as one committed transaction.

    Each item is either ``{"sql": "...", "params": [...]}`` or a two-item
    ``(sql, params)`` sequence. A failure rolls back every statement in this
    invocation before the connection is closed.
    """

    if isinstance(statements, (bytes, bytearray, str)):
        raise TypeError("SQLite transaction statements must be a sequence")

    connection = _write_connection(path)
    try:
        connection.execute("BEGIN")
        results: list[ExecutionResult] = []
        for statement in statements:
            sql, params = _transaction_statement(statement)
            cursor = connection.execute(sql, _normalise_parameters(params))
            results.append(_execution_result(cursor))
        connection.commit()
        return results
    except BaseException:
        connection.rollback()
        raise
    finally:
        connection.close()


class SQLiteExtension(FlowExtension):
    """Manifest-backed extension that exposes the ``sqlite`` namespace."""

    name: Final[str] = _EXTENSION_NAME
    namespace: Final[str] = _NAMESPACE
    description: Final[str] = "Explicit local SQLite operations"

    def register(self, registrar: RuntimeRegistrar, telemetry: FlowTelemetry) -> None:
        """Offer unqualified hooks for atomic namespace construction by the loader."""

        registrar("query", query)
        registrar("execute", execute)
        registrar("transaction", transaction)
        telemetry.record_event(
            "extension_registered",
            {"extension": self.name, "namespace": self.namespace},
        )

    def manifest(self) -> ExtensionManifest:
        """Return schema-1.0 metadata without opening a database."""

        return validate_manifest(
            ExtensionManifest(
                name=self.name,
                namespace=self.namespace,
                version="1.0.0",
                description=self.description,
                flow_compatibility=_FLOW_COMPATIBILITY,
                hooks=(
                    ExtensionHook(
                        name="query",
                        description="Run a parameterized read-only SQLite query.",
                        capability="sqlite",
                        maturity="preview",
                        side_effects=("filesystem-read",),
                        destructive=False,
                        executes_callable=False,
                        arguments=(
                            ExtensionArgument(
                                name="path",
                                position=0,
                                description="Project-relative SQLite database file to read.",
                                required=True,
                                sensitive=False,
                                roles=("filesystem-read-path",),
                            ),
                            ExtensionArgument(
                                name="sql",
                                position=1,
                                description="Parameterized read-only SQL statement.",
                                required=True,
                                sensitive=True,
                                roles=("opaque",),
                            ),
                            ExtensionArgument(
                                name="params",
                                position=2,
                                description="Optional bound SQL parameter collection.",
                                required=False,
                                sensitive=True,
                                roles=("opaque",),
                            ),
                        ),
                    ),
                    ExtensionHook(
                        name="execute",
                        description="Run one parameterized SQLite write statement.",
                        capability="sqlite",
                        maturity="preview",
                        side_effects=("filesystem-read", "filesystem-write"),
                        destructive=True,
                        executes_callable=False,
                        arguments=(
                            ExtensionArgument(
                                name="path",
                                position=0,
                                description="Project-relative SQLite database file to update.",
                                required=True,
                                sensitive=False,
                                roles=("filesystem-read-path", "filesystem-write-path"),
                            ),
                            ExtensionArgument(
                                name="sql",
                                position=1,
                                description="Parameterized SQL statement to execute.",
                                required=True,
                                sensitive=True,
                                roles=("opaque",),
                            ),
                            ExtensionArgument(
                                name="params",
                                position=2,
                                description="Optional bound SQL parameter collection.",
                                required=False,
                                sensitive=True,
                                roles=("opaque",),
                            ),
                        ),
                    ),
                    ExtensionHook(
                        name="transaction",
                        description="Run ordered parameterized SQLite statements atomically.",
                        capability="sqlite",
                        maturity="preview",
                        side_effects=("filesystem-read", "filesystem-write"),
                        destructive=True,
                        executes_callable=False,
                        arguments=(
                            ExtensionArgument(
                                name="path",
                                position=0,
                                description="Project-relative SQLite database file to update.",
                                required=True,
                                sensitive=False,
                                roles=("filesystem-read-path", "filesystem-write-path"),
                            ),
                            ExtensionArgument(
                                name="statements",
                                position=1,
                                description="Ordered SQL statements and bound parameters.",
                                required=True,
                                sensitive=True,
                                roles=("opaque",),
                            ),
                        ),
                    ),
                ),
            )
        )


EXTENSION = SQLiteExtension()

__all__ = ["EXTENSION", "SQLiteExtension", "execute", "query", "transaction"]
