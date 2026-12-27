from __future__ import annotations

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from flow.extensions.contracts import MANIFEST_SCHEMA_VERSION, validate_manifest
from flow.extensions.sqlite import SQLiteExtension, execute, query, transaction
from flow.telemetry import get_global_telemetry


def _create_items_database(path: Path) -> None:
    execute(
        path,
        "CREATE TABLE items "
        "(id INTEGER PRIMARY KEY, name TEXT NOT NULL, quantity INTEGER NOT NULL)",
    )


def test_sqlite_manifest_and_hook_registration_are_argument_aware() -> None:
    extension = SQLiteExtension()
    manifest = validate_manifest(extension.manifest())
    registered: dict[str, object] = {}

    extension.register(registered.__setitem__, get_global_telemetry())

    assert manifest.schema_version == MANIFEST_SCHEMA_VERSION == "2.0"
    assert (manifest.name, manifest.namespace, manifest.version) == (
        "flow.sqlite",
        "sqlite",
        "1.0.0",
    )
    assert [hook.name for hook in manifest.hooks] == ["query", "execute", "transaction"]
    assert manifest.hooks[0].side_effects == ("filesystem-read",)
    assert not manifest.hooks[0].destructive
    assert manifest.hooks[1].destructive
    assert manifest.hooks[2].destructive
    assert manifest.hooks[0].arguments[0].roles == ("filesystem-read-path",)
    assert manifest.hooks[1].arguments[0].roles == (
        "filesystem-read-path",
        "filesystem-write-path",
    )
    assert manifest.hooks[2].arguments[0].roles == (
        "filesystem-read-path",
        "filesystem-write-path",
    )
    assert manifest.hooks[0].arguments[1].sensitive is True
    assert manifest.hooks[0].arguments[2].sensitive is True
    assert set(registered) == {"query", "execute", "transaction"}


def test_execute_creates_schema_and_parameterized_insert_then_query(tmp_path: Path) -> None:
    database = tmp_path / "items.sqlite"
    _create_items_database(database)

    inserted = execute(
        database,
        "INSERT INTO items (name, quantity) VALUES (?, ?)",
        ["alpha", 2],
    )
    rows = query(
        database,
        "SELECT id, name, quantity FROM items WHERE name = ? ORDER BY id",
        ["alpha"],
    )

    assert inserted == {"last_row_id": 1, "row_count": 1}
    assert rows == [{"id": 1, "name": "alpha", "quantity": 2}]


def test_query_returns_multiple_deterministic_row_dictionaries(tmp_path: Path) -> None:
    database = tmp_path / "items.sqlite"
    _create_items_database(database)
    execute(database, "INSERT INTO items (name, quantity) VALUES (?, ?)", ("beta", 1))
    execute(database, "INSERT INTO items (name, quantity) VALUES (?, ?)", ("alpha", 3))

    rows = query(
        database,
        "SELECT name, quantity FROM items WHERE quantity >= ? ORDER BY name",
        (1,),
    )

    assert rows == [{"name": "alpha", "quantity": 3}, {"name": "beta", "quantity": 1}]


def test_query_uses_a_read_only_connection(tmp_path: Path) -> None:
    database = tmp_path / "items.sqlite"
    _create_items_database(database)
    execute(database, "INSERT INTO items (name, quantity) VALUES (?, ?)", ("keep", 1))

    with pytest.raises(sqlite3.DatabaseError):
        query(database, "DELETE FROM items")

    assert query(database, "SELECT name FROM items ORDER BY id") == [{"name": "keep"}]


def test_query_authorizer_blocks_vacuum_into_filesystem_write(tmp_path: Path) -> None:
    database = tmp_path / "items.sqlite"
    copied_database = tmp_path / "copied.sqlite"
    _create_items_database(database)

    with pytest.raises(sqlite3.DatabaseError):
        query(database, "VACUUM INTO ?", (str(copied_database),))

    assert not copied_database.exists()


def test_transaction_commits_ordered_statements_and_returns_each_result(tmp_path: Path) -> None:
    database = tmp_path / "items.sqlite"
    _create_items_database(database)

    results = transaction(
        database,
        [
            {"sql": "INSERT INTO items (name, quantity) VALUES (?, ?)", "params": ["alpha", 2]},
            (
                "INSERT INTO items (name, quantity) VALUES (:name, :quantity)",
                {"name": "beta", "quantity": 4},
            ),
        ],
    )

    assert results == [
        {"last_row_id": 1, "row_count": 1},
        {"last_row_id": 2, "row_count": 1},
    ]
    assert query(database, "SELECT name, quantity FROM items ORDER BY id") == [
        {"name": "alpha", "quantity": 2},
        {"name": "beta", "quantity": 4},
    ]


def test_transaction_rolls_back_all_prior_statements_on_failure(tmp_path: Path) -> None:
    database = tmp_path / "items.sqlite"
    _create_items_database(database)

    with pytest.raises(sqlite3.OperationalError):
        transaction(
            database,
            [
                ("INSERT INTO items (name, quantity) VALUES (?, ?)", ("rolled-back", 1)),
                ("INSERT INTO missing_table (name) VALUES (?)", ("failure",)),
            ],
        )

    assert query(database, "SELECT name FROM items ORDER BY id") == []


def test_execute_rolls_back_invalid_sql_and_closes_the_database(tmp_path: Path) -> None:
    database = tmp_path / "items.sqlite"
    _create_items_database(database)

    with pytest.raises(sqlite3.OperationalError):
        execute(database, "SELEC name FROM items")

    assert query(database, "SELECT id FROM items") == []
    database.unlink()
    assert not database.exists()


def test_query_requires_an_existing_database_and_never_creates_one(tmp_path: Path) -> None:
    database = tmp_path / "missing.sqlite"

    with pytest.raises(FileNotFoundError):
        query(database, "SELECT 1")

    assert not database.exists()


@pytest.mark.parametrize("params", [{1: "value"}, "value", b"value", object()])
def test_sqlite_rejects_non_bindable_parameter_collections(
    tmp_path: Path,
    params: object,
) -> None:
    database = tmp_path / "items.sqlite"
    _create_items_database(database)

    with pytest.raises(TypeError):
        query(database, "SELECT 1", params)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "statement",
    [
        {},
        {"sql": "SELECT 1", "extra": True},
        "SELECT 1",
        ("SELECT 1",),
        (42, ()),
        ("SELECT ?", "not-a-parameter-collection"),
    ],
)
def test_transaction_rejects_malformed_statement_descriptors(
    tmp_path: Path,
    statement: object,
) -> None:
    database = tmp_path / "items.sqlite"

    with pytest.raises((TypeError, ValueError)):
        transaction(database, [statement])  # type: ignore[list-item]
    if database.exists():
        database.unlink()


def test_transaction_rejects_string_statement_collection(tmp_path: Path) -> None:
    database = tmp_path / "items.sqlite"

    with pytest.raises(TypeError):
        transaction(database, "SELECT 1")  # type: ignore[arg-type]

    assert not database.exists()


def test_independent_calls_can_run_concurrently_without_shared_connections(tmp_path: Path) -> None:
    databases = (tmp_path / "first.sqlite", tmp_path / "second.sqlite")

    def populate(database: Path) -> list[dict[str, object]]:
        _create_items_database(database)
        execute(database, "INSERT INTO items (name, quantity) VALUES (?, ?)", (database.stem, 1))
        return query(database, "SELECT name, quantity FROM items ORDER BY id")

    with ThreadPoolExecutor(max_workers=2) as executor:
        rows = list(executor.map(populate, databases))

    assert rows == [
        [{"name": "first", "quantity": 1}],
        [{"name": "second", "quantity": 1}],
    ]
