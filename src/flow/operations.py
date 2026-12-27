"""Operation-level capability and side-effect metadata for Flow inspection."""

from __future__ import annotations

from dataclasses import asdict, dataclass

from .capabilities import CapabilityStatus, SideEffect, get_capability

SAFE_PYTHON_BUILTIN_NAMES = frozenset(
    {
        "abs",
        "all",
        "any",
        "bool",
        "dict",
        "enumerate",
        "float",
        "int",
        "len",
        "list",
        "max",
        "min",
        "print",
        "range",
        "set",
        "str",
        "sum",
        "tuple",
    }
)

SIMULATED_OPERATION_NAMES = frozenset(
    {
        "cron",
        "db_connect",
        "db_delete",
        "db_insert",
        "db_query",
        "db_update",
        "queue_create",
        "queue_receive",
        "queue_send",
        "queue_size",
        "redis_connect",
        "redis_get",
        "redis_set",
        "schedule",
        "schedule_at",
        "schedule_in",
        "sql_build",
        "sql_query",
    }
)

CALLABLE_EXECUTING_OPERATION_NAMES = frozenset(
    {
        "async_map",
        "concurrent_exec",
        "ignore_error",
        "parallel_for",
        "try_catch",
    }
)


@dataclass(frozen=True)
class OperationMetadata:
    """Describe one callable Flow runtime operation.

    ``side_effects`` records effects performed directly by the operation.
    ``executes_callable`` records that user callback effects remain dynamic.
    """

    name: str
    capability: str
    maturity: CapabilityStatus
    side_effects: tuple[SideEffect, ...]
    destructive: bool = False
    optional_dependency: str | None = None
    executes_callable: bool = False
    internal: bool = False

    def to_dict(self) -> dict[str, object]:
        """Return deterministic JSON-compatible operation metadata."""

        return asdict(self)

    @property
    def signature(self) -> str:
        """Return the bounded public call shape without changing inspection JSON."""

        return f"{self.name}(...)"


def _operation(
    name: str,
    capability: str,
    *side_effects: SideEffect,
    destructive: bool = False,
    executes_callable: bool = False,
    internal: bool = False,
) -> OperationMetadata:
    capability_metadata = get_capability(capability)
    return OperationMetadata(
        name=name,
        capability=capability,
        maturity=capability_metadata.status,
        side_effects=side_effects or ("none",),
        destructive=destructive,
        optional_dependency=capability_metadata.optional_dependency,
        executes_callable=executes_callable,
        internal=internal,
    )


_OPERATIONS = (
    _operation("count", "text-processing"),
    _operation("ok", "pipelines"),
    _operation("read", "filesystem", "filesystem-read"),
    _operation("write", "filesystem", "filesystem-write"),
    _operation("append", "filesystem", "filesystem-write"),
    _operation("exists", "filesystem", "filesystem-read"),
    _operation("mkdir", "filesystem", "filesystem-write"),
    _operation("rm", "filesystem", "filesystem-delete", destructive=True),
    _operation(
        "mv",
        "filesystem",
        "filesystem-read",
        "filesystem-write",
        "filesystem-delete",
        destructive=True,
    ),
    _operation("cp", "filesystem", "filesystem-read", "filesystem-write"),
    _operation("files", "filesystem", "filesystem-read"),
    _operation("sh", "shell", "process", "environment-read"),
    _operation("open_url", "browser", "process", "network"),
    _operation("sleep", "concurrency"),
    _operation("env", "environment", "environment-read"),
    _operation("setenv", "environment", "environment-write"),
    _operation("grep", "text-processing"),
    _operation("replace", "text-processing"),
    _operation("split", "text-processing"),
    _operation("join", "text-processing"),
    _operation("head", "text-processing"),
    _operation("tail", "text-processing"),
    _operation("uniq", "text-processing"),
    _operation("sort_lines", "text-processing"),
    _operation("line_number", "text-processing"),
    _operation("json_load", "json-csv"),
    _operation("json_dump", "json-csv"),
    _operation("csv_read", "json-csv", "filesystem-read"),
    _operation("csv_write", "json-csv", "filesystem-write"),
    _operation("yaml_load", "yaml"),
    _operation("yaml_dump", "yaml"),
    _operation("toml_load", "toml"),
    _operation("toml_dump", "toml"),
    _operation(
        "zip_create",
        "archives",
        "filesystem-read",
        "filesystem-write",
        "archive-write",
    ),
    _operation(
        "zip_extract",
        "archives",
        "archive-read",
        "filesystem-write",
    ),
    _operation(
        "tar_create",
        "archives",
        "filesystem-read",
        "filesystem-write",
        "archive-write",
    ),
    _operation(
        "tar_extract",
        "archives",
        "archive-read",
        "filesystem-write",
    ),
    _operation("b64_encode", "encoding"),
    _operation("b64_decode", "encoding"),
    _operation("hash_sha256", "encoding"),
    _operation("hash_md5", "encoding"),
    _operation("md_to_html", "markdown"),
    _operation("template_render", "templating"),
    _operation("http_get", "http", "network"),
    _operation("http_post", "http", "network"),
    _operation("async_map", "concurrency", executes_callable=True),
    _operation("parallel_for", "concurrency", executes_callable=True),
    _operation("concurrent_exec", "concurrency", executes_callable=True),
    _operation("template_file", "templating", "filesystem-read"),
    _operation("template_string", "templating"),
    _operation("interpolate", "templating"),
    _operation("try_catch", "error-handling", executes_callable=True),
    _operation("ignore_error", "error-handling", executes_callable=True),
    _operation("__pipe", "pipelines", internal=True),
    _operation("sql_build", "database"),
    _operation("sql_query", "database"),
    _operation("db_connect", "database"),
    _operation("db_query", "database"),
    _operation("db_insert", "database"),
    _operation("db_update", "database"),
    _operation("db_delete", "database", destructive=True),
    _operation("schedule", "scheduler"),
    _operation("schedule_at", "scheduler"),
    _operation("schedule_in", "scheduler"),
    _operation("cron", "scheduler"),
    _operation("queue_create", "message-queue"),
    _operation("queue_send", "message-queue"),
    _operation("queue_receive", "message-queue"),
    _operation("queue_size", "message-queue"),
    _operation("redis_connect", "redis"),
    _operation("redis_set", "redis"),
    _operation("redis_get", "redis"),
)

OPERATION_METADATA = {operation.name: operation for operation in _OPERATIONS}


def validate_operation_metadata() -> None:
    """Reject duplicate, invalid, or misleading operation metadata."""

    names = [operation.name for operation in _OPERATIONS]
    duplicates = sorted({name for name in names if names.count(name) > 1})
    if duplicates:
        raise ValueError(f"Duplicate operation metadata: {', '.join(duplicates)}")

    incorrectly_simulated = sorted(
        name
        for name in SIMULATED_OPERATION_NAMES
        if OPERATION_METADATA[name].maturity != "simulated"
    )
    if incorrectly_simulated:
        raise ValueError(
            "Legacy integration operations must remain simulated: "
            + ", ".join(incorrectly_simulated)
        )

    safe_builtin_collisions = sorted(SAFE_PYTHON_BUILTIN_NAMES & OPERATION_METADATA.keys())
    if safe_builtin_collisions:
        raise ValueError(
            "Safe Python builtins must not be Flow runtime operations: "
            + ", ".join(safe_builtin_collisions)
        )

    metadata_callable_names = {
        name for name, metadata in OPERATION_METADATA.items() if metadata.executes_callable
    }
    callable_metadata_mismatches = sorted(
        metadata_callable_names ^ CALLABLE_EXECUTING_OPERATION_NAMES
    )
    if callable_metadata_mismatches:
        raise ValueError(
            "Callable-executing operation metadata does not match the audited inventory: "
            + ", ".join(callable_metadata_mismatches)
        )


validate_operation_metadata()

__all__ = [
    "CALLABLE_EXECUTING_OPERATION_NAMES",
    "OPERATION_METADATA",
    "SAFE_PYTHON_BUILTIN_NAMES",
    "SIMULATED_OPERATION_NAMES",
    "OperationMetadata",
    "validate_operation_metadata",
]
