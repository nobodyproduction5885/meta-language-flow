from __future__ import annotations

import base64
import concurrent.futures
import csv
import glob
import hashlib
import importlib
import importlib.util
import json
import logging
import os
import re
import shutil
import subprocess
import time
import webbrowser
from collections.abc import Callable, Iterable, Mapping, MutableMapping, Sequence
from functools import wraps
from typing import Any, Literal, NoReturn, TypeVar, cast
from urllib.parse import urlparse

from .archive import CompressionMode, create_tar, create_zip, extract_tar, extract_zip
from .operations import SIMULATED_OPERATION_NAMES
from .telemetry import get_global_telemetry, instrument_operation


def _optional_import(module_name: str) -> Any | None:
    """Import a module if available without raising errors."""

    spec = importlib.util.find_spec(module_name)
    if spec is None:  # pragma: no cover - importlib guard
        return None
    return cast(Any, importlib.import_module(module_name))


requests: Any | None = _optional_import("requests")
yaml_module: Any | None = _optional_import("yaml")
markdown_module: Any | None = _optional_import("markdown")
tomllib_module: Any | None = _optional_import("tomllib")
tomli_w_module: Any | None = _optional_import("tomli_w")
toml_module: Any | None = _optional_import("toml")

T = TypeVar("T")
R = TypeVar("R")

logger = logging.getLogger(__name__)
_telemetry = get_global_telemetry()


def _safe_path_label(path: str) -> str:
    """Return a sanitized path label for telemetry."""

    base = os.path.basename(path) or path
    return base[:64]


def _instrumented(
    operation: str,
    attributes: Callable[..., dict[str, Any]] | None = None,
) -> Callable[[Callable[..., T]], Callable[..., T]]:
    def decorator(func: Callable[..., T]) -> Callable[..., T]:
        @wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> T:
            telemetry = _telemetry
            extra_attrs = attributes(*args, **kwargs) if attributes else {}
            try:
                with instrument_operation(operation, **extra_attrs):
                    result = func(*args, **kwargs)
                telemetry.increment("operation_success_total", operation=operation)
                return result
            except Exception:
                telemetry.increment("operation_errors_total", operation=operation)
                logger.exception("Runtime operation %s failed", operation)
                raise

        return wrapper

    return decorator


def _attr_path(path: str, *_args: Any, **_kwargs: Any) -> dict[str, Any]:
    return {"target": _safe_path_label(path)}


def _attr_shell(cmd: str, *_args: Any, **_kwargs: Any) -> dict[str, Any]:
    command = cmd.split(maxsplit=1)[0] if cmd else ""
    return {"command": command[:32] or "shell"}


def _attr_url(url: str, *_args: Any, **_kwargs: Any) -> dict[str, Any]:
    parsed = urlparse(url)
    host = parsed.hostname or "unknown"
    return {"host": host}


def _to_text(x: Any) -> str:
    """Convert any value to text representation"""
    if x is None:
        return ""
    if isinstance(x, bytes):
        return x.decode("utf-8", errors="ignore")
    if isinstance(x, (list, tuple)):
        return "\n".join(map(_to_text, x))
    if isinstance(x, dict):
        return json.dumps(x, ensure_ascii=False)
    return str(x)


def __pipe(*stages: Any) -> Any:
    """Pipeline operator implementation supporting callables and raw values."""
    if not stages:
        return None

    first, *rest = stages
    val = first("") if callable(first) else first

    for stage in rest:
        val = stage(val) if callable(stage) else stage
    return val


# Core utility functions
def ok(x: Any) -> bool:
    """Check if value is truthy and non-empty"""
    return bool(x and str(x).strip())


def len_(x: Sequence[Any] | Iterable[Any]) -> int:
    """Get length of value"""
    try:
        return len(x)  # type: ignore[arg-type]
    except TypeError:
        return sum(1 for _ in x)


def count(x: Any = None) -> int | Callable[[Any], int]:
    """Count items in data or return counting function for pipelines."""

    def _count(data: Any) -> int:
        if isinstance(data, str):
            return len(data.splitlines())
        if isinstance(data, Iterable):
            return sum(1 for _ in data)
        return 1

    if x is None:
        return _count
    return _count(x)


# File operations
_MISSING_DATA = object()


@_instrumented("file.read", _attr_path)
def read(path: str) -> str:
    """Read file contents"""
    with open(path, encoding="utf-8") as f:
        return f.read()


@_instrumented("file.write", _attr_path)
def _write_data(path: str, data: Any) -> str:
    """Write data to file"""
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    text = _to_text(data)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    _telemetry.observe("io_bytes_written", float(len(text)), target=_safe_path_label(path))
    return path


def write(path: str, data: Any = _MISSING_DATA) -> str | Callable[[Any], str]:
    """Write data to file or return a pipeline stage when data is omitted."""
    if data is _MISSING_DATA:

        def stage(piped_data: Any) -> str:
            return _write_data(path, piped_data)

        return stage
    return _write_data(path, data)


@_instrumented("file.append", _attr_path)
def _append_data(path: str, data: Any) -> str:
    """Append data to file"""
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    text = _to_text(data)
    with open(path, "a", encoding="utf-8") as f:
        f.write(text)
    _telemetry.observe("io_bytes_written", float(len(text)), target=_safe_path_label(path))
    return path


def append(path: str, data: Any = _MISSING_DATA) -> str | Callable[[Any], str]:
    """Append data to file or return a pipeline stage when data is omitted."""
    if data is _MISSING_DATA:

        def stage(piped_data: Any) -> str:
            return _append_data(path, piped_data)

        return stage
    return _append_data(path, data)


@_instrumented("file.exists", _attr_path)
def exists(path: str) -> bool:
    """Check if file/directory exists"""
    return os.path.exists(path)


@_instrumented("file.mkdir", _attr_path)
def mkdir(path: str) -> str:
    """Create directory"""
    os.makedirs(path, exist_ok=True)
    return path


@_instrumented("file.rm", _attr_path)
def rm(path: str) -> bool:
    """Remove file or directory"""
    if os.path.isdir(path):
        shutil.rmtree(path)
    elif os.path.exists(path):
        os.remove(path)
    return True


@_instrumented("file.mv")
def mv(src: str, dst: str) -> str:
    """Move file or directory"""
    os.makedirs(os.path.dirname(dst) or ".", exist_ok=True)
    shutil.move(src, dst)
    return dst


@_instrumented("file.cp")
def cp(src: str, dst: str) -> str:
    """Copy file or directory"""
    os.makedirs(os.path.dirname(dst) or ".", exist_ok=True)
    if os.path.isdir(src):
        shutil.copytree(src, dst, dirs_exist_ok=True)
    else:
        shutil.copy2(src, dst)
    return dst


@_instrumented("file.list")
def files(pattern: str = "*", dir: str = ".") -> list[str]:
    """List files matching pattern with Python 3.9 compatibility."""
    search_root = os.path.abspath(dir)
    matches = glob.glob(os.path.join(search_root, pattern))
    results: list[str] = []
    for match in matches:
        relative = os.path.relpath(match, start=search_root)
        normalized = os.path.normpath(os.path.join(dir, relative))
        results.append(normalized.replace("\\", "/"))
    return results


# Shell operations
@_instrumented("shell.exec", _attr_shell)
def sh(cmd: str, cwd: str | None = None, timeout: int | None = None) -> str:
    """Execute shell command respecting the FLOW_SHELL_TIMEOUT override."""
    effective_timeout = timeout
    if effective_timeout is None:
        env_timeout = os.environ.get("FLOW_SHELL_TIMEOUT")
        if env_timeout:
            try:
                effective_timeout = int(env_timeout)
            except ValueError:
                logger.warning("Invalid FLOW_SHELL_TIMEOUT value '%s'", env_timeout)
                effective_timeout = 300
    if effective_timeout is None:
        effective_timeout = 300
    try:
        out = subprocess.check_output(  # noqa: S602
            cmd,
            shell=True,
            cwd=cwd,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=effective_timeout,
        )
        return out
    except subprocess.CalledProcessError as e:
        _telemetry.record_event(
            "shell_error",
            {"command": cmd, "returncode": e.returncode, "cwd": cwd or os.getcwd()},
        )
        return str(e.output)


# System operations
def open_url(url: str) -> bool:
    """Open URL in browser"""
    webbrowser.open(url)
    return True


def sleep(sec: float) -> bool:
    """Sleep for specified seconds"""
    time.sleep(float(sec))
    return True


def env(name: str, default: str | None = None) -> str | None:
    """Get environment variable"""
    return os.environ.get(name, default)


def setenv(name: str, value: str) -> bool:
    """Set environment variable"""
    os.environ[name] = str(value)
    return True


# Text processing functions for pipelines
def grep(pattern: str, flags: str = "") -> Callable[[Any], str]:
    """Filter lines matching regex pattern"""
    rx_flags = 0
    if "i" in flags:
        rx_flags |= re.IGNORECASE
    rx = re.compile(pattern, rx_flags)

    def stage(data: Any) -> str:
        lines = str(data).splitlines()
        return "\n".join([ln for ln in lines if rx.search(ln)])

    return stage


def replace(pattern: str, repl: str, flags: str = "") -> Callable[[Any], str]:
    """Replace text matching regex pattern"""
    rx_flags = 0
    if "i" in flags:
        rx_flags |= re.IGNORECASE
    rx = re.compile(pattern, rx_flags)

    def stage(data: Any) -> str:
        return rx.sub(repl, str(data))

    return stage


def split(delimiter: str | None = None) -> Callable[[Any], list[str]]:
    """Split text into lines/parts"""

    def stage(data: Any) -> list[str]:
        return str(data).split(delimiter)

    return stage


def join(delimiter: str = "") -> Callable[[Any], str]:
    """Join lines/parts with delimiter"""

    def stage(data: Any) -> str:
        if isinstance(data, str):
            items: Iterable[str] = data.splitlines()
        else:
            items = (str(x) for x in data)
        return delimiter.join(items)

    return stage


# JSON operations
def json_load(text: str) -> Any:
    """Parse JSON string"""
    return json.loads(text)


def json_dump(obj: Any, indent: int = 2) -> str:
    """Convert object to JSON string"""
    return json.dumps(obj, indent=indent, ensure_ascii=False)


# CSV operations
def csv_read(path: str) -> list[dict[str, str]]:
    """Read CSV file as list of dictionaries"""
    with open(path, encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        return list(reader)


def csv_write(path: str, rows: list[dict[str, Any]]) -> str:
    """Write list of dictionaries as CSV"""
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    if not rows:
        open(path, "w", encoding="utf-8").close()
        return path

    with open(path, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    return path


# HTTP operations
HttpResponse = MutableMapping[str, Any]


def _build_http_response(status: int, text: str, json_value: Any) -> HttpResponse:
    return {"status": status, "text": text, "json": json_value}


def _http_json(response: Any) -> Any:
    """Decode JSON only when the response declares a JSON media type."""

    content_type = ""
    for name, value in response.headers.items():
        if str(name).lower() == "content-type":
            content_type = str(value)
            break
    media_type = content_type.split(";", maxsplit=1)[0].strip().lower()
    if media_type != "application/json" and not media_type.endswith("+json"):
        return None
    try:
        return response.json()
    except ValueError:
        return None


def _http_exception_type(exc: Exception) -> str:
    """Return a bounded exception type without retaining exception text."""

    name = type(exc).__name__
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", name) is None:
        return "Exception"
    return name


def _http_transport_failure_text(exc: Exception) -> str:
    """Return deterministic public text that never includes the raw exception."""

    return f"HTTP transport failed ({_http_exception_type(exc)})"


def _http_request(
    method: Literal["GET", "POST"],
    url: str,
    json_data: Any,
    timeout: float,
) -> HttpResponse:
    """Execute one preview HTTP request through the optional requests-compatible client."""

    host = _attr_url(url)["host"]
    if requests is None:
        _telemetry.record_event(
            "http_dependency_missing",
            {"method": method, "host": host, "status": 0},
        )
        return _build_http_response(0, "requests library not installed", None)

    start_time = time.perf_counter()
    try:
        request = requests.get if method == "GET" else requests.post
        response = request(url, json=json_data, timeout=timeout)
        status = int(response.status_code)
        _telemetry.increment("http_status_total", method=method, status=status)
        return _build_http_response(status, response.text, _http_json(response))
    except Exception as exc:
        exception_type = _http_exception_type(exc)
        _telemetry.record_event(
            "http_error",
            {
                "method": method,
                "host": host,
                "status": 0,
                "exception_type": exception_type,
            },
        )
        return _build_http_response(0, _http_transport_failure_text(exc), None)
    finally:
        _telemetry.observe(
            "http_latency_seconds",
            time.perf_counter() - start_time,
            method=method,
            host=host,
        )


@_instrumented("http.get", _attr_url)
def http_get(url: str, json_data: Any = None, timeout: float = 10.0) -> HttpResponse:
    """HTTP GET request."""

    return _http_request("GET", url, json_data, timeout)


@_instrumented("http.post", _attr_url)
def http_post(url: str, json_data: Any = None, timeout: float = 10.0) -> HttpResponse:
    """HTTP POST request."""

    return _http_request("POST", url, json_data, timeout)


# Archiving and compression
def zip_create(zip_path: str, source_path: str) -> str:
    """Create a deterministic, bounded ZIP archive."""

    return create_zip(zip_path, source_path)


def zip_extract(zip_path: str, extract_path: str = ".") -> str:
    """Validate and atomically extract a bounded ZIP archive."""

    return extract_zip(zip_path, extract_path)


def tar_create(tar_path: str, source_path: str, compress: CompressionMode | None = "gz") -> str:
    """Create a deterministic, bounded TAR archive."""

    return create_tar(tar_path, source_path, compress)


def tar_extract(tar_path: str, extract_path: str = ".") -> str:
    """Validate and atomically extract a bounded TAR archive."""

    return extract_tar(tar_path, extract_path)


# YAML operations (with fallback if pyyaml not installed)
def yaml_load(text: str) -> Any:
    """Parse YAML string"""
    if yaml_module is not None:
        return yaml_module.safe_load(text)

    # Fallback: simple YAML parser for basic key: value structures
    result: dict[str, str] = {}
    for line in text.strip().split("\n"):
        if ":" in line and not line.strip().startswith("#"):
            key, val = line.split(":", 1)
            result[key.strip()] = val.strip()
    return result


def yaml_dump(obj: Any, indent: int = 2) -> str:
    """Convert object to YAML string"""
    if yaml_module is not None:
        return cast(str, yaml_module.dump(obj, default_flow_style=False, indent=indent))

    # Fallback: simple YAML formatter
    if isinstance(obj, dict):
        lines: list[str] = []
        for k, v in obj.items():
            if isinstance(v, dict):
                lines.append(f"{k}:")
                for k2, v2 in v.items():
                    lines.append(f"  {k2}: {v2}")
            else:
                lines.append(f"{k}: {v}")
        return "\n".join(lines)
    return str(obj)


# TOML operations
def toml_load(text: str) -> Any:
    """Parse TOML string"""
    if tomllib_module is not None and hasattr(tomllib_module, "loads"):
        return tomllib_module.loads(text)

    if toml_module is not None:
        return toml_module.loads(text)

    return {"_error": "toml library not available"}


def toml_dump(obj: Any) -> str:
    """Convert object to TOML string"""
    if tomli_w_module is not None:
        return cast(str, tomli_w_module.dumps(obj))

    if toml_module is not None:
        return cast(str, toml_module.dumps(obj))

    return json.dumps(obj)


# Markdown processing
def md_to_html(text: str) -> str:
    """Convert markdown to HTML"""
    if markdown_module is not None:
        return cast(str, markdown_module.markdown(text))

    # Fallback: basic markdown to HTML conversion
    lines: list[str] = []
    for line in text.split("\n"):
        if line.startswith("# "):
            lines.append(f"<h1>{line[2:]}</h1>")
        elif line.startswith("## "):
            lines.append(f"<h2>{line[3:]}</h2>")
        elif line.startswith("### "):
            lines.append(f"<h3>{line[4:]}</h3>")
        elif line.startswith("- "):
            lines.append(f"<li>{line[2:]}</li>")
        elif line.startswith("**") and line.endswith("**"):
            lines.append(f"<strong>{line[2:-2]}</strong>")
        else:
            lines.append(f"<p>{line}</p>")
    return "\n".join(lines)


# Base64 encoding/decoding
def b64_encode(text: str) -> str:
    """Encode string to base64"""
    return base64.b64encode(text.encode()).decode("utf-8")


def b64_decode(encoded: str) -> str:
    """Decode base64 string"""
    try:
        return base64.b64decode(encoded.encode()).decode("utf-8")
    except Exception:
        return ""


# Hash operations
def hash_sha256(text: str) -> str:
    """Calculate SHA256 hash"""
    return hashlib.sha256(text.encode()).hexdigest()


def hash_md5(text: str) -> str:
    """Calculate MD5 hash"""
    return hashlib.md5(text.encode()).hexdigest()  # noqa: S324


# Template rendering (simple variable substitution)
def template_render(template: str, **variables: Any) -> str:
    """Render template with variable substitution"""
    result = template
    for key, value in variables.items():
        result = result.replace(f"{{{{{key}}}}}", str(value))
    return result


# Line number operations for text
def line_number(text: str) -> str:
    """Add line numbers to text"""
    lines = text.split("\n")
    numbered = [f"{i + 1:4d} | {line}" for i, line in enumerate(lines)]
    return "\n".join(numbered)


def head(count: int = 10) -> Callable[[Any], str]:
    """Get first N lines"""

    def stage(data: Any) -> str:
        lines = str(data).split("\n")
        return "\n".join(lines[:count])

    return stage


def tail(count: int = 10) -> Callable[[Any], str]:
    """Get last N lines"""

    def stage(data: Any) -> str:
        lines = str(data).split("\n")
        return "\n".join(lines[-count:])

    return stage


def uniq() -> Callable[[Any], str]:
    """Remove duplicate lines"""

    def stage(data: Any) -> str:
        lines = str(data).split("\n")
        seen: set[str] = set()
        result: list[str] = []
        for line in lines:
            if line not in seen:
                result.append(line)
                seen.add(line)
        return "\n".join(result)

    return stage


def sort_lines(reverse: bool = False) -> Callable[[Any], str]:
    """Sort lines"""

    def stage(data: Any) -> str:
        lines = str(data).split("\n")
        return "\n".join(sorted(lines, reverse=reverse))

    return stage


class SimulatedIntegrationError(RuntimeError):
    """Raised when removed compatibility behavior is invoked explicitly."""


def _raise_simulated(operation: str) -> NoReturn:
    raise SimulatedIntegrationError(
        f"{operation} is a simulated legacy integration and is unavailable. "
        "Flow does not provide a real database, Redis, scheduler, or queue integration."
    )


# Legacy integration markers remain importable for migration diagnostics only.


def sql_build(query: str, *params: Any) -> dict[str, Any]:
    """Reject the removed SQL compatibility helper."""
    _ = (query, params)
    _raise_simulated("sql_build")


def sql_query(query: str, *params: Any) -> dict[str, Any]:
    """Reject the removed SQL compatibility helper."""
    _ = (query, params)
    _raise_simulated("sql_query")


def db_connect(db_url: str) -> dict[str, str]:
    """Reject the removed database compatibility helper."""
    _ = db_url
    _raise_simulated("db_connect")


def db_query(conn: dict[str, Any], query_obj: dict[str, Any]) -> list[dict[str, str]]:
    """Reject the removed database compatibility helper."""
    _ = (conn, query_obj)
    _raise_simulated("db_query")


def db_insert(conn: dict[str, Any], table: str, data: dict[str, Any]) -> dict[str, Any]:
    """Reject the removed database compatibility helper."""
    _ = (conn, table, data)
    _raise_simulated("db_insert")


def db_update(
    conn: dict[str, Any], table: str, data: dict[str, Any], where: dict[str, Any]
) -> dict[str, Any]:
    """Reject the removed database compatibility helper."""
    _ = (conn, table, data, where)
    _raise_simulated("db_update")


def db_delete(conn: dict[str, Any], table: str, where: dict[str, Any]) -> dict[str, Any]:
    """Reject the removed database compatibility helper."""
    _ = (conn, table, where)
    _raise_simulated("db_delete")


# ============================================================================
# ASYNC AND PARALLEL OPERATIONS
# ============================================================================


def async_map(
    func: Callable[[T], R],
    items: Iterable[T],
    workers: int = 4,
) -> list[R | dict[str, str]]:
    """Apply function to items in parallel"""
    results: list[R | dict[str, str]] = []
    max_workers = max(1, workers)
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = [executor.submit(func, item) for item in items]
        for future in futures:
            try:
                results.append(future.result())
            except Exception as exc:  # pragma: no cover - defensive
                results.append({"error": str(exc)})
    return results


def parallel_for(
    func: Callable[[T], None],
    items: Iterable[T],
    workers: int = 4,
) -> None:
    """Execute function for each item in parallel"""
    max_workers = max(1, workers)
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = [executor.submit(func, item) for item in items]
        for future in concurrent.futures.as_completed(futures):
            try:
                future.result()
            except Exception as exc:
                print(f"Error in parallel_for: {exc}")


def concurrent_exec(tasks: Sequence[Callable[[], R]]) -> list[R | dict[str, str]]:
    """Execute multiple tasks concurrently"""
    if not tasks:
        return []

    worker_count = min(len(tasks), os.cpu_count() or len(tasks) or 1)
    results: list[R | dict[str, str]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, worker_count)) as executor:
        futures = [executor.submit(task) for task in tasks]
        for future in futures:
            try:
                results.append(future.result())
            except Exception as exc:  # pragma: no cover - defensive
                results.append({"error": str(exc)})
    return results


def schedule(
    frequency: str,
    task_name: str,
    func: Callable[[], Any] | None = None,
) -> dict[str, Any]:
    """Reject the removed scheduler compatibility helper."""
    _ = (frequency, task_name, func)
    _raise_simulated("schedule")


def schedule_at(
    when: str,
    task_name: str,
    func: Callable[[], Any] | None = None,
) -> dict[str, Any]:
    """Reject the removed scheduler compatibility helper."""
    _ = (when, task_name, func)
    _raise_simulated("schedule_at")


def schedule_in(
    seconds: int, task_name: str, func: Callable[[], Any] | None = None
) -> dict[str, Any]:
    """Reject the removed scheduler compatibility helper."""
    _ = (seconds, task_name, func)
    _raise_simulated("schedule_in")


def cron(pattern: str, task_name: str, func: Callable[[], Any] | None = None) -> dict[str, Any]:
    """Reject the removed scheduler compatibility helper."""
    _ = (pattern, task_name, func)
    _raise_simulated("cron")


def queue_create(name: str) -> dict[str, Any]:
    """Reject the removed message-queue compatibility helper."""
    _ = name
    _raise_simulated("queue_create")


def queue_send(queue_obj: dict[str, Any], message: Any) -> dict[str, Any]:
    """Reject the removed message-queue compatibility helper."""
    _ = (queue_obj, message)
    _raise_simulated("queue_send")


def queue_receive(queue_obj: dict[str, Any]) -> Any:
    """Reject the removed message-queue compatibility helper."""
    _ = queue_obj
    _raise_simulated("queue_receive")


def queue_size(queue_obj: dict[str, Any]) -> int:
    """Reject the removed message-queue compatibility helper."""
    _ = queue_obj
    _raise_simulated("queue_size")


def redis_connect(url: str = "localhost:6379") -> dict[str, str]:
    """Reject the removed Redis compatibility helper."""
    _ = url
    _raise_simulated("redis_connect")


def redis_set(conn: dict[str, Any], key: str, value: Any, ttl: int | None = None) -> bool:
    """Reject the removed Redis compatibility helper."""
    _ = (conn, key, value, ttl)
    _raise_simulated("redis_set")


def redis_get(conn: dict[str, Any], key: str) -> Any:
    """Reject the removed Redis compatibility helper."""
    _ = (conn, key)
    _raise_simulated("redis_get")


# ============================================================================
# ADVANCED TEMPLATING
# ============================================================================


def template_file(path: str, context: dict[str, Any] | None = None) -> str:
    """Render template from file with context"""
    if context is None:
        context = {}
    content = read(path)

    for key, value in context.items():
        content = content.replace("{{" + key + "}}", str(value))
        content = content.replace("{{ " + key + " }}", str(value))

    return content


def template_string(template: str, context: dict[str, Any] | None = None) -> str:
    """Render template string with context"""
    if context is None:
        context = {}

    result = template
    for key, value in context.items():
        result = result.replace("{{" + key + "}}", str(value))
        result = result.replace("{{ " + key + " }}", str(value))

    return result


def interpolate(text: str, **kwargs: Any) -> str:
    """Interpolate variables in text"""
    return template_string(text, kwargs)


# ============================================================================
# ERROR HANDLING
# ============================================================================


def try_catch(
    func: Callable[[], R], handler: Callable[[Exception], R] | None = None
) -> R | dict[str, str]:
    """Try executing function, catch errors"""
    try:
        return func()
    except Exception as exc:
        if handler:
            return handler(exc)
        return {"error": str(exc), "type": type(exc).__name__}


def ignore_error(func: Callable[[], R]) -> R | None:
    """Execute function, ignore any errors"""
    try:
        return func()
    except Exception:
        return None


class LegacyIntegrationNamespace:
    """Explicit namespace for removed compatibility helpers that always fail."""

    def __getattr__(self, name: str) -> Callable[..., NoReturn]:
        if name not in SIMULATED_OPERATION_NAMES:
            raise AttributeError(name)

        def unavailable(*_args: Any, **_kwargs: Any) -> NoReturn:
            _raise_simulated(name)

        return unavailable

    def __dir__(self) -> list[str]:
        return sorted(SIMULATED_OPERATION_NAMES)


legacy = LegacyIntegrationNamespace()

# Export supported functions for use in compiled Flow code.
FLOW_BUILTINS = {
    "count": count,
    "ok": ok,
    # File operations
    "read": read,
    "write": write,
    "append": append,
    "exists": exists,
    "mkdir": mkdir,
    "rm": rm,
    "mv": mv,
    "cp": cp,
    "files": files,
    # Shell operations
    "sh": sh,
    # System operations
    "open_url": open_url,
    "sleep": sleep,
    "env": env,
    "setenv": setenv,
    # Text processing
    "grep": grep,
    "replace": replace,
    "split": split,
    "join": join,
    "head": head,
    "tail": tail,
    "uniq": uniq,
    "sort_lines": sort_lines,
    "line_number": line_number,
    # Data formats
    "json_load": json_load,
    "json_dump": json_dump,
    "csv_read": csv_read,
    "csv_write": csv_write,
    "yaml_load": yaml_load,
    "yaml_dump": yaml_dump,
    "toml_load": toml_load,
    "toml_dump": toml_dump,
    # Compression and archives
    "zip_create": zip_create,
    "zip_extract": zip_extract,
    "tar_create": tar_create,
    "tar_extract": tar_extract,
    # Encoding and hashing
    "b64_encode": b64_encode,
    "b64_decode": b64_decode,
    "hash_sha256": hash_sha256,
    "hash_md5": hash_md5,
    # Text processing
    "md_to_html": md_to_html,
    "template_render": template_render,
    # HTTP
    "http_get": http_get,
    "http_post": http_post,
    # Async and parallel operations
    "async_map": async_map,
    "parallel_for": parallel_for,
    "concurrent_exec": concurrent_exec,
    # Advanced templating
    "template_file": template_file,
    "template_string": template_string,
    "interpolate": interpolate,
    # Error handling
    "try_catch": try_catch,
    "ignore_error": ignore_error,
    # Pipeline system
    "__pipe": __pipe,
    # Explicit compatibility namespace; every exposed marker raises.
    "legacy": legacy,
}


SAFE_BUILTINS: dict[str, Any] = {
    "print": print,
    "len": len,
    "range": range,
    "enumerate": enumerate,
    "min": min,
    "max": max,
    "sum": sum,
    "any": any,
    "all": all,
    "abs": abs,
    "int": int,
    "float": float,
    "str": str,
    "bool": bool,
    "dict": dict,
    "list": list,
    "set": set,
    "tuple": tuple,
}


def create_safe_globals(
    *, extension_namespaces: Mapping[str, object] | None = None
) -> dict[str, Any]:
    """Create one isolated execution namespace.

    Extension namespaces must already have passed explicit discovery, manifest,
    compatibility, configuration, and collision validation.  Ordinary calls
    receive only the built-in runtime surface and never import extension code.
    """

    flow_builtins = dict(FLOW_BUILTINS)
    if extension_namespaces:
        flow_builtins.update(extension_namespaces)
    return {"__builtins__": dict(SAFE_BUILTINS)} | flow_builtins


# Static baseline used for tests and direct embedding. It never loads extensions.
SAFE_GLOBALS: dict[str, Any] = create_safe_globals()
