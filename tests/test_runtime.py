from __future__ import annotations

import sys
import tarfile
import threading
import types
import zipfile
from collections.abc import Callable
from pathlib import Path

import pytest

from flow import runtime
from flow.telemetry import get_global_telemetry


def test_file_operations(tmp_path: Path) -> None:
    file_path = tmp_path / "data.txt"
    appended_path = tmp_path / "copy.txt"
    runtime.write(str(file_path), "hello")
    runtime.append(str(file_path), "\nworld")
    assert runtime.read(str(file_path)) == "hello\nworld"

    runtime.cp(str(file_path), str(appended_path))
    assert runtime.exists(str(appended_path))

    moved_path = tmp_path / "moved.txt"
    runtime.mv(str(appended_path), str(moved_path))
    assert runtime.exists(str(moved_path))

    directory = tmp_path / "nested"
    runtime.mkdir(str(directory))
    assert runtime.exists(str(directory))

    listed = sorted(runtime.files("*.txt", dir=str(tmp_path)))
    assert all("\\" not in path for path in listed)
    assert file_path.as_posix() in listed

    runtime.rm(str(directory))
    assert not runtime.exists(str(directory))


def test_write_and_append_can_be_pipeline_stages(tmp_path: Path) -> None:
    file_path = tmp_path / "pipeline.txt"

    write_stage = runtime.write(str(file_path))
    append_stage = runtime.append(str(file_path))

    assert callable(write_stage)
    assert callable(append_stage)
    assert write_stage("alpha") == str(file_path)
    assert append_stage("\nbeta") == str(file_path)
    assert file_path.read_text() == "alpha\nbeta"


def test_text_utilities() -> None:
    text = "alpha\nbeta\nalpha"
    assert runtime.grep("alpha")(text) == "alpha\nalpha"
    assert runtime.replace("alpha", "ALPHA")(text).splitlines()[0] == "ALPHA"
    assert runtime.head(1)(text) == "alpha"
    assert runtime.tail(1)(text) == "alpha"
    assert runtime.uniq()(text) == "alpha\nbeta"
    assert runtime.sort_lines()(text) == "alpha\nalpha\nbeta"
    assert "1" in runtime.line_number(text)

    parts = runtime.split()(text)
    assert runtime.join("|")(parts) == "alpha|beta|alpha"

    counter = runtime.count()
    assert counter("one\ntwo") == 2
    assert runtime.count([1, 2, 3]) == 3
    assert runtime.len_([1, 2]) == 2
    assert runtime.len_(n for n in range(3)) == 3


def test_encoding_and_hashes() -> None:
    encoded = runtime.b64_encode("secret")
    assert runtime.b64_decode(encoded) == "secret"
    assert runtime.hash_sha256("data")
    assert runtime.hash_md5("data")


def test_template_helpers(tmp_path: Path) -> None:
    template_file = tmp_path / "template.txt"
    template_file.write_text("Hello {{ name }}")
    rendered = runtime.template_file(str(template_file), {"name": "Flow"})
    assert rendered == "Hello Flow"

    rendered_inline = runtime.template_string(
        "{{greeting}}, {{name}}!",
        {"greeting": "Hi", "name": "Flow"},
    )
    assert rendered_inline == "Hi, Flow!"
    assert runtime.interpolate("Value: {{x}}", x=42) == "Value: 42"


def test_structured_data(tmp_path: Path) -> None:
    json_text = runtime.json_dump({"ok": True})
    assert runtime.json_load(json_text)["ok"] is True

    csv_path = tmp_path / "data.csv"
    runtime.csv_write(str(csv_path), [{"id": "1", "value": "a"}, {"id": "2", "value": "b"}])
    rows = runtime.csv_read(str(csv_path))
    assert rows[0]["id"] == "1"


def test_archive_helpers(tmp_path: Path) -> None:
    source_dir = tmp_path / "source"
    nested_file = source_dir / "nested" / "item.txt"
    nested_file.parent.mkdir(parents=True)
    nested_file.write_text("hello")

    zip_path = tmp_path / "archive.zip"
    runtime.zip_create(str(zip_path), str(source_dir))
    extract_dir = tmp_path / "unzipped"
    runtime.zip_extract(str(zip_path), str(extract_dir))
    assert (extract_dir / "nested" / "item.txt").read_text() == "hello"

    tar_path = tmp_path / "archive.tar.gz"
    runtime.tar_create(str(tar_path), str(source_dir))
    tar_extract_dir = tmp_path / "untar"
    runtime.tar_extract(str(tar_path), str(tar_extract_dir))
    assert (tar_extract_dir / "source" / "nested" / "item.txt").read_text() == "hello"


def test_zip_extract_rejects_path_traversal(tmp_path: Path) -> None:
    zip_path = tmp_path / "malicious.zip"
    outside_path = tmp_path / "outside.txt"
    extract_dir = tmp_path / "extract"

    with zipfile.ZipFile(zip_path, "w") as archive:
        archive.writestr("../outside.txt", "owned")

    with pytest.raises(ValueError):
        runtime.zip_extract(str(zip_path), str(extract_dir))
    assert not outside_path.exists()


def test_tar_extract_rejects_path_traversal(tmp_path: Path) -> None:
    tar_path = tmp_path / "malicious.tar"
    payload = tmp_path / "payload.txt"
    outside_path = tmp_path / "outside.txt"
    extract_dir = tmp_path / "extract"
    payload.write_text("owned")

    with tarfile.open(tar_path, "w") as archive:
        archive.add(payload, arcname="../outside.txt")

    with pytest.raises(ValueError):
        runtime.tar_extract(str(tar_path), str(extract_dir))
    assert not outside_path.exists()


def test_http_helpers(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Response:
        def __init__(self) -> None:
            self.status_code = 200
            self.text = "ok"
            self.headers = {"content-type": "application/json"}

        def json(self) -> dict[str, str]:
            return {"ok": "yes"}

    captured: dict[str, tuple[str, float]] = {}

    def fake_get(url: str, json: object = None, timeout: float | None = None) -> _Response:
        captured["get"] = (url, float(timeout or 0))
        return _Response()

    def fake_post(url: str, json: object = None, timeout: float | None = None) -> _Response:
        captured["post"] = (url, float(timeout or 0))
        return _Response()

    fake_requests = types.SimpleNamespace(get=fake_get, post=fake_post)
    monkeypatch.setitem(sys.modules, "requests", fake_requests)
    monkeypatch.setattr(runtime, "requests", fake_requests, raising=False)

    get_result = runtime.http_get("https://example.com", timeout=5)
    post_result = runtime.http_post("https://example.com", timeout=7)
    assert get_result["status"] == 200
    assert post_result["json"] == {"ok": "yes"}
    assert captured["get"] == ("https://example.com", 5.0)
    assert captured["post"] == ("https://example.com", 7.0)


def test_http_helpers_without_requests(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delitem(sys.modules, "requests", raising=False)
    monkeypatch.setattr(runtime, "requests", None, raising=False)
    result = runtime.http_get("https://example.com")
    assert result["status"] == 0


def test_async_and_parallel() -> None:
    results = runtime.async_map(lambda x: x * 2, [1, 2], workers=2)
    assert results == [2, 4]

    def maybe_fail(value: int) -> int:
        if value == 2:
            raise ValueError("boom")
        return value

    async_results = runtime.async_map(maybe_fail, [1, 2], workers=2)
    assert any(isinstance(item, dict) and "error" in item for item in async_results)

    runtime.parallel_for(lambda _: None, [1, 2])
    assert runtime.concurrent_exec([]) == []


def test_parallel_helpers_preserve_input_order() -> None:
    release_slow_map = threading.Event()

    def map_value(value: str) -> str:
        if value == "slow":
            release_slow_map.wait(timeout=1)
        else:
            release_slow_map.set()
        return value

    assert runtime.async_map(map_value, ["slow", "fast"], workers=2) == ["slow", "fast"]

    release_slow_task = threading.Event()

    def slow_task() -> str:
        release_slow_task.wait(timeout=1)
        return "slow"

    def fast_task() -> str:
        release_slow_task.set()
        return "fast"

    assert runtime.concurrent_exec([slow_task, fast_task]) == ["slow", "fast"]


@pytest.mark.parametrize(
    ("operation", "arguments"),
    [
        (runtime.db_connect, ("sqlite:///data.db",)),
        (runtime.redis_connect, ()),
        (runtime.schedule, ("hourly", "task")),
        (runtime.queue_create, ("jobs",)),
    ],
)
def test_simulated_integrations_fail_instead_of_looking_successful(
    operation: Callable[..., object],
    arguments: tuple[object, ...],
) -> None:
    with pytest.raises(runtime.SimulatedIntegrationError):
        operation(*arguments)


def test_system_helpers(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FLOW_TEST_VAR", "value")
    assert runtime.env("FLOW_TEST_VAR") == "value"
    runtime.setenv("FLOW_TEST_VAR", "other")
    assert runtime.env("FLOW_TEST_VAR") == "other"

    assert runtime.sleep(0) is True

    opened: dict[str, str] = {}
    def _open(url: str) -> bool:
        opened.setdefault("url", url)
        return True

    monkeypatch.setattr(runtime.webbrowser, "open", _open)
    assert runtime.open_url("https://example.com")
    assert opened["url"] == "https://example.com"


def test_shell_command() -> None:
    cmd = f"{sys.executable} -c \"print('ok')\""
    output = runtime.sh(cmd)
    assert "ok" in output


def test_telemetry_records_operations(tmp_path: Path) -> None:
    telemetry = get_global_telemetry()
    baseline = telemetry.snapshot()["counters"].get(
        "operation_success_total|operation=file.write", 0.0
    )
    runtime.write(str(tmp_path / "telemetry.txt"), "metrics")
    updated = telemetry.snapshot()["counters"].get(
        "operation_success_total|operation=file.write", 0.0
    )
    assert updated >= baseline + 1.0


def test_http_error_emits_event(monkeypatch: pytest.MonkeyPatch) -> None:
    telemetry = get_global_telemetry()
    before = telemetry.snapshot()["events"]

    class _Raiser:
        def get(self, *args: object, **kwargs: object) -> None:
            raise RuntimeError("boom")

        post = get

    monkeypatch.setattr(runtime, "requests", _Raiser(), raising=False)
    result = runtime.http_get("https://example.com")
    assert result["status"] == 0
    after = telemetry.snapshot()["events"]
    assert len(after) >= len(before) + 1
    assert any(event["name"] == "http_error" for event in after[len(before):])


def test_markdown_and_yaml_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    md_text = "# Title\n- item"
    monkeypatch.setattr(runtime, "markdown_module", None, raising=False)
    html = runtime.md_to_html(md_text)
    assert "<h1>Title</h1>" in html
    assert "<li>item</li>" in html

    yaml_text = "key: value"
    monkeypatch.setattr(runtime, "yaml_module", None, raising=False)
    assert runtime.yaml_load(yaml_text)["key"] == "value"
    assert runtime.yaml_dump({"a": 1}).startswith("a:")


def test_toml_helpers(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(runtime, "tomli_w_module", None, raising=False)
    monkeypatch.setattr(runtime, "toml_module", None, raising=False)
    dumped = runtime.toml_dump({"tool": {"name": "flow"}})
    assert "\"tool\"" in dumped  # falls back to JSON representation

    monkeypatch.setattr(runtime, "tomllib_module", None, raising=False)
    monkeypatch.setattr(runtime, "toml_module", None, raising=False)
    loaded = runtime.toml_load("[tool]\nname='flow'")
    assert loaded == {"_error": "toml library not available"}


def test_try_catch_and_ignore_error() -> None:
    assert runtime.try_catch(lambda: 1) == 1
    result = runtime.try_catch(lambda: 1 / 0)
    assert "error" in result
    assert runtime.ignore_error(lambda: 1 / 0) is None


def test_pipe_operator() -> None:
    def add_one(value: str) -> str:
        return value + "1"

    output = runtime.__pipe("start", add_one)
    assert output == "start1"
