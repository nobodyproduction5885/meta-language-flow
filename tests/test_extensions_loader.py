from __future__ import annotations

import json
import os
import sys
from collections.abc import Callable
from types import ModuleType
from typing import Any

import pytest

from flow.extensions import (
    ENTRY_POINT_GROUP,
    ExtensionError,
    ExtensionHook,
    ExtensionManager,
    ExtensionManifest,
    ExtensionNamespace,
    ExtensionSelection,
    FlowExtension,
    load_extensions,
)
from flow.extensions import loader as extension_loader
from flow.telemetry import FlowTelemetry


class DemoExtension(FlowExtension):
    def __init__(
        self,
        *,
        name: str = "tests.demo",
        namespace: str = "demo",
        hooks: tuple[str, ...] = ("echo",),
        description: str = "A test extension.",
        register_names: tuple[str, ...] | None = None,
    ) -> None:
        self._manifest = ExtensionManifest(
            name=name,
            namespace=namespace,
            version="1.0.0",
            description=description,
            flow_compatibility=">=2.0.0,<3.0.0",
            hooks=tuple(
                ExtensionHook(
                    name=hook,
                    description=f"Call {hook}.",
                    capability="testing",
                    maturity="preview",
                    side_effects=("none",),
                    destructive=False,
                    executes_callable=False,
                )
                for hook in hooks
            ),
        )
        self._register_names = register_names if register_names is not None else hooks

    def manifest(self) -> ExtensionManifest:
        return self._manifest

    def register(self, registrar: Callable[[str, Any], None], _telemetry: FlowTelemetry) -> None:
        for hook in self._register_names:
            registrar(hook, lambda value=None, _hook=hook: {_hook: value})


def _install_module(
    monkeypatch: pytest.MonkeyPatch,
    name: str,
    extension: FlowExtension,
) -> str:
    module = ModuleType(name)
    module.EXTENSION = extension
    monkeypatch.setitem(sys.modules, name, module)
    return name


def test_default_selection_imports_no_modules_and_registers_no_hooks(
    tmp_path: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module_name = "extension_selection_sentinel"
    (tmp_path / f"{module_name}.py").write_text(
        "raise RuntimeError('must-not-import')\n",
        encoding="utf-8",
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    manager = ExtensionManager(telemetry=FlowTelemetry())
    target: dict[str, object] = {}

    assert manager.discover() == ()
    assert manager.loaded == []
    assert manager.register_selected(target=target) == {}
    assert target == {}
    assert module_name not in sys.modules

    registered: dict[str, object] = {}
    assert load_extensions(registered) == {}
    assert registered == {}


def test_explicit_module_selection_creates_a_namespace_and_not_global_hooks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module_name = _install_module(monkeypatch, "explicit_extension", DemoExtension())
    manager = ExtensionManager(telemetry=FlowTelemetry(), flow_version="2.2.0a1")
    target: dict[str, object] = {}

    namespaces = manager.register_selected([module_name], target=target)

    assert set(namespaces) == {"demo"}
    assert set(target) == {"demo"}
    namespace = target["demo"]
    assert isinstance(namespace, ExtensionNamespace)
    assert namespace.echo("value") == {"echo": "value"}
    assert "echo" not in target
    assert namespace.hook_names == ("echo",)
    assert dir(namespace) == ["echo"]
    with pytest.raises(AttributeError):
        _ = namespace.unknown
    with pytest.raises(AttributeError):
        namespace.echo = lambda: None  # type: ignore[misc]
    with pytest.raises(ValueError):
        ExtensionNamespace("invalid", {"name": lambda: None})


def test_entry_point_selection_loads_only_the_named_entry_point(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    extension = DemoExtension(name="tests.entry", namespace="entry")

    class FakeEntryPoint:
        name = "fixture"
        value = "fixture:EXTENSION"

        def load(self) -> FlowExtension:
            return extension

    class FakeEntryPoints:
        def select(self, *, group: str, name: str) -> list[FakeEntryPoint]:
            assert group == ENTRY_POINT_GROUP
            return [FakeEntryPoint()] if name == "fixture" else []

    def fake_entry_points() -> FakeEntryPoints:
        return FakeEntryPoints()

    monkeypatch.setattr(
        extension_loader.importlib.metadata,
        "entry_points",
        fake_entry_points,
    )
    manager = ExtensionManager(telemetry=FlowTelemetry())

    manifests = manager.discover(["entrypoint=fixture"])

    assert [manifest.name for manifest in manifests] == ["tests.entry"]
    assert manager.sources[0].kind == "entry_point"


def test_module_and_entry_point_extensions_can_share_a_local_hook_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module_name = _install_module(
        monkeypatch,
        "module_query_extension",
        DemoExtension(name="tests.module", namespace="module", hooks=("query",)),
    )
    entry_extension = DemoExtension(
        name="tests.entry",
        namespace="entry",
        hooks=("query",),
    )

    class FakeEntryPoint:
        name = "query-fixture"
        value = "fixture:EXTENSION"

        def load(self) -> FlowExtension:
            return entry_extension

    class FakeEntryPoints:
        def select(self, *, group: str, name: str) -> list[FakeEntryPoint]:
            assert group == ENTRY_POINT_GROUP
            return [FakeEntryPoint()] if name == "query-fixture" else []

    def fake_entry_points() -> FakeEntryPoints:
        return FakeEntryPoints()

    monkeypatch.setattr(
        extension_loader.importlib.metadata,
        "entry_points",
        fake_entry_points,
    )
    manager = ExtensionManager(telemetry=FlowTelemetry(), flow_version="2.2.0a1")
    selectors = [module_name, "entrypoint=query-fixture"]

    lock = manager.create_lock(selectors)
    target: dict[str, object] = {}
    namespaces = manager.register_selected(selectors, target=target)

    assert [entry.manifest.name for entry in lock.extensions] == ["tests.entry", "tests.module"]
    assert {source.kind for source in (entry.source for entry in lock.extensions)} == {
        "entry_point",
        "module",
    }
    assert set(target) == {"entry", "module"}
    assert namespaces["entry"].query("entry") == {"query": "entry"}
    assert namespaces["module"].query("module") == {"query": "module"}


def test_environment_selection_uses_platform_path_separator() -> None:
    paths = os.pathsep.join(["alpha.extension", "beta.extension"])

    selection = ExtensionSelection.parse(
        include_environment=True,
        environ={"FLOW_EXTENSION_PATH": paths},
    )

    assert selection.selectors() == ("alpha.extension", "beta.extension")


@pytest.mark.parametrize(
    ("blocked", "argument"),
    [
        ("read", "reserved_names"),
        ("len", "reserved_names"),
        ("legacy", "reserved_names"),
        ("workflow_name", "workflow_names"),
    ],
)
def test_reserved_and_workflow_namespace_collisions_leave_target_unchanged(
    monkeypatch: pytest.MonkeyPatch,
    blocked: str,
    argument: str,
) -> None:
    module_name = _install_module(
        monkeypatch,
        f"collision_{blocked}",
        DemoExtension(namespace=blocked),
    )
    manager = ExtensionManager(telemetry=FlowTelemetry())
    target: dict[str, object] = {"preserve": object()}
    kwargs: dict[str, tuple[str, ...]] = {argument: (blocked,)}

    with pytest.raises(ExtensionError) as excinfo:
        manager.register_selected([module_name], target=target, **kwargs)

    assert excinfo.value.stage == "collision"
    assert excinfo.value.category == "namespace-collision"
    assert set(target) == {"preserve"}
    assert manager.namespaces == {}


def test_public_mapping_attachment_detects_existing_target_collisions_atomically(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module_name = _install_module(
        monkeypatch,
        "public_mapping_collision",
        DemoExtension(namespace="existing"),
    )
    target: dict[str, object] = {"existing": object(), "preserve": object()}
    original = dict(target)

    with pytest.raises(ExtensionError) as excinfo:
        load_extensions(target, selectors=[module_name])

    assert excinfo.value.stage == "collision"
    assert excinfo.value.category == "namespace-collision"
    assert target == original


def test_register_all_stages_before_mutating_mapping_target(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module_name = _install_module(
        monkeypatch,
        "public_mapping_failure",
        DemoExtension(namespace="public", hooks=("first", "second"), register_names=("first",)),
    )
    manager = ExtensionManager(telemetry=FlowTelemetry())
    target: dict[str, object] = {"preserve": object()}
    original = dict(target)

    with pytest.raises(ExtensionError) as excinfo:
        manager.register_all(target, selectors=[module_name])

    assert excinfo.value.category == "declared-hook-set-mismatch"
    assert target == original
    assert manager.namespaces == {}


def test_extensions_with_same_local_hook_name_register_in_their_own_namespaces(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    first = _install_module(
        monkeypatch,
        "first_extension",
        DemoExtension(name="tests.first", namespace="first", hooks=("shared",)),
    )
    second = _install_module(
        monkeypatch,
        "second_extension",
        DemoExtension(name="tests.second", namespace="second", hooks=("shared",)),
    )
    manager = ExtensionManager(telemetry=FlowTelemetry())
    target: dict[str, object] = {"preserve": object(), "shared": object()}

    namespaces = manager.register_selected(
        [first, second],
        target=target,
        workflow_names=("shared",),
    )

    assert set(target) == {"preserve", "shared", "first", "second"}
    assert namespaces["first"] is target["first"]
    assert namespaces["second"] is target["second"]
    assert namespaces["first"] is not namespaces["second"]
    assert namespaces["first"].shared("first") == {"shared": "first"}
    assert namespaces["second"].shared("second") == {"shared": "second"}


def test_local_hooks_can_match_reserved_top_level_names(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    first = _install_module(
        monkeypatch,
        "local_read_extension",
        DemoExtension(name="tests.first", namespace="first", hooks=("read",)),
    )
    second = _install_module(
        monkeypatch,
        "local_len_extension",
        DemoExtension(name="tests.second", namespace="second", hooks=("len",)),
    )
    manager = ExtensionManager(telemetry=FlowTelemetry())
    target: dict[str, object] = {}

    namespaces = manager.register_selected(
        [first, second],
        target=target,
        reserved_names=("read", "len"),
    )

    assert set(target) == {"first", "second"}
    assert namespaces["first"].read("value") == {"read": "value"}
    assert namespaces["second"].len("value") == {"len": "value"}


def test_local_hook_can_match_another_extension_namespace(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    first = _install_module(
        monkeypatch,
        "namespace_query_extension",
        DemoExtension(name="tests.namespace_query", namespace="query", hooks=("call",)),
    )
    second = _install_module(
        monkeypatch,
        "local_query_extension",
        DemoExtension(name="tests.local_query", namespace="other", hooks=("query",)),
    )
    manager = ExtensionManager(telemetry=FlowTelemetry())

    namespaces = manager.register_selected([first, second])

    assert namespaces["query"].call("namespace") == {"call": "namespace"}
    assert namespaces["other"].query("local") == {"query": "local"}


@pytest.mark.parametrize(
    "case",
    [
        ("tests.same", "first", "tests.same", "second", "extension-name-collision"),
        ("tests.first", "shared", "tests.second", "shared", "namespace-collision"),
    ],
)
def test_duplicate_extension_names_and_namespaces_are_atomic(
    monkeypatch: pytest.MonkeyPatch,
    case: tuple[str, str, str, str, str],
) -> None:
    first_name, first_namespace, second_name, second_namespace, category = case
    first = _install_module(
        monkeypatch,
        "duplicate_first_extension",
        DemoExtension(name=first_name, namespace=first_namespace),
    )
    second = _install_module(
        monkeypatch,
        "duplicate_second_extension",
        DemoExtension(name=second_name, namespace=second_namespace),
    )
    manager = ExtensionManager(telemetry=FlowTelemetry())
    target: dict[str, object] = {"preserve": object()}
    original = dict(target)

    with pytest.raises(ExtensionError) as excinfo:
        manager.register_selected([first, second], target=target)

    assert excinfo.value.category == category
    assert target == original
    assert manager.namespaces == {}


def test_failed_hook_registration_is_atomic_and_redacts_extension_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    marker = "registration-secret-marker-1a02"

    class FailingExtension(DemoExtension):
        def register(
            self,
            _registrar: Callable[[str, Any], None],
            _telemetry: FlowTelemetry,
        ) -> None:
            raise RuntimeError(marker)

    module_name = _install_module(
        monkeypatch,
        "failing_extension",
        FailingExtension(namespace="failed"),
    )
    telemetry = FlowTelemetry()
    manager = ExtensionManager(telemetry=telemetry)
    target: dict[str, object] = {"preserve": object()}

    with pytest.raises(ExtensionError) as excinfo:
        manager.register_selected([module_name], target=target)

    error = excinfo.value
    assert error.stage == "registration"
    assert error.category == "registration-failed"
    assert marker not in str(error)
    assert marker not in json.dumps(error.to_dict(), sort_keys=True)
    assert marker not in json.dumps(telemetry.snapshot(), sort_keys=True)
    assert set(target) == {"preserve"}
    assert manager.namespaces == {}


def test_failed_hook_invocation_records_only_safe_metadata(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    marker = "invocation-secret-marker-68fb"

    class FailingInvocationExtension(DemoExtension):
        def register(
            self,
            registrar: Callable[[str, Any], None],
            _telemetry: FlowTelemetry,
        ) -> None:
            def fail(_value: object) -> None:
                raise RuntimeError(marker)

            registrar("fail", fail)

    module_name = _install_module(
        monkeypatch,
        "failing_invocation_extension",
        FailingInvocationExtension(namespace="private", hooks=("fail",)),
    )
    telemetry = FlowTelemetry()
    manager = ExtensionManager(telemetry=telemetry)
    namespaces = manager.register_selected([module_name])

    with pytest.raises(ExtensionError) as excinfo:
        namespaces["private"].fail(marker)

    error = excinfo.value
    snapshot = json.dumps(telemetry.snapshot(), sort_keys=True)
    assert error.stage == "invocation"
    assert error.category == "hook-failed"
    assert error.exception_type == "RuntimeError"
    assert marker not in str(error)
    assert marker not in snapshot
    assert '"hook": "fail"' in snapshot
    assert '"namespace": "private"' in snapshot


def test_declared_hook_set_mismatch_is_atomic(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module_name = _install_module(
        monkeypatch,
        "partial_extension",
        DemoExtension(namespace="partial", hooks=("first", "second"), register_names=("first",)),
    )
    manager = ExtensionManager(telemetry=FlowTelemetry())
    target: dict[str, object] = {"preserve": object()}

    with pytest.raises(ExtensionError) as excinfo:
        manager.register_selected([module_name], target=target)

    assert excinfo.value.category == "declared-hook-set-mismatch"
    assert set(target) == {"preserve"}


def test_undeclared_hook_registration_is_atomic(monkeypatch: pytest.MonkeyPatch) -> None:
    module_name = _install_module(
        monkeypatch,
        "undeclared_extension",
        DemoExtension(
            namespace="undeclared",
            hooks=("declared",),
            register_names=("undeclared",),
        ),
    )
    manager = ExtensionManager(telemetry=FlowTelemetry())
    target: dict[str, object] = {"preserve": object()}
    original = dict(target)

    with pytest.raises(ExtensionError) as excinfo:
        manager.register_selected([module_name], target=target)

    assert excinfo.value.category == "invalid-hook-registration"
    assert target == original
    assert manager.namespaces == {}
