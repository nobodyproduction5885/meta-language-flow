"""Explicit, atomic loading and registration for Flow Extension SDK v1."""

# Registration accepts the small set of independent caller policies needed by
# embedding runtimes; grouping them would make the public API less clear.
# ruff: noqa: PLR0913

from __future__ import annotations

import importlib
import importlib.metadata
import logging
import time
from collections.abc import Callable, Iterable, MutableMapping
from dataclasses import dataclass, field
from typing import Any

from ..telemetry import FlowTelemetry, get_global_telemetry
from .base import ExtensionNamespace, FlowExtension
from .contracts import ExtensionError, ExtensionManifest, validate_manifest
from .lock import (
    ExtensionLock,
    ExtensionSelection,
    ExtensionSource,
    create_extension_lock,
)

logger = logging.getLogger(__name__)

ENTRY_POINT_GROUP = "flow_lang.extensions"


@dataclass(frozen=True)
class _DiscoveredExtension:
    source: ExtensionSource
    extension: FlowExtension
    manifest: ExtensionManifest


def _selection(
    selectors: ExtensionSelection | Iterable[str],
    *,
    include_environment: bool,
) -> ExtensionSelection:
    if isinstance(selectors, ExtensionSelection):
        if include_environment:
            return ExtensionSelection.from_sources(
                (*selectors.sources, *ExtensionSelection.parse(include_environment=True).sources)
            )
        return selectors
    return ExtensionSelection.parse(selectors, include_environment=include_environment)


@dataclass
class ExtensionManager:
    """Load only explicitly selected extensions into isolated namespaces.

    ``discover()`` with no selectors is intentionally a no-op.  Neither entry
    points nor module paths are imported until a caller supplies a selection.
    """

    telemetry: FlowTelemetry = field(default_factory=get_global_telemetry)
    flow_version: str | None = None
    loaded: list[FlowExtension] = field(default_factory=list)
    manifests: list[ExtensionManifest] = field(default_factory=list)
    sources: list[ExtensionSource] = field(default_factory=list)
    namespaces: dict[str, ExtensionNamespace] = field(default_factory=dict)
    _records: tuple[_DiscoveredExtension, ...] = field(default_factory=tuple, repr=False)

    def discover(
        self,
        selectors: ExtensionSelection | Iterable[str] = (),
        *,
        include_environment: bool = False,
        flow_version: str | None = None,
    ) -> tuple[ExtensionManifest, ...]:
        """Discover explicitly selected sources; an empty selection imports nothing."""

        return self.discover_selected(
            _selection(selectors, include_environment=include_environment),
            flow_version=flow_version,
        )

    def discover_selected(
        self,
        selection: ExtensionSelection,
        *,
        flow_version: str | None = None,
    ) -> tuple[ExtensionManifest, ...]:
        """Import, manifest-validate, and atomically retain a selection."""

        active_flow_version = flow_version if flow_version is not None else self.flow_version
        records = self._discover_records(selection, flow_version=active_flow_version)
        # State changes only after every selected source is validated.
        self._records = records
        self.loaded = [record.extension for record in records]
        self.manifests = [record.manifest for record in records]
        self.sources = [record.source for record in records]
        self.namespaces = {}
        for record in records:
            self.telemetry.record_event(
                "extension_discovered",
                {
                    "extension": record.manifest.name,
                    "namespace": record.manifest.namespace,
                    "result": "success",
                    "stage": "manifest",
                },
            )
        return tuple(self.manifests)

    def describe(self) -> list[ExtensionManifest]:
        """Return deterministic manifests from the successful current selection."""

        return list(self.manifests)

    def create_lock(
        self,
        selectors: ExtensionSelection | Iterable[str] = (),
        *,
        include_environment: bool = False,
        flow_version: str | None = None,
    ) -> ExtensionLock:
        """Import a selected extension set and return public lock metadata."""

        active_flow_version = flow_version if flow_version is not None else self.flow_version
        if active_flow_version is None:
            raise ExtensionError("compatibility", "flow-version-required")
        selection = _selection(selectors, include_environment=include_environment)
        records = self._discover_records(selection, flow_version=active_flow_version)
        self._validate_collisions(records, reserved_names=(), workflow_names=(), target=None)
        return create_extension_lock(
            ((record.source, record.manifest) for record in records),
            flow_version=active_flow_version,
        )

    def register_selected(
        self,
        selectors: ExtensionSelection | Iterable[str] | None = None,
        *,
        target: MutableMapping[str, Any] | None = None,
        reserved_names: Iterable[str] = (),
        workflow_names: Iterable[str] = (),
        include_environment: bool = False,
        flow_version: str | None = None,
    ) -> dict[str, ExtensionNamespace]:
        """Stage all hooks and atomically attach namespaces to a mapping target.

        Every manifest, compatibility constraint, collision, and declared hook
        set is checked before ``target`` or this manager's namespace state
        changes.  A failed extension therefore cannot partially alter an
        execution namespace.
        """

        active_flow_version = flow_version if flow_version is not None else self.flow_version
        if selectors is None:
            records = self._records
        else:
            selection = _selection(selectors, include_environment=include_environment)
            records = self._discover_records(selection, flow_version=active_flow_version)
        self._validate_collisions(
            records,
            reserved_names=reserved_names,
            workflow_names=workflow_names,
            target=target,
        )
        staged = self._stage_namespaces(records)
        # ``dict.update`` is a single operation after all extension work succeeds.
        if target is not None:
            target.update(staged)
        self._records = records
        self.loaded = [record.extension for record in records]
        self.manifests = [record.manifest for record in records]
        self.sources = [record.source for record in records]
        self.namespaces = dict(staged)
        for namespace, value in staged.items():
            self.telemetry.record_event(
                "extension_registered",
                {
                    "extension": next(
                        manifest.name
                        for manifest in self.manifests
                        if manifest.namespace == namespace
                    ),
                    "namespace": namespace,
                    "result": "success",
                    "stage": "registration",
                    "hook_count": len(value.hook_names),
                },
            )
        return dict(staged)

    def register_all(
        self,
        target: MutableMapping[str, Any],
        *,
        selectors: ExtensionSelection | Iterable[str] | None = None,
        reserved_names: Iterable[str] = (),
        workflow_names: Iterable[str] = (),
        include_environment: bool = False,
        flow_version: str | None = None,
    ) -> dict[str, ExtensionNamespace]:
        """Atomically attach selected namespaces to an execution mapping."""

        return self.register_selected(
            selectors,
            target=target,
            reserved_names=reserved_names,
            workflow_names=workflow_names,
            include_environment=include_environment,
            flow_version=flow_version,
        )

    def _discover_records(
        self,
        selection: ExtensionSelection,
        *,
        flow_version: str | None,
    ) -> tuple[_DiscoveredExtension, ...]:
        records: list[_DiscoveredExtension] = []
        for source in selection.sources:
            extension = self._load_source(source)
            try:
                manifest = extension.manifest()
                validate_manifest(manifest, flow_version=flow_version)
            except ExtensionError:
                raise
            except Exception as exc:
                raise ExtensionError(
                    "manifest",
                    "manifest-failed",
                    exception_type=type(exc).__name__,
                ) from None
            records.append(_DiscoveredExtension(source, extension, manifest))
        return tuple(
            sorted(
                records,
                key=lambda item: (
                    item.manifest.name,
                    item.manifest.namespace,
                    item.source.kind,
                    item.source.value,
                ),
            )
        )

    def _load_source(self, source: ExtensionSource) -> FlowExtension:
        if source.kind == "module":
            try:
                module = importlib.import_module(source.value)
                candidate = getattr(module, "EXTENSION", None)
            except Exception as exc:
                raise ExtensionError(
                    "import",
                    "module-import-failed",
                    exception_type=type(exc).__name__,
                ) from None
            return self._materialize(candidate)
        return self._load_entry_point(source)

    def _load_entry_point(self, source: ExtensionSource) -> FlowExtension:
        try:
            raw_entry_points = importlib.metadata.entry_points()
            if hasattr(raw_entry_points, "select"):
                selected = list(raw_entry_points.select(group=ENTRY_POINT_GROUP, name=source.value))
            else:  # pragma: no cover - Python 3.10 compatibility shape
                selected = [
                    entry_point
                    for entry_point in raw_entry_points.get(ENTRY_POINT_GROUP, ())
                    if entry_point.name == source.value
                ]
        except Exception as exc:
            raise ExtensionError(
                "discovery",
                "entry-point-discovery-failed",
                exception_type=type(exc).__name__,
            ) from None
        selected.sort(key=lambda item: (item.name, item.value))
        if not selected:
            raise ExtensionError("discovery", "entry-point-not-found")
        if len(selected) != 1:
            raise ExtensionError("discovery", "ambiguous-entry-point")
        try:
            candidate = selected[0].load()
        except Exception as exc:
            raise ExtensionError(
                "import",
                "entry-point-import-failed",
                exception_type=type(exc).__name__,
            ) from None
        return self._materialize(candidate)

    def _materialize(self, candidate: object) -> FlowExtension:
        try:
            if isinstance(candidate, type) and issubclass(candidate, FlowExtension):
                candidate = candidate()
        except Exception as exc:
            raise ExtensionError(
                "import",
                "extension-construction-failed",
                exception_type=type(exc).__name__,
            ) from None
        if not isinstance(candidate, FlowExtension):
            raise ExtensionError("manifest", "invalid-extension-object")
        return candidate

    @staticmethod
    def _validate_collisions(
        records: tuple[_DiscoveredExtension, ...],
        *,
        reserved_names: Iterable[str],
        workflow_names: Iterable[str],
        target: MutableMapping[str, Any] | None,
    ) -> None:
        reserved = {name for name in (*reserved_names, *workflow_names) if isinstance(name, str)}
        if target is not None:
            reserved.update(target)
        namespaces: set[str] = set()
        extension_names: set[str] = set()
        for record in records:
            manifest = record.manifest
            namespace = manifest.namespace
            if manifest.name in extension_names:
                raise ExtensionError(
                    "collision",
                    "extension-name-collision",
                    extension=manifest.name,
                    namespace=namespace,
                )
            extension_names.add(manifest.name)
            # Only extension namespaces become top-level bindings. Local hook
            # components are isolated behind their namespace objects, so they
            # never collide with reserved names or hooks from another record.
            if namespace in reserved or namespace in namespaces:
                raise ExtensionError(
                    "collision",
                    "namespace-collision",
                    extension=manifest.name,
                    namespace=namespace,
                )
            namespaces.add(namespace)

    def _stage_namespaces(
        self,
        records: tuple[_DiscoveredExtension, ...],
    ) -> dict[str, ExtensionNamespace]:
        staged: dict[str, ExtensionNamespace] = {}
        for record in records:
            declared = {hook.name for hook in record.manifest.hooks}
            hooks: dict[str, Any] = {}

            manifest = record.manifest

            def registrar(
                name: str,
                value: Any,
                *,
                declared_hooks: set[str] = declared,
                staged_hooks: dict[str, Any] = hooks,
                extension_manifest: ExtensionManifest = manifest,
            ) -> None:
                if (
                    name not in declared_hooks
                    or name in staged_hooks
                    or not callable(value)
                ):
                    raise ExtensionError(
                        "registration",
                        "invalid-hook-registration",
                        extension=extension_manifest.name,
                        namespace=extension_manifest.namespace,
                        hook=name if isinstance(name, str) else None,
                    )
                staged_hooks[name] = self._invocation_wrapper(
                    value,
                    extension=extension_manifest.name,
                    namespace=extension_manifest.namespace,
                    hook=name,
                )

            try:
                record.extension.register(registrar, self.telemetry)
            except ExtensionError:
                raise
            except Exception as exc:
                raise ExtensionError(
                    "registration",
                    "registration-failed",
                    extension=record.manifest.name,
                    namespace=record.manifest.namespace,
                    exception_type=type(exc).__name__,
                ) from None
            if set(hooks) != declared:
                raise ExtensionError(
                    "registration",
                    "declared-hook-set-mismatch",
                    extension=record.manifest.name,
                    namespace=record.manifest.namespace,
                )
            try:
                staged[record.manifest.namespace] = ExtensionNamespace(
                    record.manifest.namespace,
                    hooks,
                )
            except Exception as exc:
                raise ExtensionError(
                    "registration",
                    "namespace-construction-failed",
                    extension=record.manifest.name,
                    namespace=record.manifest.namespace,
                    exception_type=type(exc).__name__,
                ) from None
        return dict(sorted(staged.items()))

    def _invocation_wrapper(
        self,
        callback: Callable[..., Any],
        *,
        extension: str,
        namespace: str,
        hook: str,
    ) -> Callable[..., Any]:
        """Return a hook boundary that records only privacy-safe failure data."""

        def invoke(*args: Any, **kwargs: Any) -> Any:
            start = time.perf_counter()
            try:
                result = callback(*args, **kwargs)
            except Exception as exc:
                duration = time.perf_counter() - start
                self.telemetry.observe(
                    "extension_invocation_seconds",
                    duration,
                    extension=extension,
                    namespace=namespace,
                    hook=hook,
                    result="error",
                )
                self.telemetry.record_event(
                    "extension_invocation",
                    {
                        "exception_type": type(exc).__name__,
                        "extension": extension,
                        "hook": hook,
                        "namespace": namespace,
                        "result": "error",
                        "stage": "invocation",
                    },
                )
                raise ExtensionError(
                    "invocation",
                    "hook-failed",
                    extension=extension,
                    namespace=namespace,
                    hook=hook,
                    exception_type=type(exc).__name__,
                ) from None
            duration = time.perf_counter() - start
            self.telemetry.observe(
                "extension_invocation_seconds",
                duration,
                extension=extension,
                namespace=namespace,
                hook=hook,
                result="success",
            )
            self.telemetry.record_event(
                "extension_invocation",
                {
                    "exception_type": None,
                    "extension": extension,
                    "hook": hook,
                    "namespace": namespace,
                    "result": "success",
                    "stage": "invocation",
                },
            )
            return result

        return invoke


def load_extensions(
    target: MutableMapping[str, Any],
    telemetry: FlowTelemetry | None = None,
    *,
    selectors: ExtensionSelection | Iterable[str] = (),
    reserved_names: Iterable[str] = (),
    workflow_names: Iterable[str] = (),
    include_environment: bool = False,
    flow_version: str | None = None,
) -> dict[str, ExtensionNamespace]:
    """Atomically load selected extensions into an execution mapping."""

    manager = ExtensionManager(
        telemetry=telemetry or get_global_telemetry(),
        flow_version=flow_version,
    )
    return manager.register_all(
        target,
        selectors=selectors,
        reserved_names=reserved_names,
        workflow_names=workflow_names,
        include_environment=include_environment,
    )


__all__ = ["ENTRY_POINT_GROUP", "ExtensionManager", "load_extensions"]
