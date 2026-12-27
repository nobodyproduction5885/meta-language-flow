"""Runtime-neutral base types for explicit Flow extensions."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from types import MappingProxyType
from typing import Any, Protocol, cast

from ..telemetry import FlowTelemetry
from .contracts import NAMESPACE_RESERVED_HOOK_NAMES, ExtensionManifest


class RuntimeRegistrar(Protocol):
    """Receive one declared hook while an extension is staged for registration."""

    def __call__(self, name: str, value: Any) -> None:
        """Stage a hook named *name* without modifying an execution namespace."""


class FlowExtension:
    """Minimal explicit extension interface.

    Implementations must declare a complete schema-1.0 manifest and register
    exactly the hooks declared there.  The manager supplies a staging registrar;
    an implementation must not mutate Flow globals directly.
    """

    def manifest(self) -> ExtensionManifest:
        """Return public, data-only extension metadata."""

        raise NotImplementedError

    def register(self, registrar: RuntimeRegistrar, telemetry: FlowTelemetry) -> None:
        """Stage declared runtime hooks through *registrar*."""

        raise NotImplementedError


class ExtensionNamespace:
    """Immutable object exposing only a validated extension's hook attributes."""

    __slots__ = ("__hooks", "__name")

    def __init__(self, name: str, hooks: Mapping[str, Callable[..., Any]]) -> None:
        if not name or name.startswith("_"):
            raise ValueError("Extension namespaces must be public identifiers")
        if not hooks:
            raise ValueError("Extension namespaces must contain at least one hook")
        normalized: dict[str, Callable[..., Any]] = {}
        for hook_name, hook in hooks.items():
            if (
                not hook_name
                or hook_name.startswith("_")
                or hook_name in NAMESPACE_RESERVED_HOOK_NAMES
                or not callable(hook)
            ):
                raise ValueError("Extension namespaces expose only public callable hooks")
            normalized[hook_name] = hook
        object.__setattr__(self, "_ExtensionNamespace__name", name)
        object.__setattr__(
            self,
            "_ExtensionNamespace__hooks",
            MappingProxyType(dict(sorted(normalized.items()))),
        )

    def __getattribute__(self, attribute: str) -> Any:
        """Resolve only declared public hooks and a small safe object surface."""

        if attribute in {"__class__", "__dir__", "__repr__", "hook_names", "name"}:
            return object.__getattribute__(self, attribute)
        hooks = object.__getattribute__(self, "_ExtensionNamespace__hooks")
        try:
            return hooks[attribute]
        except KeyError as exc:
            raise AttributeError(attribute) from exc

    def __setattr__(self, _name: str, _value: object) -> None:
        raise AttributeError("Extension namespaces are immutable")

    @property
    def name(self) -> str:
        """Return the public namespace name."""

        return cast(str, object.__getattribute__(self, "_ExtensionNamespace__name"))

    @property
    def hook_names(self) -> tuple[str, ...]:
        """Return hook names without exposing the backing mapping."""

        hooks = object.__getattribute__(self, "_ExtensionNamespace__hooks")
        return tuple(hooks)

    def __dir__(self) -> list[str]:
        return list(self.hook_names)

    def __repr__(self) -> str:
        return f"ExtensionNamespace({self.name!r}, hooks={list(self.hook_names)!r})"


__all__ = ["ExtensionNamespace", "FlowExtension", "RuntimeRegistrar"]
