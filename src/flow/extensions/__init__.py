"""Explicit, namespaced Extension SDK v1 public API.

Importing this package never imports a reference extension, discovers entry
points, or registers runtime hooks.
"""

from __future__ import annotations

from .base import ExtensionNamespace, FlowExtension, RuntimeRegistrar
from .contracts import (
    ARGUMENT_ROLE_VOCABULARY,
    EXTENSION_STAGES,
    LEGACY_MANIFEST_SCHEMA_VERSION,
    MANIFEST_SCHEMA_VERSION,
    MAX_ARGUMENT_DESCRIPTION_LENGTH,
    NAMESPACE_RESERVED_HOOK_NAMES,
    SIDE_EFFECT_VOCABULARY,
    ArgumentRole,
    ExtensionArgument,
    ExtensionConfigKey,
    ExtensionError,
    ExtensionHook,
    ExtensionManifest,
    extension_operation_metadata,
    is_flow_compatible,
    validate_manifest,
)
from .loader import ENTRY_POINT_GROUP, ExtensionManager, load_extensions
from .lock import (
    DEFAULT_LOCK_FILENAME,
    ENTRY_POINT_PREFIX,
    LEGACY_LOCK_SCHEMA_VERSION,
    LOCK_SCHEMA_VERSION,
    SUPPORTED_LOCK_SCHEMA_VERSIONS,
    ExtensionLock,
    ExtensionSelection,
    ExtensionSource,
    LockedExtension,
    create_extension_lock,
    load_extension_lock,
    selection_from_environment,
    validate_lock,
    write_extension_lock,
)

__all__ = [
    "ARGUMENT_ROLE_VOCABULARY",
    "DEFAULT_LOCK_FILENAME",
    "ENTRY_POINT_GROUP",
    "ENTRY_POINT_PREFIX",
    "EXTENSION_STAGES",
    "LEGACY_LOCK_SCHEMA_VERSION",
    "LEGACY_MANIFEST_SCHEMA_VERSION",
    "LOCK_SCHEMA_VERSION",
    "MANIFEST_SCHEMA_VERSION",
    "MAX_ARGUMENT_DESCRIPTION_LENGTH",
    "NAMESPACE_RESERVED_HOOK_NAMES",
    "SIDE_EFFECT_VOCABULARY",
    "SUPPORTED_LOCK_SCHEMA_VERSIONS",
    "ArgumentRole",
    "ExtensionArgument",
    "ExtensionConfigKey",
    "ExtensionError",
    "ExtensionHook",
    "ExtensionLock",
    "ExtensionManager",
    "ExtensionManifest",
    "ExtensionNamespace",
    "ExtensionSelection",
    "ExtensionSource",
    "FlowExtension",
    "LockedExtension",
    "RuntimeRegistrar",
    "create_extension_lock",
    "extension_operation_metadata",
    "is_flow_compatible",
    "load_extension_lock",
    "load_extensions",
    "selection_from_environment",
    "validate_lock",
    "validate_manifest",
    "write_extension_lock",
]
