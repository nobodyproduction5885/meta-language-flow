# ruff: noqa: PLR0913

from __future__ import annotations

import json
from dataclasses import replace

import pytest

from flow.extensions import (
    LEGACY_MANIFEST_SCHEMA_VERSION,
    MANIFEST_SCHEMA_VERSION,
    ExtensionArgument,
    ExtensionConfigKey,
    ExtensionError,
    ExtensionHook,
    ExtensionManifest,
    validate_manifest,
)


def _hook(
    name: str = "echo",
    *,
    description: str = "Return a supplied value.",
    capability: str = "testing",
    maturity: str = "preview",
    side_effects: tuple[str, ...] = ("none",),
    destructive: bool = False,
    executes_callable: bool = False,
    arguments: tuple[ExtensionArgument, ...] = (),
) -> ExtensionHook:
    return ExtensionHook(
        name=name,
        description=description,
        capability=capability,
        maturity=maturity,  # type: ignore[arg-type]
        side_effects=side_effects,
        destructive=destructive,
        executes_callable=executes_callable,
        arguments=arguments,
    )


def _manifest(
    *,
    schema_version: str = MANIFEST_SCHEMA_VERSION,
    name: str = "tests.demo",
    namespace: str = "demo",
    version: str = "1.0.0",
    description: str = "A deterministic test extension.",
    flow_compatibility: str = ">=2.0.0,<3.0.0",
    hooks: tuple[ExtensionHook, ...] | None = None,
    configuration_keys: tuple[ExtensionConfigKey, ...] = (),
) -> ExtensionManifest:
    return ExtensionManifest(
        schema_version=schema_version,
        name=name,
        namespace=namespace,
        version=version,
        description=description,
        flow_compatibility=flow_compatibility,
        hooks=hooks or (_hook(),),
        configuration_keys=configuration_keys,
    )


@pytest.mark.parametrize(
    ("manifest", "category"),
    [
        (_manifest(schema_version="3.0"), "unsupported-schema"),
        (_manifest(name="not-valid"), "invalid-extension-name"),
        (_manifest(namespace="not-valid"), "invalid-namespace"),
        (_manifest(version="version-one"), "invalid-version"),
        (_manifest(flow_compatibility="~=2.2"), "invalid-flow-compatibility"),
        (_manifest(hooks=(_hook("same"), _hook("same"))), "duplicate-hook"),
        (_manifest(hooks=(_hook("name"),)), "reserved-hook-name"),
        (_manifest(hooks=(_hook("hook_names"),)), "reserved-hook-name"),
        (_manifest(hooks=(_hook(description=""),)), "missing-hook-description"),
        (_manifest(hooks=(_hook(side_effects=("unknown-effect",)),)), "invalid-hook-side-effects"),
        (
            _manifest(
                configuration_keys=(
                    ExtensionConfigKey("token", "Credential", secret=True, default="secret"),
                )
            ),
            "secret-default",
        ),
        (
            _manifest(
                configuration_keys=(
                    ExtensionConfigKey("timeout", "First timeout"),
                    ExtensionConfigKey("timeout", "Second timeout"),
                )
            ),
            "duplicate-configuration-key",
        ),
        (
            _manifest(
                configuration_keys=(
                    ExtensionConfigKey(
                        "endpoint",
                        "Required endpoint",
                        required=True,
                        default="https://example.invalid",
                    ),
                )
            ),
            "conflicting-configuration-key",
        ),
    ],
)
def test_manifest_validation_rejects_incomplete_or_unsafe_metadata(
    manifest: ExtensionManifest,
    category: str,
) -> None:
    with pytest.raises(ExtensionError) as excinfo:
        validate_manifest(manifest)

    assert excinfo.value.stage == "manifest"
    assert excinfo.value.category == category


def test_manifest_rejects_incompatible_flow_version() -> None:
    with pytest.raises(ExtensionError) as excinfo:
        validate_manifest(_manifest(flow_compatibility=">=3.0.0,<4.0.0"), flow_version="2.2.0a1")

    assert excinfo.value.stage == "compatibility"
    assert excinfo.value.category == "incompatible-flow-version"


def test_manifest_allows_a_local_hook_name_in_distinct_namespaces() -> None:
    """Only duplicate hook names within one manifest are invalid."""

    alpha = _manifest(name="tests.alpha", namespace="alpha", hooks=(_hook("query"),))
    beta = _manifest(name="tests.beta", namespace="beta", hooks=(_hook("query"),))

    assert validate_manifest(alpha) is alpha
    assert validate_manifest(beta) is beta


def test_manifest_validation_rejects_every_incomplete_metadata_shape() -> None:
    valid = _manifest()
    hook = valid.hooks[0]
    invalid_cases: list[tuple[object, str]] = [
        (object(), "manifest-object-required"),
        (replace(valid, description=""), "missing-description"),
        (replace(valid, hooks=()), "missing-hooks"),
        (replace(valid, hooks=(object(),)), "invalid-hook-entry"),  # type: ignore[arg-type]
        (replace(valid, hooks=(replace(hook, name="not-valid"),)), "invalid-hook-name"),
        (
            replace(valid, hooks=(replace(hook, capability="not-valid"),)),
            "invalid-hook-capability",
        ),
        (
            replace(valid, hooks=(replace(hook, maturity="experimental"),)),  # type: ignore[arg-type]
            "invalid-hook-maturity",
        ),
        (replace(valid, hooks=(replace(hook, side_effects=()),)), "missing-hook-side-effects"),
        (
            replace(valid, hooks=(replace(hook, side_effects=(1,)),)),  # type: ignore[arg-type]
            "invalid-hook-side-effects",
        ),
        (
            replace(valid, hooks=(replace(hook, destructive="yes"),)),  # type: ignore[arg-type]
            "incomplete-hook-metadata",
        ),
        (
            replace(valid, hooks=(replace(hook, optional_dependency=""),)),
            "invalid-optional-dependency",
        ),
        (
            replace(valid, configuration_keys=(object(),)),  # type: ignore[arg-type]
            "invalid-configuration-entry",
        ),
        (
            replace(valid, configuration_keys=(ExtensionConfigKey("not-valid", "Setting"),)),
            "invalid-configuration-key",
        ),
        (
            replace(valid, configuration_keys=(ExtensionConfigKey("setting", ""),)),
            "missing-configuration-description",
        ),
        (
            replace(
                valid,
                configuration_keys=(
                    ExtensionConfigKey("setting", "Setting", required="yes"),  # type: ignore[arg-type]
                ),
            ),
            "invalid-configuration-key",
        ),
        (
            replace(
                valid,
                configuration_keys=(
                    ExtensionConfigKey("setting", "Setting", default=float("nan")),
                ),
            ),
            "invalid-configuration-default",
        ),
    ]

    for manifest, category in invalid_cases:
        with pytest.raises(ExtensionError) as excinfo:
            validate_manifest(manifest)  # type: ignore[arg-type]
        assert excinfo.value.category == category


def test_manifest_component_deserializers_reject_malformed_shapes() -> None:
    valid_payload = _manifest().to_dict()
    hook_payload = _hook().to_dict()

    invalid_calls = [
        lambda: ExtensionConfigKey.from_dict({}),
        lambda: ExtensionHook.from_dict({}),
        lambda: ExtensionHook.from_dict({**hook_payload, "side_effects": "none"}),
        lambda: ExtensionManifest.from_dict({}),
        lambda: ExtensionManifest.from_dict({**valid_payload, "hooks": "invalid"}),
        lambda: ExtensionManifest.from_dict({**valid_payload, "configuration_keys": "invalid"}),
        lambda: ExtensionManifest.from_dict({**valid_payload, "hooks": [42]}),
    ]

    for invalid_call in invalid_calls:
        with pytest.raises(ExtensionError):
            invalid_call()


def test_manifest_serialization_is_stable_sorted_and_public() -> None:
    manifest = _manifest(
        hooks=(_hook("zeta"), _hook("alpha")),
        configuration_keys=(
            ExtensionConfigKey("zeta", "Last setting", default=1),
            ExtensionConfigKey("alpha", "First setting", required=True),
            ExtensionConfigKey("token", "Secret setting", secret=True),
        ),
    )
    validate_manifest(manifest)

    first = manifest.to_json()
    assert first == manifest.to_json()
    assert first.endswith("\n")
    assert not first.endswith("\n\n")
    payload = json.loads(first)
    assert [item["name"] for item in payload["hooks"]] == ["alpha", "zeta"]
    assert [item["name"] for item in payload["configuration_keys"]] == [
        "alpha",
        "token",
        "zeta",
    ]
    assert "default" not in next(
        item for item in payload["configuration_keys"] if item["name"] == "token"
    )
    assert manifest.as_dict() == manifest.to_dict()
    assert ExtensionManifest.from_dict(payload).to_dict() == manifest.to_dict()


def test_argument_metadata_is_strict_ordered_versioned_and_legacy_compatible() -> None:
    path = ExtensionArgument(
        "path",
        0,
        "Project-relative input path.",
        True,
        False,
        ("filesystem-read-path",),
    )
    secret = ExtensionArgument(
        "payload",
        1,
        "Opaque sensitive payload.",
        False,
        True,
        ("opaque",),
    )
    manifest = _manifest(
        hooks=(_hook(side_effects=("filesystem-read",), arguments=(path, secret)),)
    )

    assert validate_manifest(manifest) is manifest
    payload = manifest.to_dict()
    assert payload["schema_version"] == MANIFEST_SCHEMA_VERSION
    assert payload["hooks"][0]["arguments"] == [path.to_dict(), secret.to_dict()]  # type: ignore[index]
    assert ExtensionManifest.from_dict(payload).to_dict() == payload

    legacy_payload = {**payload, "schema_version": LEGACY_MANIFEST_SCHEMA_VERSION}
    legacy_hooks = []
    for hook in payload["hooks"]:  # type: ignore[union-attr]
        legacy_hooks.append({key: value for key, value in hook.items() if key != "arguments"})
    legacy_payload["hooks"] = legacy_hooks
    legacy = ExtensionManifest.from_dict(legacy_payload)
    assert legacy.schema_version == LEGACY_MANIFEST_SCHEMA_VERSION
    assert legacy.hooks[0].arguments == ()
    assert legacy.to_dict() == legacy_payload


@pytest.mark.parametrize(
    ("argument", "category"),
    [
        (
            ExtensionArgument("_private", 0, "Description.", True, False, ("opaque",)),
            "invalid-argument-name",
        ),
        (
            ExtensionArgument("value", -1, "Description.", True, False, ("opaque",)),
            "invalid-argument-position",
        ),
        (
            ExtensionArgument("value", True, "Description.", True, False, ("opaque",)),
            "invalid-argument-position",
        ),
        (
            ExtensionArgument("value", 0, "", True, False, ("opaque",)),
            "invalid-argument-description",
        ),
        (ExtensionArgument("value", 0, "Description.", True, False, ()), "invalid-argument-roles"),
        (
            ExtensionArgument("value", 0, "Description.", True, False, ("opaque", "network-host")),
            "invalid-argument-roles",
        ),
    ],
)
def test_argument_metadata_rejects_bounded_invalid_categories(
    argument: ExtensionArgument,
    category: str,
) -> None:
    manifest = _manifest(hooks=(_hook(arguments=(argument,)),))
    with pytest.raises(ExtensionError) as excinfo:
        validate_manifest(manifest)
    assert excinfo.value.category == category


def test_argument_metadata_rejects_duplicates_order_flags_and_schema_mismatch() -> None:
    first = ExtensionArgument("first", 0, "First value.", True, False, ("opaque",))
    second = ExtensionArgument("second", 1, "Second value.", False, False, ("opaque",))
    invalid_hooks = (
        ((_hook(arguments=(first, replace(second, name="first"))),), "duplicate-argument-name"),
        ((_hook(arguments=(first, replace(second, position=0))),), "duplicate-argument-position"),
        ((_hook(arguments=(second, first)),), "nondeterministic-argument-order"),
        (
            (_hook(arguments=(replace(first, required="yes"),)),),  # type: ignore[arg-type]
            "invalid-argument-flags",
        ),
        (
            (_hook(arguments=(replace(first, description="x" * 241),)),),
            "invalid-argument-description",
        ),
    )
    for hooks, category in invalid_hooks:
        with pytest.raises(ExtensionError) as excinfo:
            validate_manifest(_manifest(hooks=hooks))
        assert excinfo.value.category == category

    legacy = _manifest(
        schema_version=LEGACY_MANIFEST_SCHEMA_VERSION,
        hooks=(_hook(arguments=(first,)),),
    )
    with pytest.raises(ExtensionError) as excinfo:
        validate_manifest(legacy)
    assert excinfo.value.category == "schema-incompatible-argument-metadata"


@pytest.mark.parametrize(
    ("roles", "side_effects", "destructive"),
    [
        (("filesystem-read-path",), ("none",), False),
        (("filesystem-write-path",), ("none",), False),
        (("filesystem-delete-path",), ("filesystem-delete",), False),
        (("filesystem-delete-path",), ("none",), True),
        (("network-host",), ("none",), False),
        (("shell-executable",), ("none",), False),
        (("filesystem-read-path", "network-host"), ("filesystem-read",), False),
    ],
)
def test_argument_roles_reject_hook_side_effect_mismatches(
    roles: tuple[str, ...],
    side_effects: tuple[str, ...],
    destructive: bool,
) -> None:
    argument = ExtensionArgument(
        "value",
        0,
        "Bounded public value.",
        True,
        True,
        roles,  # type: ignore[arg-type]
    )
    manifest = _manifest(
        hooks=(
            _hook(
                side_effects=side_effects,
                destructive=destructive,
                arguments=(argument,),
            ),
        )
    )

    with pytest.raises(ExtensionError) as excinfo:
        validate_manifest(manifest)

    assert excinfo.value.category == "argument-role-side-effect-mismatch"
    assert "Bounded public value" not in str(excinfo.value)
    with pytest.raises(ExtensionError) as serialized:
        ExtensionManifest.from_dict(manifest.to_dict())
    assert serialized.value.category == "argument-role-side-effect-mismatch"


@pytest.mark.parametrize(
    ("roles", "side_effects", "destructive"),
    [
        (("opaque",), ("none",), False),
        (("filesystem-read-path",), ("archive-read",), False),
        (("filesystem-read-path",), ("filesystem-read",), False),
        (("filesystem-write-path",), ("filesystem-write",), False),
        (("filesystem-delete-path",), ("filesystem-delete",), True),
        (("network-host",), ("network",), False),
        (("shell-executable",), ("process",), False),
        (
            ("filesystem-read-path", "filesystem-write-path", "network-host"),
            ("filesystem-read", "filesystem-write", "network"),
            False,
        ),
    ],
)
def test_argument_roles_accept_truthful_hook_side_effects(
    roles: tuple[str, ...],
    side_effects: tuple[str, ...],
    destructive: bool,
) -> None:
    argument = ExtensionArgument(
        "value",
        0,
        "Bounded public value.",
        True,
        False,
        roles,  # type: ignore[arg-type]
    )
    manifest = _manifest(
        hooks=(
            _hook(
                side_effects=side_effects,
                destructive=destructive,
                arguments=(argument,),
            ),
        )
    )

    assert validate_manifest(manifest) is manifest
    assert ExtensionManifest.from_dict(manifest.to_dict()) == manifest


def test_argument_deserializer_rejects_unknown_and_contradictory_fields() -> None:
    payload = {
        "description": "Value.",
        "name": "value",
        "position": 0,
        "required": True,
        "roles": ["opaque"],
        "sensitive": False,
    }
    with pytest.raises(ExtensionError, match="invalid-argument-metadata"):
        ExtensionArgument.from_dict({**payload, "unknown": True})
    with pytest.raises(ExtensionError, match="contradictory-argument-required-status"):
        ExtensionArgument.from_dict({**payload, "optional": False})


def test_staged_errors_do_not_retain_raw_invocation_markers() -> None:
    marker = "extension-secret-marker-69ea"
    try:
        raise RuntimeError(marker)
    except RuntimeError as error:
        redacted = ExtensionError(
            "invocation",
            "hook-failed",
            extension="tests.demo",
            namespace="demo",
            hook="echo",
            exception_type=type(error).__name__,
        )

    serialized = json.dumps(redacted.to_dict(), sort_keys=True) + str(redacted)
    assert marker not in serialized
    assert "RuntimeError" in serialized
    assert "stage=invocation" in serialized
