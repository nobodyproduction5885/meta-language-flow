from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any, cast

import pytest

import flow.extensions.lock as lock_module
from flow.atomic import AtomicWriteError
from flow.extensions import (
    DEFAULT_LOCK_FILENAME,
    LEGACY_LOCK_SCHEMA_VERSION,
    LEGACY_MANIFEST_SCHEMA_VERSION,
    LOCK_SCHEMA_VERSION,
    MANIFEST_SCHEMA_VERSION,
    ExtensionArgument,
    ExtensionConfigKey,
    ExtensionError,
    ExtensionHook,
    ExtensionLock,
    ExtensionManifest,
    ExtensionSelection,
    ExtensionSource,
    LockedExtension,
    create_extension_lock,
    load_extension_lock,
    validate_lock,
    validate_manifest,
    write_extension_lock,
)


def _manifest(
    name: str,
    namespace: str,
    hook_name: str = "call",
    *,
    flow_compatibility: str = ">=2.0.0,<3.0.0",
) -> ExtensionManifest:
    return ExtensionManifest(
        name=name,
        namespace=namespace,
        version="1.0.0",
        description="A public lock fixture.",
        flow_compatibility=flow_compatibility,
        hooks=(
            ExtensionHook(
                name=hook_name,
                description="Perform the fixture call.",
                capability="testing",
                maturity="preview",
                side_effects=("none",),
                destructive=False,
                executes_callable=False,
            ),
        ),
        configuration_keys=(ExtensionConfigKey("token", "Credential value", secret=True),),
    )


def test_lock_is_sorted_public_and_has_exactly_one_trailing_newline(tmp_path: Path) -> None:
    beta_source = ExtensionSource.parse("beta.extension")
    alpha_source = ExtensionSource.parse("alpha.extension")
    lock = create_extension_lock(
        [
            (beta_source, _manifest("tests.beta", "beta", "query")),
            (alpha_source, _manifest("tests.alpha", "alpha", "query")),
        ],
        flow_version="2.2.0a1",
    )
    path = tmp_path / DEFAULT_LOCK_FILENAME

    write_extension_lock(lock, path, flow_version="2.2.0a1")
    first = path.read_text(encoding="utf-8")
    write_extension_lock(lock, path, flow_version="2.2.0a1")

    assert first == path.read_text(encoding="utf-8")
    assert first.endswith("\n")
    assert not first.endswith("\n\n")
    payload = json.loads(first)
    assert [entry["manifest"]["name"] for entry in payload["extensions"]] == [
        "tests.alpha",
        "tests.beta",
    ]
    assert payload["extensions"][0]["source"] == {"kind": "module", "value": "alpha.extension"}
    selection = ExtensionSelection.parse(["alpha.extension", "beta.extension"])
    loaded = load_extension_lock(path, flow_version="2.2.0a1", selection=selection)
    assert loaded.to_dict() == lock.to_dict()
    assert ExtensionLock.from_dict(payload).to_dict() == lock.to_dict()
    with pytest.raises(ExtensionError, match="stale-lock"):
        load_extension_lock(
            path,
            flow_version="2.2.0a1",
            selection=ExtensionSelection.parse(["alpha.extension"]),
        )
    serialized = json.dumps(payload, sort_keys=True)
    assert "never-persist-this-secret" not in serialized
    assert "default" not in serialized


def test_lock_allows_a_namespace_to_match_another_local_hook() -> None:
    """Fully qualified names remain distinct when a local hook is ``query``."""

    lock = create_extension_lock(
        [
            (
                ExtensionSource.parse("tests.namespace_query"),
                _manifest("tests.namespace_query", "query", "call"),
            ),
            (
                ExtensionSource.parse("tests.local_query"),
                _manifest("tests.local_query", "other", "query"),
            ),
        ],
        flow_version="2.2.0a1",
    )

    assert validate_lock(lock) is lock
    assert ExtensionLock.from_dict(json.loads(lock.to_json())).to_dict() == lock.to_dict()


def test_lock_load_is_data_only_and_rejects_stale_or_incompatible_selection(
    tmp_path: Path,
) -> None:
    source = ExtensionSource.parse("tests.extension")
    lock = create_extension_lock(
        [(source, _manifest("tests.extension", "extension"))],
        flow_version="2.2.0a1",
    )
    path = tmp_path / DEFAULT_LOCK_FILENAME
    write_extension_lock(lock, path)

    loaded = load_extension_lock(
        path,
        flow_version="2.2.0a1",
        selection=ExtensionSelection.parse(["tests.extension"]),
    )
    assert loaded.to_dict() == lock.to_dict()

    with pytest.raises(ExtensionError) as stale:
        load_extension_lock(
            path,
            selection=ExtensionSelection.parse(["other.extension"]),
        )
    assert stale.value.stage == "lock"
    assert stale.value.category == "stale-lock"

    with pytest.raises(ExtensionError) as incompatible:
        load_extension_lock(path, flow_version="3.0.0")
    assert incompatible.value.stage == "lock"
    assert incompatible.value.category == "stale-lock-flow-version"


def test_lock_rejects_malformed_data_without_echoing_contents(tmp_path: Path) -> None:
    marker = "lock-secret-marker-2e77"
    path = tmp_path / DEFAULT_LOCK_FILENAME
    path.write_text('{"broken": "' + marker + '"}', encoding="utf-8")

    with pytest.raises(ExtensionError) as excinfo:
        load_extension_lock(path)

    assert excinfo.value.stage == "lock"
    assert excinfo.value.category == "malformed-lock"
    assert marker not in str(excinfo.value)
    assert marker not in json.dumps(excinfo.value.to_dict(), sort_keys=True)


@pytest.mark.parametrize(
    ("field", "category"),
    [
        ("name", "invalid-extension-name"),
        ("namespace", "invalid-namespace"),
        ("hook", "invalid-hook-name"),
    ],
)
def test_manifest_rejects_invalid_identifiers_without_echoing_values(
    field: str,
    category: str,
) -> None:
    marker = "raw-secret-marker-771"
    manifest = _manifest("tests.extension", "extension")
    if field == "name":
        manifest = replace(manifest, name=marker)
    elif field == "namespace":
        manifest = replace(manifest, namespace=marker)
    else:
        hook = replace(manifest.hooks[0], name=marker)
        manifest = replace(manifest, hooks=(hook,))

    with pytest.raises(ExtensionError) as excinfo:
        validate_manifest(manifest)

    assert excinfo.value.category == category
    assert marker not in str(excinfo.value)
    assert marker not in json.dumps(excinfo.value.to_dict(), sort_keys=True)


def test_lock_rejects_missing_file_with_a_stable_diagnostic(tmp_path: Path) -> None:
    with pytest.raises(ExtensionError) as excinfo:
        load_extension_lock(tmp_path / "missing.json")

    assert excinfo.value.stage == "lock"
    assert excinfo.value.category == "missing-lock"


@pytest.mark.parametrize(
    "source",
    [
        ExtensionSource("module", "not-a-module"),
        ExtensionSource("entry_point", "not an entry point"),
        ExtensionSource(cast(Any, "unsupported"), "valid_source"),
    ],
)
def test_lock_rejects_programmatically_constructed_invalid_sources(
    source: ExtensionSource,
) -> None:
    lock = ExtensionLock(
        flow_version="2.2.0a1",
        extensions=(
            LockedExtension(
                source=source,
                manifest=_manifest("tests.extension", "extension"),
            ),
        ),
    )

    with pytest.raises(ExtensionError) as excinfo:
        validate_lock(lock)

    assert excinfo.value.stage == "lock"
    assert excinfo.value.category == "malformed-source"


def test_lock_validates_manifest_against_its_own_flow_version() -> None:
    lock = ExtensionLock(
        flow_version="2.2.0a1",
        extensions=(
            LockedExtension(
                source=ExtensionSource.parse("tests.extension"),
                manifest=_manifest(
                    "tests.extension",
                    "extension",
                    flow_compatibility=">=3.0.0,<4.0.0",
                ),
            ),
        ),
    )

    with pytest.raises(ExtensionError) as excinfo:
        validate_lock(lock)

    assert excinfo.value.stage == "compatibility"
    assert excinfo.value.category == "incompatible-flow-version"


def test_legacy_manifest_and_lock_round_trip_without_argument_reinterpretation(
    tmp_path: Path,
) -> None:
    current = create_extension_lock(
        [
            (
                ExtensionSource.parse("tests.extension"),
                _manifest("tests.extension", "extension"),
            )
        ],
        flow_version="2.2.0b3",
    ).to_dict()
    current["schema_version"] = LEGACY_LOCK_SCHEMA_VERSION
    for entry in current["extensions"]:  # type: ignore[union-attr]
        manifest = entry["manifest"]
        manifest["schema_version"] = LEGACY_MANIFEST_SCHEMA_VERSION
        manifest["hooks"] = [
            {key: value for key, value in hook.items() if key != "arguments"}
            for hook in manifest["hooks"]
        ]

    legacy = ExtensionLock.from_dict(current)
    assert legacy.schema_version == LEGACY_LOCK_SCHEMA_VERSION
    assert legacy.extensions[0].manifest.schema_version == LEGACY_MANIFEST_SCHEMA_VERSION
    assert legacy.extensions[0].manifest.hooks[0].arguments == ()
    assert legacy.to_dict() == current

    path = tmp_path / "legacy.extensions.lock.json"
    path.write_text(legacy.to_json(), encoding="utf-8")
    assert load_extension_lock(path, flow_version="2.2.0b3").to_dict() == current
    with pytest.raises(ExtensionError, match="stale-lock-flow-version"):
        load_extension_lock(path, flow_version="2.2.0b4")

    mixed = replace(legacy, schema_version=LOCK_SCHEMA_VERSION)
    with pytest.raises(ExtensionError, match="schema-incompatible-manifest"):
        validate_lock(mixed)
    assert MANIFEST_SCHEMA_VERSION == LOCK_SCHEMA_VERSION == "2.0"


def test_extension_lock_atomic_failure_preserves_existing_bytes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "flow.extensions.lock.json"
    path.write_bytes(b"prior-lock-bytes\n")
    lock = create_extension_lock(
        [
            (
                ExtensionSource.parse("tests.extension"),
                _manifest("tests.extension", "extension"),
            )
        ],
        flow_version="2.2.0b3",
    )

    def fail_write(*_args: object, **_kwargs: object) -> Path:
        raise AtomicWriteError("replace")

    monkeypatch.setattr(lock_module, "atomic_write_bytes", fail_write)
    with pytest.raises(ExtensionError, match="lock-write-failed"):
        write_extension_lock(lock, path)
    assert path.read_bytes() == b"prior-lock-bytes\n"


def test_lock_rejects_argument_role_effect_mismatch_before_replacement(
    tmp_path: Path,
) -> None:
    path = tmp_path / "flow.extensions.lock.json"
    prior = b"prior-lock-bytes\n"
    path.write_bytes(prior)
    base = _manifest("tests.incoherent", "incoherent")
    argument = ExtensionArgument(
        "host",
        0,
        "Remote host.",
        True,
        True,
        ("network-host",),
    )
    manifest = replace(
        base,
        hooks=(replace(base.hooks[0], side_effects=("none",), arguments=(argument,)),),
    )
    lock = ExtensionLock(
        flow_version="2.2.0rc1",
        extensions=(
            LockedExtension(
                source=ExtensionSource.parse("tests.incoherent"),
                manifest=manifest,
            ),
        ),
    )

    for action in (
        lambda: validate_lock(lock),
        lambda: ExtensionLock.from_dict(lock.to_dict()),
        lambda: write_extension_lock(lock, path),
    ):
        with pytest.raises(ExtensionError) as excinfo:
            action()
        assert excinfo.value.category == "argument-role-side-effect-mismatch"
        assert "Remote host" not in str(excinfo.value)

    assert path.read_bytes() == prior
