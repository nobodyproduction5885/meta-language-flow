"""Focused public serialization coverage for workflow and extension models."""

from __future__ import annotations

import json
import os
from dataclasses import replace
from pathlib import Path
from typing import Any, cast

import pytest

from flow.extensions import (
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
    is_flow_compatible,
    load_extension_lock,
    selection_from_environment,
    validate_lock,
    validate_manifest,
    write_extension_lock,
)
from flow.workflows import (
    ArgumentBinding,
    WorkflowAnalysis,
    WorkflowAnalysisContext,
    WorkflowArgument,
    WorkflowCall,
    WorkflowCycle,
    WorkflowDefinition,
    WorkflowDiagnostic,
    WorkflowGraphEdge,
    WorkflowParameter,
)


def _manifest(name: str, namespace: str, hook_name: str) -> ExtensionManifest:
    return ExtensionManifest(
        name=name,
        namespace=namespace,
        version="1.0.0",
        description="A deterministic public model fixture.",
        flow_compatibility=">=2.0.0,<3.0.0",
        hooks=(
            ExtensionHook(
                name=hook_name,
                description="Return fixture data without side effects.",
                capability="testing",
                maturity="preview",
                side_effects=("none",),
                destructive=False,
                executes_callable=False,
                optional_dependency="fixture-package",
                arguments=(
                    ExtensionArgument(
                        "value",
                        0,
                        "Public fixture value.",
                        True,
                        False,
                        ("opaque",),
                    ),
                ),
            ),
        ),
        configuration_keys=(
            ExtensionConfigKey("retries", "Retry count", default=2),
            ExtensionConfigKey("token", "Public key name only", secret=True),
        ),
    )


def test_workflow_public_models_serialize_and_resolve_selected_definition() -> None:
    parameter = WorkflowParameter("value", 0, 3)
    definition = WorkflowDefinition(
        name="render",
        parameters=(parameter,),
        line=3,
        indent=0,
        order=0,
        end_line=5,
        has_explicit_return=True,
        implicit_none=False,
    )
    argument = WorkflowArgument(name=None, position=0, source='"ready"')
    binding = ArgumentBinding(
        argument_position=0,
        argument_name=None,
        parameter="value",
        parameter_position=0,
        source='"ready"',
    )
    call = WorkflowCall(
        name="render",
        line=7,
        enclosing_workflow=None,
        binding="workflow",
        arguments=(argument,),
        argument_bindings=(binding,),
        selected_definition_line=3,
    )
    diagnostic = WorkflowDiagnostic(
        code="fixture-diagnostic",
        message="Fixture diagnostic.",
        line=7,
        source='result = render("ready")',
        suggestion="Use the fixture definition.",
    )
    analysis = WorkflowAnalysis(
        definitions=(definition,),
        calls=(call,),
        call_graph=(WorkflowGraphEdge("render", "render", 4),),
        cycles=(WorkflowCycle(("render", "render"), (3,), (4,)),),
        diagnostics=(diagnostic,),
        scopes={4: "render"},
    )

    assert definition.parameter_names == ("value",)
    assert analysis.valid is False
    assert replace(analysis, diagnostics=()).valid is True
    assert analysis.workflow_names == frozenset({"render"})
    assert analysis.definition_for_call(call) is definition
    assert analysis.definition_for_call(replace(call, selected_definition_line=None)) is None
    assert analysis.to_dict() == {
        "call_graph": [{"call_line": 4, "callee": "render", "caller": "render"}],
        "calls": [
            {
                "argument_bindings": [
                    {
                        "argument_name": None,
                        "argument_position": 0,
                        "parameter": "value",
                        "parameter_position": 0,
                        "source": '"ready"',
                    }
                ],
                "arguments": [{"name": None, "position": 0, "source": '"ready"'}],
                "binding": "workflow",
                "enclosing_workflow": None,
                "line": 7,
                "name": "render",
                "selected_definition_line": 3,
            }
        ],
        "cycles": [
            {
                "call_lines": [4],
                "definition_lines": [3],
                "path": ["render", "render"],
            }
        ],
        "definitions": [
            {
                "end_line": 5,
                "has_explicit_return": True,
                "implicit_none": False,
                "indent": 0,
                "line": 3,
                "name": "render",
                "order": 0,
                "parameters": [{"line": 3, "name": "value", "position": 0}],
            }
        ],
        "diagnostics": [
            {
                "code": "fixture-diagnostic",
                "line": 7,
                "message": "Fixture diagnostic.",
                "source": 'result = render("ready")',
                "suggestion": "Use the fixture definition.",
            }
        ],
    }


def test_workflow_context_derives_or_preserves_extension_names() -> None:
    operations: dict[str, object] = {
        "sqlite.query": object(),
        "report.render": object(),
    }

    derived = WorkflowAnalysisContext.with_extensions(operations)
    explicit = WorkflowAnalysisContext.with_extensions(
        operations,
        namespaces=frozenset({"chosen"}),
    )

    assert derived.extension_namespaces == frozenset({"report", "sqlite"})
    assert derived.extension_operations == operations
    assert explicit.extension_namespaces == frozenset({"chosen"})
    assert not hasattr(explicit, "direct_extension_hooks")


def test_extension_manifest_public_round_trip_and_structured_errors() -> None:
    manifest = _manifest("tests.models", "models", "render")
    payload = manifest.to_dict()

    assert payload["configuration_keys"] == [
        {
            "default": 2,
            "description": "Retry count",
            "name": "retries",
            "required": False,
            "secret": False,
        },
        {
            "description": "Public key name only",
            "name": "token",
            "required": False,
            "secret": True,
        },
    ]
    assert payload["hooks"] == [
        {
            "arguments": [
                {
                    "description": "Public fixture value.",
                    "name": "value",
                    "position": 0,
                    "required": True,
                    "roles": ["opaque"],
                    "sensitive": False,
                }
            ],
            "capability": "testing",
            "description": "Return fixture data without side effects.",
            "destructive": False,
            "executes_callable": False,
            "maturity": "preview",
            "name": "render",
            "optional_dependency": "fixture-package",
            "side_effects": ["none"],
        }
    ]
    assert manifest.as_dict() == payload
    assert json.loads(manifest.to_json()) == payload
    assert manifest.to_json().endswith("\n")
    assert ExtensionManifest.from_dict(payload).to_dict() == payload
    hook_payload = cast(dict[str, object], payload["hooks"][0])
    assert ExtensionHook.from_dict(hook_payload).to_dict() == payload["hooks"][0]
    assert (
        ExtensionConfigKey.from_dict(
            {"name": "retries", "description": "Retry count", "default": 2}
        ).to_dict()["default"]
        == 2
    )
    assert is_flow_compatible("2.2.0a1", manifest.flow_compatibility)
    assert not is_flow_compatible("3.0.0", manifest.flow_compatibility)

    with pytest.raises(ExtensionError, match="category=invalid-hook-metadata"):
        ExtensionHook.from_dict({"name": "render"})
    with pytest.raises(ExtensionError, match="category=invalid-configuration-key"):
        ExtensionConfigKey.from_dict({"name": "token"})
    with pytest.raises(ExtensionError, match="category=invalid-hooks"):
        ExtensionManifest.from_dict({**payload, "hooks": "not-a-list"})
    with pytest.raises(ValueError, match="supported lifecycle stage"):
        ExtensionError(cast(Any, "unsupported"), "fixture")


def test_extension_lock_models_round_trip_selection_and_environment(tmp_path: Path) -> None:
    alpha_source = ExtensionSource.parse(" alpha.models ")
    beta_source = ExtensionSource.parse("entrypoint=beta-models")
    alpha_manifest = _manifest("tests.alpha", "alpha", "alpha_render")
    beta_manifest = _manifest("tests.beta", "beta", "beta_render")
    lock = create_extension_lock(
        ((beta_source, beta_manifest), (alpha_source, alpha_manifest)),
        flow_version="2.2.0a1",
    )
    selection = ExtensionSelection.parse(
        ["zeta.models", "entrypoint=beta-models", "zeta.models"],
        include_environment=True,
        environ={"FLOW_EXTENSION_PATH": f"gamma.models{os.pathsep}alpha.models"},
    )

    assert alpha_source.to_dict() == {"kind": "module", "value": "alpha.models"}
    assert alpha_source.selector == "alpha.models"
    assert beta_source.selector == "entrypoint=beta-models"
    assert ExtensionSource.from_dict(beta_source.to_dict()) == beta_source
    assert selection.selectors() == (
        "entrypoint=beta-models",
        "alpha.models",
        "gamma.models",
        "zeta.models",
    )
    reordered = ExtensionSelection.from_sources(reversed(selection.sources))
    assert reordered.to_dict() == selection.to_dict()
    assert selection_from_environment(
        {"FLOW_EXTENSION_PATH": f"alpha.models{os.pathsep}beta.models"}
    ).selectors() == ("alpha.models", "beta.models")

    payload = lock.to_dict()
    assert [entry["manifest"]["name"] for entry in payload["extensions"]] == [
        "tests.alpha",
        "tests.beta",
    ]
    assert ExtensionLock.from_dict(payload).to_dict() == payload
    assert (
        LockedExtension.from_dict(cast(dict[str, object], payload["extensions"][0])).to_dict()
        == payload["extensions"][0]
    )

    lock_path = tmp_path / "flow.extensions.lock.json"
    assert write_extension_lock(lock, lock_path) == lock_path
    assert load_extension_lock(lock_path, flow_version="2.2.0a1").to_dict() == payload


def test_extension_source_and_lock_deserialization_errors_are_structured() -> None:
    with pytest.raises(ExtensionError, match="category=invalid-selector"):
        ExtensionSource.parse("entrypoint=fixture", allow_entry_point=False)
    with pytest.raises(ExtensionError, match="category=malformed-source"):
        ExtensionSource.from_dict({"kind": "module"})
    with pytest.raises(ExtensionError, match="category=malformed-entry"):
        LockedExtension.from_dict({"source": "invalid", "manifest": {}})
    with pytest.raises(ExtensionError, match="category=malformed-lock"):
        ExtensionLock.from_dict({"flow_version": "2.2.0a1", "extensions": []})


@pytest.mark.parametrize(
    ("manifest", "category"),
    [
        (
            replace(
                _manifest("tests.description", "description", "describe"),
                description=" ",
            ),
            "missing-description",
        ),
        (
            replace(
                _manifest("tests.version", "version", "versioned"),
                version="not-a-version",
            ),
            "invalid-version",
        ),
        (
            replace(_manifest("tests.empty", "empty", "empty_hook"), hooks=()),
            "missing-hooks",
        ),
        (
            replace(
                _manifest("tests.effects", "effects", "effect"),
                hooks=(
                    replace(
                        _manifest("tests.effects", "effects", "effect").hooks[0],
                        side_effects=("none", "network"),
                    ),
                ),
            ),
            "invalid-hook-side-effects",
        ),
        (
            replace(
                _manifest("tests.secret", "secret", "secret_hook"),
                configuration_keys=(
                    ExtensionConfigKey("token", "Secret token", secret=True, default="value"),
                ),
            ),
            "secret-default",
        ),
        (
            replace(
                _manifest("tests.required", "required", "required_hook"),
                configuration_keys=(
                    ExtensionConfigKey("count", "Required count", required=True, default=1),
                ),
            ),
            "conflicting-configuration-key",
        ),
        (
            replace(
                _manifest("tests.default", "default", "default_hook"),
                configuration_keys=(
                    ExtensionConfigKey("payload", "JSON payload", default=object()),
                ),
            ),
            "invalid-configuration-default",
        ),
    ],
)
def test_manifest_validation_rejects_invalid_public_metadata(
    manifest: ExtensionManifest,
    category: str,
) -> None:
    with pytest.raises(ExtensionError) as excinfo:
        validate_manifest(manifest)

    assert excinfo.value.category == category


def test_lock_validation_and_file_errors_are_structured(tmp_path: Path) -> None:
    source = ExtensionSource.parse("tests.models")
    manifest = _manifest("tests.models", "models", "render")
    entry = LockedExtension(source, manifest)
    lock = ExtensionLock(flow_version="2.2.0a1", extensions=(entry,))

    assert validate_lock(lock) is lock
    with pytest.raises(ExtensionError, match="category=invalid-lock-flow-version"):
        validate_lock(ExtensionLock(flow_version="invalid", extensions=()))
    with pytest.raises(ExtensionError, match="category=duplicate-source"):
        validate_lock(ExtensionLock(flow_version="2.2.0a1", extensions=(entry, entry)))
    with pytest.raises(ExtensionError, match="category=stale-lock"):
        validate_lock(lock, selection=ExtensionSelection.parse(["other.models"]))

    broken = tmp_path / "broken.json"
    broken.write_text("not-json", encoding="utf-8")
    with pytest.raises(ExtensionError, match="category=malformed-lock"):
        load_extension_lock(broken)

    file_target = tmp_path / "not-a-directory"
    file_target.write_text("block writes below this path", encoding="utf-8")
    with pytest.raises(ExtensionError, match="category=lock-write-failed"):
        write_extension_lock(lock, file_target / "lock.json")


def test_manifest_validation_covers_public_metadata_boundaries() -> None:
    base = _manifest("tests.boundaries", "boundaries", "render")
    invalid_manifests = (
        (replace(base, schema_version="3.0"), "unsupported-schema"),
        (
            replace(base, flow_compatibility="compatible-with-everything"),
            "invalid-flow-compatibility",
        ),
        (
            replace(base, hooks=(replace(base.hooks[0], description=" "),)),
            "missing-hook-description",
        ),
        (
            replace(base, hooks=(replace(base.hooks[0], side_effects=cast(Any, ["none"])),)),
            "missing-hook-side-effects",
        ),
        (
            replace(base, hooks=(replace(base.hooks[0], side_effects=("unsupported",)),)),
            "invalid-hook-side-effects",
        ),
        (
            replace(base, hooks=(replace(base.hooks[0], maturity=cast(Any, "unsupported")),)),
            "invalid-hook-maturity",
        ),
        (
            replace(base, hooks=(replace(base.hooks[0], optional_dependency=" "),)),
            "invalid-optional-dependency",
        ),
        (
            replace(
                base,
                configuration_keys=(ExtensionConfigKey("bad-key", "Bad key name"),),
            ),
            "invalid-configuration-key",
        ),
        (
            replace(
                base,
                configuration_keys=(
                    ExtensionConfigKey("name", "First key"),
                    ExtensionConfigKey("name", "Second key"),
                ),
            ),
            "duplicate-configuration-key",
        ),
        (
            replace(
                base,
                configuration_keys=(ExtensionConfigKey("name", " "),),
            ),
            "missing-configuration-description",
        ),
    )

    for manifest, category in invalid_manifests:
        with pytest.raises(ExtensionError) as excinfo:
            validate_manifest(manifest)

        assert excinfo.value.category == category

    with pytest.raises(ExtensionError, match="category=incompatible-flow-version"):
        validate_manifest(base, flow_version="3.0.0")


@pytest.mark.parametrize(
    ("flow_version", "compatibility", "expected"),
    [
        ("1.0.0", ">=2.0.0", False),
        ("2.0.0", ">2.0.0", False),
        ("3.0.0", "<=2.0.0", False),
        ("2.0.0", "<2.0.0", False),
        ("2.0.1", "==2.0.0", False),
        ("2.0.0", ">=2.0.0,<=2.0.0", True),
        ("not-a-version", ">=2.0.0", False),
        ("2.0.0", "not-a-range", False),
    ],
)
def test_extension_compatibility_and_safe_error_serialization(
    flow_version: str,
    compatibility: str,
    expected: bool,
) -> None:
    error = ExtensionError(
        "invocation",
        "fixture-failed",
        extension="tests.models",
        namespace="models",
        hook="render",
        exception_type="RuntimeError",
    )

    assert is_flow_compatible(flow_version, compatibility) is expected
    assert error.to_dict() == {
        "category": "fixture-failed",
        "exception_type": "RuntimeError",
        "extension": "tests.models",
        "hook": "render",
        "namespace": "models",
        "stage": "invocation",
    }
