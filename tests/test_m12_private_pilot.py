from __future__ import annotations

import inspect
import json
import re
import shlex
from pathlib import Path

import pytest
from scripts.smoke_m12_private_pilot import (
    CLEAN_ROOM_STAGES,
    LEGACY_JSON_INPUT,
    LEGACY_YAML_INPUT,
    PILOTS,
    HarnessFailure,
    _clean_room_lifecycle,
    _clean_room_result,
    _compose_evidence,
    _pip,
    _portfolio_evidence,
    _portfolio_result,
    _serialize_evidence,
)

ROOT = Path(__file__).resolve().parents[1]


def _passing_stages() -> dict[str, bool]:
    return {stage: True for stage in CLEAN_ROOM_STAGES}


def _formats_dependency() -> dict[str, object]:
    return {
        "filename": "pyyaml-6.0.3-cp312-cp312-win_amd64.whl",
        "sha256": "c" * 64,
        "size": 154_021,
        "version": "6.0.3",
    }


def _documented_example(*, label: str, language: str) -> str:
    guide = (ROOT / "CONFIGURATION.md").read_text(encoding="utf-8")
    section = guide.split(f"Minimal {label}", maxsplit=1)[1]
    return section.split(f"```{language}\n", maxsplit=1)[1].split("```", maxsplit=1)[0]


def _installed_quick_start_blocks() -> dict[tuple[str, str], tuple[str, ...]]:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    section = readme.split("## Installed private-candidate quick start", maxsplit=1)[1]
    section = section.split("## Source development quick start", maxsplit=1)[0]
    pattern = re.compile(
        r"^(Windows|POSIX) ([a-z ]+):\n\n```(?:powershell|bash)\n(.*?)```$",
        flags=re.MULTILINE | re.DOTALL,
    )
    blocks: dict[tuple[str, str], tuple[str, ...]] = {}
    for platform, label, body in pattern.findall(section):
        commands = tuple(line for line in body.splitlines() if line)
        assert (platform, label) not in blocks
        blocks[(platform, label)] = commands
    return blocks


def _tokens(command: str) -> list[str]:
    return shlex.split(command, posix=True)


def _corpus_evidence() -> dict[str, object]:
    return {
        "corpus": {
            "declared_surfaces": {
                profile: [] for pilot in PILOTS for profile in pilot["profiles"]
            }
        }
    }


def test_m12_portfolio_has_three_truthful_distinct_pilots() -> None:
    assert [pilot["id"] for pilot in PILOTS] == [
        "direct-structured-data",
        "governed-project",
        "explicit-data-extension",
    ]
    assert {pilot["provenance"] for pilot in PILOTS} == {
        "repository-derived-substitute"
    }
    assert {pilot["privacy"] for pilot in PILOTS} == {"synthetic-generated"}


def test_m12_portfolio_requires_every_declared_profile() -> None:
    evidence = _portfolio_evidence(_corpus_evidence())

    assert len(evidence) == 3
    assert all(pilot["status"] == "passed" for pilot in evidence)


def test_clean_room_stage_vocabulary_is_exact_and_complete() -> None:
    assert CLEAN_ROOM_STAGES == (
        "wheel_install",
        "formats_dependency_install",
        "pip_check",
        "help",
        "version",
        "direct_check",
        "direct_format",
        "direct_inspect",
        "direct_plan",
        "direct_dry_run",
        "direct_run",
        "project_init",
        "project_validate",
        "project_status",
        "profile_selection",
        "project_lock",
        "policy_denial",
        "policy_remediation",
        "extension_selection",
        "extension_lock",
        "extension_static_no_import",
        "extension_execution",
        "bundle_build",
        "bundle_verify",
        "receipt_verify",
        "receipt_compare",
        "migration_json",
        "migration_yaml",
        "migration_replacement_refusal",
        "uninstall_import_absence",
        "clean_reinstall",
        "no_source_fallback",
        "cleanup",
    )
    result = _clean_room_result(_passing_stages(), _formats_dependency())
    assert result == {
        "formats_dependency": _formats_dependency(),
        "result": "passed",
        "stage_count": len(CLEAN_ROOM_STAGES),
        "stages": _passing_stages(),
    }


def test_missing_clean_room_stage_prevents_pass() -> None:
    stages = _passing_stages()
    stages.pop("project_status")

    with pytest.raises(HarnessFailure, match="stage-vocabulary-mismatch"):
        _clean_room_result(stages, _formats_dependency())


def test_false_clean_room_stage_prevents_pass() -> None:
    stages = _passing_stages()
    stages["policy_remediation"] = False

    with pytest.raises(HarnessFailure, match="stage-not-passed"):
        _clean_room_result(stages, _formats_dependency())


def test_formats_dependency_stage_is_independent_from_flow_wheel_install() -> None:
    stages = _passing_stages()
    stages["wheel_install"] = True
    stages["formats_dependency_install"] = False

    with pytest.raises(HarnessFailure, match="stage-not-passed"):
        _clean_room_result(stages, _formats_dependency())

    source = inspect.getsource(_clean_room_lifecycle)
    assert source.index('stages["wheel_install"] = True') < source.index(
        'stages["formats_dependency_install"] = True'
    )


def test_missing_or_unbounded_formats_dependency_evidence_prevents_pass() -> None:
    with pytest.raises(HarnessFailure, match="bounded-evidence-required"):
        _clean_room_result(_passing_stages())

    private_evidence = {**_formats_dependency(), "filename": "C:\\private\\pyyaml.whl"}
    with pytest.raises(HarnessFailure, match="public-filename-required"):
        _clean_room_result(_passing_stages(), private_evidence)


def test_unknown_clean_room_stage_is_rejected() -> None:
    stages = _passing_stages()
    stages["corpus_substitute"] = True

    with pytest.raises(HarnessFailure, match="stage-vocabulary-mismatch"):
        _clean_room_result(stages, _formats_dependency())


def test_pilot_portfolio_cannot_satisfy_clean_room_stage() -> None:
    portfolio = _portfolio_result(_corpus_evidence())

    with pytest.raises(HarnessFailure, match="stage-vocabulary-mismatch"):
        _clean_room_result(portfolio, _formats_dependency())


def test_pilot_portfolio_remains_separate_from_clean_room_evidence() -> None:
    clean_room = _clean_room_result(_passing_stages(), _formats_dependency())
    portfolio = _portfolio_result(_corpus_evidence())
    evidence = _compose_evidence(
        clean_room=clean_room,
        pilot_portfolio=portfolio,
        wheel={"filename": "candidate.whl", "sha256": "a" * 64, "size": 1},
    )

    assert evidence["clean_room"] == clean_room
    assert evidence["pilot_portfolio"] == portfolio
    assert "pilots" not in evidence
    assert set(clean_room["stages"]) == set(CLEAN_ROOM_STAGES)


def test_public_readme_formats_commands_use_explicit_clean_room_interpreters() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    blocks = _installed_quick_start_blocks()

    assert set(blocks) == {
        (platform, label)
        for platform in ("Windows", "POSIX")
        for label in (
            "base install",
            "online formats install",
            "offline formats install",
            "first workflow commands",
            "uninstall verification",
        )
    }
    for platform, interpreter in (
        ("Windows", ".flow-venv/Scripts/python"),
        ("POSIX", ".flow-venv/bin/python"),
    ):
        for label in ("online formats install", "offline formats install"):
            for command in blocks[(platform, label)]:
                assert _tokens(command)[:3] == [interpreter, "-m", "pip"]
                assert not command.startswith("python -m pip")

    assert "base Flow wheel has no mandatory runtime dependencies" in readme
    assert "JSON migration does not require PyYAML" in readme
    assert "CONFIGURATION.md#legacy-configuration-migration" in readme


def test_public_readme_journeys_keep_one_declared_environment() -> None:
    blocks = _installed_quick_start_blocks()

    for platform, interpreter, launcher in (
        ("Windows", ".flow-venv/Scripts/python", ".flow-venv/Scripts/flow"),
        ("POSIX", ".flow-venv/bin/python", ".flow-venv/bin/flow"),
    ):
        base = blocks[(platform, "base install")]
        assert _tokens(base[0]) == ["python", "-m", "venv", ".flow-venv"]
        assert _tokens(base[1])[:3] == [interpreter, "-m", "pip"]
        assert all(_tokens(command)[0] == launcher for command in base[2:])
        assert all(
            _tokens(command)[0] == launcher
            for command in blocks[(platform, "first workflow commands")]
        )
        assert all(
            _tokens(command)[0] == interpreter
            for command in blocks[(platform, "uninstall verification")]
        )


def test_public_readme_formats_targets_and_offline_flags_are_exact() -> None:
    blocks = _installed_quick_start_blocks()

    for platform in ("Windows", "POSIX"):
        online = blocks[(platform, "online formats install")]
        assert len(online) == 1
        assert online[0].endswith('install "<path-to-flow-wheel>[formats]"')
        assert _tokens(online[0])[-1] == "<path-to-flow-wheel>[formats]"

        offline = blocks[(platform, "offline formats install")]
        assert [tokens[-1] for tokens in map(_tokens, offline[:2])] == [
            "<path-to-flow-wheel>",
            "<path-to-pyyaml-wheel>",
        ]
        for command in offline[:2]:
            tokens = _tokens(command)
            assert tokens[3:6] == ["install", "--no-index", "--no-deps"]
        assert _tokens(offline[2])[-1] == "check"


def test_clean_room_formats_install_uses_isolated_product_interpreter() -> None:
    pip_source = inspect.getsource(_pip)
    lifecycle_source = inspect.getsource(_clean_room_lifecycle)

    assert '[str(product.python), "-m", "pip", *arguments]' in pip_source
    assert "pip_environment.pop(\"PYTHONPATH\", None)" in pip_source
    assert '_pip(\n            product,\n            "install-pyyaml-wheel"' in lifecycle_source
    assert lifecycle_source.index('stages["wheel_install"] = True') < (
        lifecycle_source.index('stages["formats_dependency_install"] = True')
    )


def test_public_migration_examples_exactly_match_clean_room_constants() -> None:
    assert _documented_example(label="JSON", language="json") == LEGACY_JSON_INPUT
    assert _documented_example(label="YAML", language="yaml") == LEGACY_YAML_INPUT


def test_public_migration_guide_keeps_inputs_and_write_boundary_bounded() -> None:
    guide = (ROOT / "CONFIGURATION.md").read_text(encoding="utf-8")

    assert json.loads(LEGACY_JSON_INPUT) == {
        "entry": "flows/main.flow",
        "name": "legacy-json",
    }
    assert LEGACY_YAML_INPUT == "name: legacy-yaml\nentry: flows/main.flow\n"
    assert "examples of migration input" in guide
    assert "canonical Project Manifest schema" in guide
    assert "`flows/main.flow` must already exist relative" in guide
    assert "`--replace` is deliberately supplied" in guide
    assert "reference-only guidance" in guide


def test_dgf_034_direct_workflow_path_remains_represented() -> None:
    assert {
        "wheel_install",
        "direct_check",
        "direct_format",
        "direct_inspect",
        "direct_plan",
        "direct_dry_run",
        "direct_run",
    } <= set(CLEAN_ROOM_STAGES)
    source = inspect.getsource(_clean_room_lifecycle)
    assert 'source = product.workspace / "first.flow"' in source
    assert 'normalize("draft")' in source


def test_cleanup_evidence_is_required() -> None:
    stages = _passing_stages()
    stages.pop("cleanup")

    with pytest.raises(HarnessFailure, match="stage-vocabulary-mismatch"):
        _clean_room_result(stages, _formats_dependency())


def test_pilot_pass_cannot_substitute_for_json_or_yaml_migration() -> None:
    stages = _passing_stages()
    stages["migration_json"] = False
    stages["migration_yaml"] = False

    with pytest.raises(HarnessFailure, match="stage-not-passed"):
        _compose_evidence(
            clean_room={
                "formats_dependency": _formats_dependency(),
                "result": "passed",
                "stage_count": len(stages),
                "stages": stages,
            },
            pilot_portfolio=_portfolio_result(_corpus_evidence()),
            wheel={"filename": "candidate.whl", "sha256": "a" * 64, "size": 1},
        )


def test_evidence_serialization_is_deterministic_and_privacy_safe() -> None:
    evidence = _compose_evidence(
        clean_room=_clean_room_result(_passing_stages(), _formats_dependency()),
        pilot_portfolio=_portfolio_result(_corpus_evidence()),
        wheel={"filename": "candidate.whl", "sha256": "b" * 64, "size": 2},
    )

    first = _serialize_evidence(evidence)
    second = _serialize_evidence(evidence)

    assert first == second
    assert "C:\\private\\clean-room" not in first
    assert "secret-marker" not in first
    assert "first.flow" not in first
    assert "C:\\private" not in first
    assert first.count("pyyaml-6.0.3-cp312-cp312-win_amd64.whl") == 1


def test_clean_room_function_has_no_corpus_input_or_fixture_dependency() -> None:
    assert tuple(inspect.signature(_clean_room_lifecycle).parameters) == (
        "wheel_path",
        "pyyaml_wheel_path",
        "expected_version",
    )
    source = inspect.getsource(_clean_room_lifecycle)
    assert "DEFAULT_CORPUS" not in source
    assert "_validate_corpus" not in source
    assert "dogfood/m11" not in source
