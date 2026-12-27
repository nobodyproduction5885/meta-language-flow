from __future__ import annotations

import csv
import json
import re
import tomllib
from pathlib import Path

from flow import __version__
from flow.authoring import report_source
from flow.extensions.lock import ExtensionSelection, load_extension_lock
from flow.formatter import format_source
from flow.project_lifecycle import check_selected_project_lock
from flow.project_manifest import resolve_project_selection

ROOT = Path(__file__).resolve().parents[1]
DOGFOOD = ROOT / "dogfood"
ASSET_MANIFEST = DOGFOOD / "asset-manifest.json"
SCENARIO_IDS = {f"DF-{number:03d}" for number in range(1, 9)}
FULL_SCENARIO_IDS = {f"DF-{number:03d}" for number in range(1, 11)}
FINDING_IDS = {f"DGF-{number:03d}" for number in range(1, 7)}
MATURITY_CAPABILITIES = {
    "archives",
    "authoring-diagnostics",
    "canonical-projects",
    "execution-policy",
    "execution-receipts",
    "extension-sdk",
    "formatter",
    "http",
    "language-server",
    "language-service",
    "project-bundles",
    "project-locks",
    "project-migration",
    "sqlite-extension",
    "vscode-integration",
}

ASSET_FILES = {
    "asset-manifest.json",
    "expected/authoring/authoring.formatted.flow",
    "expected/destructive/after-tree.csv",
    "expected/destructive/before-tree.csv",
    "expected/destructive/cleanup.csv",
    "expected/http/http-error.csv",
    "expected/http/http-get.csv",
    "expected/http/http-malformed.csv",
    "expected/http/http-post.csv",
    "expected/inventory/inventory.csv",
    "expected/lifecycle/audit.csv",
    "expected/lifecycle/main.csv",
    "expected/orchestration/01-shell.csv",
    "expected/orchestration/02-compose.csv",
    "expected/orchestration/orchestration.csv",
    "expected/sqlite/committed.csv",
    "expected/transform/selected.csv",
    "fixtures/destructive/workspace/inbox/keep.txt",
    "fixtures/destructive/workspace/inbox/obsolete.txt",
    "fixtures/http/exchanges.json",
    "fixtures/inventory/inputs/alpha.flow",
    "fixtures/inventory/inputs/beta.flow",
    "fixtures/inventory/inputs/notes.txt",
    "fixtures/orchestration/inputs/seed.txt",
    "fixtures/transform/inputs/inventory.csv",
    "fixtures/transform/inputs/metadata.json",
    "projects/authoring.flow",
    "projects/destructive.flow",
    "projects/http.flow",
    "projects/inventory.flow",
    "projects/lifecycle/audit-workspace/outputs/.gitkeep",
    "projects/lifecycle/flow.policy.toml",
    "projects/lifecycle/flow.project.lock.json",
    "projects/lifecycle/flow.toml",
    "projects/lifecycle/flows/audit.flow",
    "projects/lifecycle/flows/main.flow",
    "projects/lifecycle/workspace/outputs/.gitkeep",
    "projects/orchestration.flow",
    "projects/sqlite/flow.extensions.lock.json",
    "projects/sqlite/flow.policy.toml",
    "projects/sqlite/flow.project.lock.json",
    "projects/sqlite/flow.toml",
    "projects/sqlite/flows/cleanup.flow",
    "projects/sqlite/flows/commit.flow",
    "projects/sqlite/flows/report.flow",
    "projects/sqlite/flows/rollback.flow",
    "projects/sqlite/flows/setup.flow",
    "projects/sqlite/workspace/outputs/.gitkeep",
    "projects/transform.flow",
}


def _manifest() -> dict[str, object]:
    return json.loads(ASSET_MANIFEST.read_text(encoding="utf-8"))


def _repo_path(identity: str) -> Path:
    path = (ROOT / identity).resolve()
    path.relative_to(ROOT.resolve())
    return path


def _csv_rows(identity: str) -> list[dict[str, str]]:
    with _repo_path(identity).open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream))


def test_dogfood_manifest_covers_df001_through_df008_with_real_assets() -> None:
    manifest = _manifest()

    assert manifest["schema_version"] == "1.0"
    scenarios = manifest["scenarios"]
    assert isinstance(scenarios, dict)
    assert set(scenarios) == SCENARIO_IDS

    for scenario_id, raw in scenarios.items():
        assert isinstance(raw, dict)
        assert raw["kind"] in {
            "authoring",
            "direct",
            "direct-destructive",
            "direct-fake-http",
            "project",
        }
        assert isinstance(raw["run_args"], list)
        assert all(isinstance(value, str) and value for value in raw["run_args"])
        source_key = "project" if raw["kind"] == "project" else "workflow"
        assert _repo_path(raw[source_key]).exists()
        assert _repo_path(raw["expected"]).is_dir()
        if "fixtures" in raw:
            assert _repo_path(raw["fixtures"]).is_dir()
        outputs = raw["outputs"]
        assert isinstance(outputs, dict)
        for runtime_path, expected_path in outputs.items():
            assert not Path(runtime_path).is_absolute()
            assert _repo_path(expected_path).is_file()
            assert expected_path.startswith(f"dogfood/expected/{raw['expected'].split('/')[-1]}/")
        assert scenario_id in SCENARIO_IDS


def test_dogfood_asset_membership_is_intentional_and_complete() -> None:
    actual = {
        path.relative_to(DOGFOOD).as_posix()
        for root_name in ("projects", "fixtures", "expected")
        for path in (DOGFOOD / root_name).rglob("*")
        if path.is_file() and path.name != "README.md"
    }
    actual.add("asset-manifest.json")

    assert actual == ASSET_FILES


def test_dogfood_flow_sources_use_the_authoritative_compiler_and_formatter() -> None:
    flow_paths = sorted((DOGFOOD / "projects").rglob("*.flow"))
    assert len(flow_paths) == 13

    for path in flow_paths:
        report = report_source(path.read_text(encoding="utf-8"), file=path.name)
        payload = report.to_dict()
        assert report.result == "ok", (path, report.diagnostics)
        assert not payload["execution_performed"]
        assert not payload["extensions_imported"]
        assert not payload["secrets_resolved"]

    inventory_source = (DOGFOOD / "projects" / "inventory.flow").read_text(
        encoding="utf-8"
    )
    assert "count(discovered)" in inventory_source
    assert "count(ordered)" not in inventory_source

    sqlite_cleanup = (
        DOGFOOD / "projects" / "sqlite" / "flows" / "cleanup.flow"
    ).read_text(encoding="utf-8")
    assert 'sqlite.execute("dogfood.sqlite", "DROP TABLE items", [])' in sqlite_cleanup
    assert 'rm("dogfood.sqlite")' in sqlite_cleanup

    authoring = DOGFOOD / "projects" / "authoring.flow"
    expected = DOGFOOD / "expected" / "authoring" / "authoring.formatted.flow"
    assert format_source(authoring.read_text(encoding="utf-8")) == expected.read_text(
        encoding="utf-8"
    )

    metadata = _manifest()["scenarios"]["DF-008"]["lsp"]
    call_line = authoring.read_text(encoding="utf-8").splitlines()[metadata["call_line"]]
    assert call_line[metadata["call_character"]] in metadata["workflow_name"]
    assert call_line.index(metadata["workflow_name"]) <= metadata["call_character"]


def test_canonical_dogfood_projects_and_locks_are_fresh() -> None:
    for name in ("lifecycle", "sqlite"):
        project = DOGFOOD / "projects" / name
        selection = resolve_project_selection(start=project, require_project=True)
        assert check_selected_project_lock(selection, flow_version=__version__).is_fresh

    sqlite_project = DOGFOOD / "projects" / "sqlite"
    sqlite_policy = tomllib.loads(
        (sqlite_project / "flow.policy.toml").read_text(encoding="utf-8")
    )
    assert sqlite_policy == {
        "policy": {
            "destructive": "allow-with-acknowledgement",
            "incomplete_plan": "deny",
            "schema_version": "1.0",
        }
    }

    selection = ExtensionSelection.parse(("flow.extensions.sqlite",))
    lock = load_extension_lock(
        sqlite_project / "flow.extensions.lock.json",
        flow_version=__version__,
        selection=selection,
    )
    assert len(lock.extensions) == 1
    manifest = lock.extensions[0].manifest
    assert (manifest.name, manifest.namespace) == ("flow.sqlite", "sqlite")
    assert [hook.name for hook in manifest.hooks] == ["execute", "query", "transaction"]


def test_exact_golden_rows_match_the_synthetic_scenarios() -> None:
    expected_rows = {
        "dogfood/expected/inventory/inventory.csv": [
            {
                "scenario": "DF-001",
                "count": "2",
                "files": "inputs/alpha.flow;inputs/beta.flow",
            }
        ],
        "dogfood/expected/transform/selected.csv": [
            {"sku": "ALPHA", "quantity": "2", "batch": "synthetic-001"},
            {"sku": "GAMMA", "quantity": "3", "batch": "synthetic-001"},
        ],
        "dogfood/expected/orchestration/orchestration.csv": [
            {"step": "03", "value": "03:02:synthetic-input+synthetic-shell"}
        ],
        "dogfood/expected/lifecycle/main.csv": [
            {"scenario": "DF-004", "entry": "main", "profile": "default"}
        ],
        "dogfood/expected/lifecycle/audit.csv": [
            {"scenario": "DF-004", "entry": "audit", "profile": "audit"}
        ],
        "dogfood/expected/sqlite/committed.csv": [
            {"name": "alpha", "quantity": "2"},
            {"name": "beta", "quantity": "1"},
        ],
        "dogfood/expected/http/http-error.csv": [
            {"status": "503", "text": "maintenance", "json": ""}
        ],
        "dogfood/expected/http/http-malformed.csv": [
            {"status": "200", "text": "{not-json", "json": ""}
        ],
        "dogfood/expected/destructive/after-tree.csv": [
            {"path": "workspace/archive/keep.txt"}
        ],
    }

    for identity, rows in expected_rows.items():
        assert _csv_rows(identity) == rows

    assert _csv_rows("dogfood/expected/http/http-get.csv")[0] == {
        "status": "200",
        "text": '{"message":"ready"}',
        "message": "ready",
    }
    assert _csv_rows("dogfood/expected/http/http-post.csv")[0] == {
        "status": "201",
        "text": '{"id":"item-001"}',
        "id": "item-001",
    }


def test_http_fixture_is_offline_and_contains_only_synthetic_markers() -> None:
    fixture = json.loads(
        (DOGFOOD / "fixtures" / "http" / "exchanges.json").read_text(encoding="utf-8")
    )

    assert fixture["schema_version"] == "1.0"
    assert [exchange["method"] for exchange in fixture["exchanges"]] == [
        "GET",
        "POST",
        "GET",
        "GET",
    ]
    assert [exchange["status"] for exchange in fixture["exchanges"]] == [200, 201, 503, 200]
    source = (DOGFOOD / "projects" / "http.flow").read_text(encoding="utf-8")
    assert "dogfood.invalid" in source
    assert "DF006_QUERY_MARKER" in source
    assert "DF006_BODY_MARKER" in source
    assert "http://" not in source


def test_dogfood_assets_are_privacy_safe_and_exclude_runtime_artifacts() -> None:
    forbidden_suffixes = {
        ".db",
        ".flowbundle",
        ".sqlite",
        ".sqlite3",
        ".vsix",
        ".whl",
    }
    private_patterns = (
        re.compile(r"[A-Za-z]:[\\/]Users[\\/]", re.IGNORECASE),
        re.compile(r"/home/[^/]+/"),
        re.compile(r"\b(?:AKIA|ghp_|sk-(?:proj-)?)[A-Za-z0-9_-]+"),
    )

    for path in DOGFOOD.rglob("*"):
        if not path.is_file():
            continue
        assert not path.name.endswith(".flow.receipt.json")
        assert path.suffix.lower() not in forbidden_suffixes
        text = path.read_text(encoding="utf-8")
        assert all(pattern.search(text) is None for pattern in private_patterns), path


def test_dogfood_is_tracked_but_not_python_package_data() -> None:
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    setuptools = pyproject["tool"]["setuptools"]
    package_values = setuptools["package-data"]["flow"]

    assert setuptools["packages"]["find"]["where"] == ["src"]
    assert all("dogfood" not in value for value in package_values)
    assert not (ROOT / "src" / "flow" / "dogfood").exists()

    ignore = (ROOT / ".gitignore").read_text(encoding="utf-8")
    for exception in (
        "!dogfood/asset-manifest.json",
        "!dogfood/fixtures/**/*.csv",
        "!dogfood/fixtures/**/*.json",
        "!dogfood/expected/**/*.csv",
        "!dogfood/projects/**/flow.extensions.lock.json",
        "!dogfood/projects/**/flow.project.lock.json",
    ):
        assert exception in ignore

    attributes = (ROOT / ".gitattributes").read_text(encoding="utf-8")
    assert "dogfood/**/*.flow text eol=lf" in attributes
    assert "dogfood/fixtures/**/*.csv text eol=lf" in attributes
    assert "dogfood/expected/**/*.csv text eol=crlf" in attributes


def test_dogfood_evidence_documents_cover_required_records_and_fields() -> None:
    scenarios = (DOGFOOD / "SCENARIOS.md").read_text(encoding="utf-8")
    scenario_rows = set(re.findall(r"^\| (DF-\d{3}) \|", scenarios, re.MULTILINE))
    assert scenario_rows == FULL_SCENARIO_IDS

    findings = (DOGFOOD / "FINDINGS.md").read_text(encoding="utf-8")
    finding_matches = list(
        re.finditer(r"^### (DGF-\d{3}) — .+$", findings, re.MULTILINE)
    )
    assert {match.group(1) for match in finding_matches} == FINDING_IDS
    required_finding_fields = {
        "Scenario",
        "Exact command or editor action",
        "Observed result",
        "Expected result",
        "Severity",
        "Evidence",
        "Disposition",
        "Linked correction",
        "Retest evidence",
    }
    for index, match in enumerate(finding_matches):
        end = (
            finding_matches[index + 1].start()
            if index + 1 < len(finding_matches)
            else findings.index("## Severity")
        )
        record = findings[match.end() : end]
        fields = set(re.findall(r"^- \*\*(.+?):\*\*", record, re.MULTILINE))
        assert fields == required_finding_fields, match.group(1)

    maturity = (DOGFOOD / "MATURITY_REVIEW.md").read_text(encoding="utf-8")
    maturity_matches = list(re.finditer(r"^## `([^`]+)`$", maturity, re.MULTILINE))
    assert {match.group(1) for match in maturity_matches} == MATURITY_CAPABILITIES
    required_maturity_fields = {
        "Compatibility evidence",
        "Current maturity",
        "Dogfood scenarios",
        "Installed-wheel evidence",
        "Proposed maturity",
        "Rationale",
        "Stable public contract",
        "Supported preview surface",
        "Unresolved limitation",
    }
    for index, match in enumerate(maturity_matches):
        end = (
            maturity_matches[index + 1].start()
            if index + 1 < len(maturity_matches)
            else maturity.index("## Decision summary")
        )
        record = maturity[match.end() : end]
        fields = set(re.findall(r"^- \*\*(.+?):\*\*", record, re.MULTILINE))
        assert fields == required_maturity_fields, match.group(1)

    readiness = (DOGFOOD / "RELEASE_READINESS_REPORT.md").read_text(
        encoding="utf-8"
    )
    for heading in (
        "## Decision",
        "## Revision and package identity",
        "## Product truth",
        "## Dogfood scenario results",
        "## Friction and corrections",
        "## Installation, upgrade, uninstall, and reinstall",
        "## Authoring, LSP, and editor behavior",
        "## Security, privacy, portability, and deterministic artifacts",
        "## Operational and scale behavior",
        "## Capability maturity decisions",
        "## Exact validation ledger",
        "## Remaining limitations",
        "## Cleanup state",
        "## Protected scope",
    ):
        assert heading in readiness
