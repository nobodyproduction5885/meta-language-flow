"""Run the DF-020 and DF-021 corpus from one exact supplied Flow wheel."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import shutil
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path, PurePosixPath
from typing import Any

SCRIPT_ROOT = Path(__file__).resolve().parent
if str(SCRIPT_ROOT) not in sys.path:
    sys.path.insert(0, str(SCRIPT_ROOT))

from smoke_authoring_wheel import (  # noqa: E402
    HarnessFailure as AuthoringHarnessFailure,
)
from smoke_authoring_wheel import _lsp_lifecycle  # noqa: E402
from smoke_dogfood_upgrade import (  # noqa: E402
    HarnessFailure,
    InstalledProduct,
    WheelEvidence,
    _assert_external_temporary_root,
    _assert_public_output,
    _bounded_regular_files,
    _create_product,
    _install,
    _installed_identity,
    _json_object,
    _pin_wheel,
    _pip,
    _run,
    _validate_wheel,
)

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CORPUS = ROOT / "dogfood" / "m11"
MAX_CORPUS_FILES = 64
MAX_CORPUS_BYTES = 256 * 1024
EXPECTED_PROFILES = (
    "authoring-lsp-editor-workspace",
    "bundle-receipt-lifecycle",
    "canonical-multi-entry-project",
    "direct-stable",
    "policy-allow-deny-uncertainty",
    "project-extension-lock-lifecycle",
    "reusable-workflow-diagnostics",
    "second-data-only-extension",
    "sqlite-reference-extension",
    "strict-legacy-migration",
)
EXPECTED_SURFACES = {
    "authoring-lsp-editor-workspace": frozenset(
        {"check", "format", "language-service", "lsp", "vscode"}
    ),
    "bundle-receipt-lifecycle": frozenset({"bundle", "compare", "receipt", "verify"}),
    "canonical-multi-entry-project": frozenset(
        {"entries", "profiles", "project-status", "project-validation"}
    ),
    "direct-stable": frozenset({"check", "dry-run", "format", "inspect", "plan", "run"}),
    "policy-allow-deny-uncertainty": frozenset(
        {
            "destructive-refusal",
            "policy-allow",
            "policy-deny",
            "policy-uncertainty",
        }
    ),
    "project-extension-lock-lifecycle": frozenset(
        {"fresh", "missing", "regeneration", "stale", "tampered"}
    ),
    "reusable-workflow-diagnostics": frozenset({"determinism", "diagnostics", "workflow-analysis"}),
    "second-data-only-extension": frozenset(
        {
            "execution",
            "lock",
            "lock-lifecycle",
            "manifest",
            "namespace",
            "no-import-static",
        }
    ),
    "sqlite-reference-extension": frozenset({"cleanup", "execute", "explicit-selection", "query"}),
    "strict-legacy-migration": frozenset({"check", "json", "replacement-refusal", "write", "yaml"}),
}


def _load_corpus(root: Path) -> dict[str, Any]:  # noqa: PLR0912,PLR0915
    root = root.resolve()
    if not root.is_dir() or root.name != "m11":
        raise HarnessFailure("corpus", "m11-directory-required")
    files = sorted(path for path in root.rglob("*") if path.is_file())
    if not files or len(files) > MAX_CORPUS_FILES:
        raise HarnessFailure("corpus", "file-count-out-of-bounds")
    total = sum(path.stat().st_size for path in files)
    if total > MAX_CORPUS_BYTES or any(path.stat().st_size > 64 * 1024 for path in files):
        raise HarnessFailure("corpus", "byte-count-out-of-bounds")
    try:
        manifest = json.loads((root / "corpus.json").read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise HarnessFailure("corpus", "manifest-invalid") from error
    if not isinstance(manifest, dict) or manifest.get("schema_version") != "1.0":
        raise HarnessFailure("corpus", "manifest-schema")
    profiles = manifest.get("profiles")
    if not isinstance(profiles, list) or len(profiles) != 10:
        raise HarnessFailure("corpus", "profile-count")
    identities: list[str] = []
    declared_surfaces: dict[str, list[str]] = {}
    surface_harnesses: dict[str, dict[str, list[str]]] = {}
    for profile in profiles:
        if not isinstance(profile, dict):
            raise HarnessFailure("corpus", "profile-shape")
        identity = profile.get("id")
        raw_path = profile.get("path")
        surfaces = profile.get("surfaces")
        if (
            not isinstance(identity, str)
            or not isinstance(raw_path, str)
            or profile.get("classification") != "synthetic"
            or not isinstance(surfaces, list)
            or not surfaces
            or any(not isinstance(value, str) or not value for value in surfaces)
        ):
            raise HarnessFailure("corpus", "profile-fields")
        if frozenset(surfaces) != EXPECTED_SURFACES.get(identity):
            raise HarnessFailure("corpus", "profile-surface-evidence-mismatch")
        raw_harnesses = profile.get("surface_harnesses")
        if raw_harnesses is None:
            harnesses = {"installed-corpus": sorted(surfaces)}
        elif not isinstance(raw_harnesses, dict) or set(raw_harnesses) != {
            "actual-extension-host",
            "installed-corpus",
        }:
            raise HarnessFailure("corpus", "profile-surface-harnesses")
        else:
            harnesses = {}
            for harness, harness_surfaces in raw_harnesses.items():
                if not isinstance(harness_surfaces, list) or any(
                    not isinstance(value, str) or not value for value in harness_surfaces
                ):
                    raise HarnessFailure("corpus", "profile-surface-harnesses")
                harnesses[harness] = sorted(harness_surfaces)
            owned = [surface for values in harnesses.values() for surface in values]
            if len(owned) != len(set(owned)) or set(owned) != set(surfaces):
                raise HarnessFailure("corpus", "profile-surface-owner-mismatch")
        path = PurePosixPath(raw_path)
        if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
            raise HarnessFailure("corpus", "profile-path")
        if not root.joinpath(*path.parts).is_file():
            raise HarnessFailure("corpus", "profile-fixture-missing")
        identities.append(identity)
        declared_surfaces[identity] = sorted(surfaces)
        surface_harnesses[identity] = harnesses
    if tuple(sorted(identities)) != EXPECTED_PROFILES:
        raise HarnessFailure("corpus", "profile-identity-set")
    return {
        "declared_surfaces": declared_surfaces,
        "files": len(files),
        "profiles": len(profiles),
        "surface_harnesses": surface_harnesses,
        "total_bytes": total,
    }


def _assert_executed_surfaces(
    corpus_identity: dict[str, Any], executed: dict[str, set[str]]
) -> None:
    harnesses = corpus_identity["surface_harnesses"]
    expected = {identity: set(owners["installed-corpus"]) for identity, owners in harnesses.items()}
    if executed != expected:
        raise HarnessFailure("corpus", "executed-surface-evidence-mismatch")


def _executed_surface_map(*evidence_groups: dict[str, object]) -> dict[str, set[str]]:
    completed: dict[str, set[str]] = {identity: set() for identity in EXPECTED_PROFILES}
    for evidence in evidence_groups:
        raw = evidence.get("executed_surfaces")
        if not isinstance(raw, dict):
            raise HarnessFailure("corpus", "completed-surface-evidence-missing")
        for identity, surfaces in raw.items():
            if identity not in completed or not isinstance(surfaces, list):
                raise HarnessFailure("corpus", "completed-surface-evidence-invalid")
            values = set(surfaces)
            if len(values) != len(surfaces) or completed[identity] & values:
                raise HarnessFailure("corpus", "completed-surface-evidence-duplicate")
            completed[identity].update(values)
    return completed


def _flow_json(
    product: InstalledProduct,
    stage: str,
    *arguments: str,
    cwd: Path,
    expected: int | tuple[int, ...] = 0,
) -> tuple[dict[str, Any], bytes]:
    completed = product.flow(stage, *arguments, cwd=cwd, expected=expected)
    return _json_object(stage, completed.stdout), completed.stdout


def _assert_repeat(
    product: InstalledProduct,
    stage: str,
    arguments: tuple[str, ...],
    *,
    cwd: Path,
) -> int:
    first = product.flow(f"{stage}-first", *arguments, cwd=cwd).stdout
    second = product.flow(f"{stage}-second", *arguments, cwd=cwd).stdout
    if first != second:
        raise HarnessFailure(stage, "bytes-not-deterministic")
    return len(first)


def _assert_failure_category(  # noqa: PLR0913 - expected diagnostics are explicit
    product: InstalledProduct,
    stage: str,
    arguments: tuple[str, ...],
    *,
    category: str,
    cwd: Path,
    failure_stage: str = "lock",
) -> None:
    first = product.flow(f"{stage}-first", *arguments, cwd=cwd, expected=1)
    second = product.flow(f"{stage}-second", *arguments, cwd=cwd, expected=1)
    pattern = re.compile(rb"stage=([a-z-]+), category=([a-z-]+)")
    classifications = [
        pattern.findall(completed.stdout + completed.stderr) for completed in (first, second)
    ]
    expected = [(failure_stage.encode(), category.encode())]
    if classifications != [expected, expected]:
        raise HarnessFailure(stage, "bounded-category-or-determinism")


def _language_service_probe(
    product: InstalledProduct, document: Path, *, cwd: Path
) -> dict[str, object]:
    program = (
        "import hashlib,json,sys\n"
        "from pathlib import Path\n"
        "from flow.language_positions import LspPosition\n"
        "from flow.language_service import LanguageService,resolve_document_snapshot\n"
        "path=Path(sys.argv[1]);data=path.read_bytes();text=data.decode('utf-8')\n"
        "document=resolve_document_snapshot(path.resolve().as_uri(),1,text)\n"
        "service=LanguageService();position=LspPosition(3,2)\n"
        "diagnostics=service.diagnostics(document)\n"
        "completions=service.completions(document,LspPosition(4,6))\n"
        "hover=service.hover(document,position)\n"
        "definitions=service.definitions(document,position)\n"
        "references=service.references(document,position)\n"
        "symbols=service.symbols(document);formatting=service.formatting(document)\n"
        "assert diagnostics.result=='ok' and completions and hover is not None\n"
        "assert definitions and references and symbols and len(formatting)==1\n"
        "print(json.dumps({'document_sha256':hashlib.sha256(data).hexdigest(),"
        "'providers':['completion','definition','diagnostics','formatting','hover',"
        "'references','symbols']},sort_keys=True,separators=(',',':')))\n"
    )
    completed = _run(
        "authoring-language-service",
        [str(product.python), "-I", "-c", program, str(document)],
        cwd=cwd,
        environment=product.environment,
        secret_marker=product.secret_marker,
    )
    return _json_object("authoring-language-service", completed.stdout)


def _direct_and_authoring(
    product: InstalledProduct, corpus: Path, expected_version: str
) -> dict[str, object]:
    product.flow("first-help", "--help", cwd=corpus)
    version = product.flow("first-version", "--version", cwd=corpus).stdout
    if version.decode("utf-8", errors="strict").strip() != f"flow {expected_version}":
        raise HarnessFailure("first-version", "unexpected-version-output")
    direct = corpus / "direct" / "stable.flow"
    output_sizes = {
        "check": _assert_repeat(
            product,
            "direct-check",
            ("check", str(direct), "--format", "json"),
            cwd=corpus,
        ),
        "format": _assert_repeat(
            product,
            "direct-format",
            ("format", str(direct)),
            cwd=corpus,
        ),
        "inspect": _assert_repeat(
            product,
            "direct-inspect",
            ("inspect", str(direct), "--format", "json"),
            cwd=corpus,
        ),
        "plan": _assert_repeat(
            product,
            "direct-plan",
            ("plan", str(direct), "--format", "json"),
            cwd=corpus,
        ),
        "dry_run": _assert_repeat(
            product,
            "direct-dry-run",
            ("run", str(direct), "--dry-run", "--format", "json"),
            cwd=corpus,
        ),
    }
    executed = product.flow("direct-run", "run", str(direct), cwd=corpus)
    if executed.stdout.strip() != b"ready":
        raise HarnessFailure("direct-run", "unexpected-output")
    destructive = corpus / "direct" / "destructive.flow"
    sentinel = destructive.parent / "destructive-sentinel.txt"
    sentinel.write_text("preserve", encoding="utf-8")
    refusal = product.flow(
        "destructive-refusal",
        "run",
        destructive.name,
        cwd=destructive.parent,
        expected=1,
    )
    if b"--allow-destructive" not in refusal.stderr or not sentinel.is_file():
        raise HarnessFailure("destructive-refusal", "remediation-or-preservation")
    product.flow(
        "destructive-acknowledged",
        "run",
        destructive.name,
        "--allow-destructive",
        cwd=destructive.parent,
    )
    if sentinel.exists():
        raise HarnessFailure("destructive-acknowledged", "effect-missing")
    valid = corpus / "reusable" / "pipeline.flow"
    product.flow("reusable-check", "check", str(valid), "--format", "json", cwd=corpus)
    invalid = corpus / "reusable" / "diagnostic.flow"
    first_invalid = product.flow(
        "diagnostic-first",
        "check",
        str(invalid),
        "--format",
        "json",
        cwd=corpus,
        expected=1,
    ).stdout
    second_invalid = product.flow(
        "diagnostic-second",
        "check",
        str(invalid),
        "--format",
        "json",
        cwd=corpus,
        expected=1,
    ).stdout
    if first_invalid != second_invalid:
        raise HarnessFailure("diagnostic", "bytes-not-deterministic")
    authoring = corpus / "authoring" / "workspace.flow"
    original = authoring.read_bytes()
    language_service = _language_service_probe(product, authoring, cwd=corpus)
    try:
        lsp = _lsp_lifecycle(
            product.python,
            corpus,
            product.environment,
            document_path=authoring,
        )
    except AuthoringHarnessFailure as error:
        raise HarnessFailure("authoring-lsp", str(error)) from error
    expected_digest = hashlib.sha256(original).hexdigest()
    if (
        language_service.get("document_sha256") != expected_digest
        or lsp.get("document_sha256") != expected_digest
    ):
        raise HarnessFailure("authoring-identity", "fixture-digest-mismatch")
    product.flow(
        "authoring-format-check", "format", str(authoring), "--check", cwd=corpus, expected=1
    )
    product.flow("authoring-format-write", "format", str(authoring), "--write", cwd=corpus)
    if authoring.read_bytes() == original:
        raise HarnessFailure("authoring-format-write", "fixture-did-not-change")
    product.flow("authoring-format-idempotent", "format", str(authoring), "--check", cwd=corpus)
    return {
        "deterministic_surfaces": sorted(output_sizes),
        "diagnostic_repeat": True,
        "first_help": True,
        "first_run": True,
        "max_output_bytes": max(output_sizes.values()),
        "destructive_refusal_before_effects": True,
        "executed_surfaces": {
            "authoring-lsp-editor-workspace": [
                "check",
                "format",
                "language-service",
                "lsp",
            ],
            "direct-stable": ["check", "dry-run", "format", "inspect", "plan", "run"],
            "reusable-workflow-diagnostics": [
                "determinism",
                "diagnostics",
                "workflow-analysis",
            ],
            "policy-allow-deny-uncertainty": ["destructive-refusal"],
        },
        "language_service": language_service,
        "lsp": lsp,
    }


def _project_lifecycle(product: InstalledProduct, corpus: Path) -> dict[str, object]:
    project = corpus / "canonical"
    for relative in ("workspace/outputs", "audit-workspace/outputs"):
        project.joinpath(*PurePosixPath(relative).parts).mkdir(parents=True)
    product.flow("project-validate", "project", "validate", "--format", "json", cwd=project)
    product.flow("project-lock", "project", "lock", "--format", "json", cwd=project)
    lock = project / "flow.project.lock.json"
    fresh_lock = lock.read_bytes()
    product.flow("project-lock-fresh", "project", "lock", "--check", cwd=project)
    product.flow("project-status", "project", "status", "--format", "json", cwd=project)
    product.flow("project-check", "check", "--project", "--format", "json", cwd=project)
    product.flow("project-format", "format", "--project", "--check", cwd=project)
    product.flow("project-plan", "plan", "--entry", "main", "--format", "json", cwd=project)
    product.flow(
        "project-profile-plan",
        "plan",
        "--entry",
        "audit",
        "--profile",
        "audit",
        "--format",
        "json",
        cwd=project,
    )
    product.flow(
        "policy-allow", "policy", "check", "--entry", "main", "--format", "json", cwd=project
    )
    product.flow(
        "policy-explain", "policy", "explain", "--entry", "main", "--format", "json", cwd=project
    )
    receipt_one = project / "receipts" / "main-one.json"
    receipt_one.parent.mkdir()
    product.flow(
        "run-acknowledged",
        "run",
        "--entry",
        "main",
        "--allow-destructive",
        "--receipt",
        receipt_one.relative_to(project).as_posix(),
        cwd=project,
    )
    receipt_two = project / "receipts" / "main-two.json"
    product.flow(
        "run-repeat",
        "run",
        "--entry",
        "main",
        "--allow-destructive",
        "--receipt",
        receipt_two.relative_to(project).as_posix(),
        cwd=project,
    )
    for index, receipt in enumerate((receipt_one, receipt_two)):
        product.flow(
            f"receipt-verify-{index}",
            "receipt",
            "verify",
            receipt.relative_to(project).as_posix(),
            "--format",
            "json",
            cwd=project,
        )
    product.flow(
        "receipt-compare",
        "receipt",
        "compare",
        receipt_one.relative_to(project).as_posix(),
        receipt_two.relative_to(project).as_posix(),
        "--format",
        "json",
        cwd=project,
    )
    bundles: list[bytes] = []
    for index in range(2):
        bundle = project / f"m11-{index}.flowbundle"
        product.flow(
            f"bundle-{index}",
            "project",
            "bundle",
            "--output",
            bundle.name,
            "--format",
            "json",
            cwd=project,
        )
        product.flow(
            f"bundle-verify-{index}",
            "project",
            "verify",
            bundle.name,
            "--format",
            "json",
            cwd=project,
        )
        bundles.append(bundle.read_bytes())
    if bundles[0] != bundles[1]:
        raise HarnessFailure("bundle", "bytes-not-deterministic")

    source = project / "flows" / "main.flow"
    source_bytes = source.read_bytes()
    source.write_bytes(source_bytes + b"\n# stale\n")
    product.flow("project-lock-stale", "project", "lock", "--check", cwd=project, expected=1)
    source.write_bytes(source_bytes)
    product.flow("project-lock-restored", "project", "lock", "--check", cwd=project)
    lock.unlink()
    product.flow("project-lock-missing", "project", "lock", "--check", cwd=project, expected=1)
    lock.write_bytes(fresh_lock)
    tampered = json.loads(fresh_lock)
    tampered["flow_version"] = "0.0.0"
    lock.write_text(
        json.dumps(tampered, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8"
    )
    product.flow("project-lock-tampered", "project", "lock", "--check", cwd=project, expected=1)
    lock.write_bytes(fresh_lock)

    policy = project / "flow.policy.toml"
    policy_bytes = policy.read_bytes()
    policy.write_text(
        policy.read_text(encoding="utf-8").replace(
            '["audit-workspace/outputs", "workspace/outputs"]',
            '["workspace/other"]',
        ),
        encoding="utf-8",
    )
    product.flow("policy-deny-relock", "project", "lock", cwd=project)
    product.flow(
        "policy-deny",
        "policy",
        "check",
        "--entry",
        "main",
        "--format",
        "json",
        cwd=project,
        expected=1,
    )
    policy.write_bytes(policy_bytes)
    product.flow("policy-remediation-relock", "project", "lock", cwd=project)
    product.flow(
        "policy-remediated", "policy", "check", "--entry", "main", "--format", "json", cwd=project
    )
    return {
        "bundle_bytes": len(bundles[0]),
        "bundle_deterministic": True,
        "locks": ["missing", "fresh", "stale", "tampered", "regenerated"],
        "policy": ["allow", "deny", "remediated"],
        "receipts_verified": 2,
        "run_acknowledged": True,
        "executed_surfaces": {
            "bundle-receipt-lifecycle": ["bundle", "compare", "receipt", "verify"],
            "canonical-multi-entry-project": [
                "entries",
                "profiles",
                "project-status",
                "project-validation",
            ],
            "policy-allow-deny-uncertainty": ["policy-allow", "policy-deny"],
            "project-extension-lock-lifecycle": [
                "fresh",
                "missing",
                "regeneration",
                "stale",
                "tampered",
            ],
        },
    }


def _policy_uncertainty(product: InstalledProduct, corpus: Path) -> dict[str, object]:
    project = corpus / "policy-uncertain"
    (project / "workspace" / "outputs").mkdir(parents=True)
    arguments = ("policy", "check", "--entry", "uncertain", "--format", "json")
    first, first_bytes = _flow_json(
        product, "policy-uncertain-first", *arguments, cwd=project, expected=1
    )
    _second, second_bytes = _flow_json(
        product, "policy-uncertain-second", *arguments, cwd=project, expected=1
    )
    if first_bytes != second_bytes:
        raise HarnessFailure("policy-uncertain", "bytes-not-deterministic")
    finding_codes = {
        item.get("code") for item in first.get("findings", []) if isinstance(item, dict)
    }
    serialized = json.dumps(first, sort_keys=True)
    if (
        first.get("decision") != "uncertain"
        or "filesystem-write-path-uncertain" not in finding_codes
        or "Use a literal" not in serialized
        or len(first_bytes) > 16 * 1024
    ):
        raise HarnessFailure("policy-uncertain", "decision-or-remediation")
    product.flow(
        "policy-uncertain-run-refusal",
        "run",
        "--entry",
        "uncertain",
        cwd=project,
        expected=1,
    )
    if any((project / "workspace").rglob("uncertain-output.txt")):
        raise HarnessFailure("policy-uncertain", "effect-occurred")
    return {
        "deterministic": True,
        "effects": 0,
        "finding": "filesystem-write-path-uncertain",
        "imports": 0,
        "result": "uncertain",
        "executed_surfaces": {"policy-allow-deny-uncertainty": ["policy-uncertainty"]},
    }


def _migration(product: InstalledProduct, corpus: Path) -> dict[str, object]:
    root = corpus / "migration"
    results: dict[str, str] = {}
    for extension in ("json", "yaml"):
        source_root = root / f"case-{extension}"
        source_root.mkdir()
        shutil.copytree(root / "flows", source_root / "flows")
        source = source_root / f"flow.{extension}"
        source.write_bytes((root / f"flow.{extension}").read_bytes())
        first = product.flow(
            f"migration-{extension}-check-first",
            "project",
            "migrate",
            "--path",
            source.name,
            "--check",
            "--format",
            "json",
            cwd=source_root,
        ).stdout
        second = product.flow(
            f"migration-{extension}-check-second",
            "project",
            "migrate",
            "--path",
            source.name,
            "--check",
            "--format",
            "json",
            cwd=source_root,
        ).stdout
        if first != second:
            raise HarnessFailure(f"migration-{extension}", "check-not-deterministic")
        product.flow(
            f"migration-{extension}-write",
            "project",
            "migrate",
            "--path",
            source.name,
            "--write",
            "--format",
            "json",
            cwd=source_root,
        )
        product.flow(
            f"migration-{extension}-replacement-refusal",
            "project",
            "migrate",
            "--path",
            source.name,
            "--write",
            "--format",
            "json",
            cwd=source_root,
            expected=1,
        )
        results[extension] = hashlib.sha256((source_root / "flow.toml").read_bytes()).hexdigest()
    return {
        "executed_surfaces": {
            "strict-legacy-migration": [
                "check",
                "json",
                "replacement-refusal",
                "write",
                "yaml",
            ]
        },
        "formats": sorted(results),
        "output_sha256": results,
        "replacement_refused": True,
    }


def _extensions(  # noqa: PLR0912, PLR0915
    product: InstalledProduct, corpus: Path
) -> dict[str, object]:
    root = corpus / "extensions"
    existing_path = product.environment.get("PYTHONPATH", "")
    product.environment["PYTHONPATH"] = str(root) + os.pathsep + existing_path
    marker = root / "import.marker"
    product.environment["FLOW_M11_EXTENSION_IMPORT_MARKER"] = str(marker)
    lock = root / "m11.extensions.lock.json"
    source = root / "use_data.flow"
    common = ("--extension", "m11_data_extension", "--lockfile", str(lock))
    product.flow(
        "data-extension-lock",
        "extensions",
        "lock",
        "--extension",
        "m11_data_extension",
        "--lockfile",
        str(lock),
        "--format",
        "json",
        cwd=root,
    )
    if not marker.is_file():
        raise HarnessFailure("data-extension-lock", "explicit-import-marker-missing")
    fresh_lock = lock.read_bytes()
    marker.unlink()
    product.flow("data-extension-list", "extensions", "list", *common, "--format", "json", cwd=root)
    product.flow(
        "data-extension-inspect", "inspect", str(source), *common, "--format", "json", cwd=root
    )
    product.flow("data-extension-plan", "plan", str(source), *common, "--format", "json", cwd=root)
    product.flow(
        "data-extension-dry-run",
        "run",
        str(source),
        "--dry-run",
        *common,
        "--format",
        "json",
        cwd=root,
    )
    if marker.exists():
        raise HarnessFailure("data-extension-static", "extension-imported")
    executed = product.flow("data-extension-run", "run", str(source), *common, cwd=root)
    if executed.stdout.strip() != b"m11:public" or not marker.is_file():
        raise HarnessFailure("data-extension-run", "execution-result")
    marker.unlink()

    lock.unlink()
    _assert_failure_category(
        product,
        "data-extension-lock-missing-list",
        ("extensions", "list", *common),
        category="missing-lock",
        cwd=root,
    )
    _assert_repeat(
        product,
        "data-extension-lock-missing-static",
        ("inspect", str(source), *common, "--format", "json"),
        cwd=root,
    )
    _assert_failure_category(
        product,
        "data-extension-lock-missing-run",
        ("run", str(source), *common),
        category="missing-lock",
        cwd=root,
    )
    if marker.exists():
        raise HarnessFailure("data-extension-lock-missing", "extension-imported")
    lock.write_bytes(fresh_lock)

    tampered = json.loads(fresh_lock)
    tampered["flow_version"] = "2.2.0rc0"
    lock.write_text(json.dumps(tampered, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    _assert_failure_category(
        product,
        "data-extension-lock-tampered-list",
        ("extensions", "list", *common),
        category="incompatible-flow-version",
        cwd=root,
        failure_stage="compatibility",
    )
    _assert_repeat(
        product,
        "data-extension-lock-tampered-static",
        ("plan", str(source), *common, "--format", "json"),
        cwd=root,
    )
    if marker.exists():
        raise HarnessFailure("data-extension-lock-tampered-static", "extension-imported")
    _assert_failure_category(
        product,
        "data-extension-lock-tampered-run",
        ("run", str(source), *common),
        category="incompatible-flow-version",
        cwd=root,
        failure_stage="compatibility",
    )
    if marker.exists():
        raise HarnessFailure("data-extension-lock-tampered-run", "extension-imported")
    lock.write_bytes(fresh_lock)

    module = root / "m11_data_extension.py"
    module_bytes = module.read_bytes()
    module.write_bytes(module_bytes.replace(b'version="1.0.0"', b'version="1.0.1"'))
    for command in ("inspect", "plan"):
        product.flow(
            f"data-extension-lock-stale-{command}",
            command,
            str(source),
            *common,
            "--format",
            "json",
            cwd=root,
        )
        if marker.exists():
            raise HarnessFailure("data-extension-lock-stale-static", "extension-imported")
    _assert_failure_category(
        product,
        "data-extension-lock-stale-run",
        ("run", str(source), *common),
        category="stale-lock",
        cwd=root,
    )
    if not marker.is_file():
        raise HarnessFailure("data-extension-lock-stale-run", "live-manifest-not-checked")
    marker.unlink()
    module.write_bytes(module_bytes)
    shutil.rmtree(root / "__pycache__", ignore_errors=True)
    product.flow(
        "data-extension-lock-regenerate",
        "extensions",
        "lock",
        "--extension",
        "m11_data_extension",
        "--lockfile",
        str(lock),
        "--format",
        "json",
        cwd=root,
    )
    if lock.read_bytes() != fresh_lock or not marker.is_file():
        raise HarnessFailure("data-extension-lock-regenerate", "bytes-or-import")
    marker.unlink()
    for command in ("inspect", "plan", "run"):
        arguments = [command, str(source)]
        if command == "run":
            arguments.extend(("--dry-run", "--format", "json"))
        else:
            arguments.extend(("--format", "json"))
        product.flow(
            f"data-extension-restored-{command}",
            *arguments,
            *common,
            cwd=root,
        )
    if marker.exists():
        raise HarnessFailure("data-extension-restored-static", "extension-imported")
    restored_run = product.flow(
        "data-extension-restored-execution", "run", str(source), *common, cwd=root
    )
    if restored_run.stdout.strip() != b"m11:public" or not marker.is_file():
        raise HarnessFailure("data-extension-restored-execution", "execution-result")
    marker.unlink()

    sqlite = corpus / "sqlite"
    sqlite_lock = sqlite / "sqlite.extensions.lock.json"
    product.flow(
        "sqlite-lock",
        "extensions",
        "lock",
        "--extension",
        "flow.extensions.sqlite",
        "--lockfile",
        str(sqlite_lock),
        cwd=sqlite,
    )
    sqlite_common = (
        "--extension",
        "flow.extensions.sqlite",
        "--lockfile",
        str(sqlite_lock),
    )
    product.flow(
        "sqlite-setup-refusal", "run", "setup.flow", *sqlite_common, cwd=sqlite, expected=1
    )
    product.flow(
        "sqlite-setup", "run", "setup.flow", "--allow-destructive", *sqlite_common, cwd=sqlite
    )
    query = product.flow("sqlite-query", "run", "query.flow", *sqlite_common, cwd=sqlite)
    if b"public" not in query.stdout:
        raise HarnessFailure("sqlite-query", "row-missing")
    for suffix in ("", "-journal", "-shm", "-wal"):
        path = sqlite / f"m11.sqlite{suffix}"
        if path.exists():
            path.unlink()
    bytecode_cache = root / "__pycache__"
    bytecode_files = (
        len([path for path in bytecode_cache.iterdir() if path.is_file()])
        if bytecode_cache.is_dir()
        else 0
    )
    if bytecode_cache.is_dir():
        shutil.rmtree(bytecode_cache)
    if bytecode_cache.exists():
        raise HarnessFailure("data-extension-cleanup", "bytecode-cache-remained")
    return {
        "bytecode_files_removed": bytecode_files,
        "data_extension_explicit_import": True,
        "data_extension_lock_lifecycle": [
            "fresh",
            "missing",
            "stale",
            "tampered",
            "regenerated",
            "restored",
        ],
        "data_extension_static_no_import": True,
        "sqlite_explicit_selection": True,
        "sqlite_refusal_before_effects": True,
        "sqlite_sidecars_removed": True,
        "executed_surfaces": {
            "second-data-only-extension": [
                "execution",
                "lock",
                "lock-lifecycle",
                "manifest",
                "namespace",
                "no-import-static",
            ],
            "sqlite-reference-extension": [
                "cleanup",
                "execute",
                "explicit-selection",
                "query",
            ],
        },
    }


def _platform_probe(product: InstalledProduct) -> dict[str, object]:
    program = (
        "import json,os,platform,struct,tempfile\n"
        "from pathlib import Path\n"
        "from flow import archive\n"
        "from flow.portability import path_identity,public_path_identity\n"
        "assert public_path_identity(r'flows\\main.flow') == 'flows/main.flow'\n"
        "for value in (r'C:\\private\\item.flow',r'\\\\server\\share\\item.flow','../x'):\n"
        "  try:path_identity(value,role='artifact');raise AssertionError(value)\n"
        "  except ValueError:pass\n"
        "link=False;zip_link_rejected=None;tar_link_rejected=None\n"
        "hardlink=False\n"
        "with tempfile.TemporaryDirectory() as raw:\n"
        "  root=Path(raw);upper=root/'Case';lower=root/'case'\n"
        "  upper.write_text('upper',encoding='utf-8');lower.write_text('lower',encoding='utf-8')\n"
        "  case_sensitive=(upper.read_text()=='upper' and lower.read_text()=='lower'"
        " and upper.stat().st_ino!=lower.stat().st_ino)\n"
        "  source=root/'source';source.mkdir();target=source/'target'\n"
        "  target.write_text('x',encoding='utf-8')\n"
        "  try:\n"
        "    (source/'link').symlink_to(target);link=True\n"
        "    try:archive.create_zip(str(root/'link.zip'),str(source))\n"
        "    except archive.ArchiveError:zip_link_rejected=True\n"
        "    else:zip_link_rejected=False\n"
        "    try:archive.create_tar(str(root/'link.tar'),str(source),None)\n"
        "    except archive.ArchiveError:tar_link_rejected=True\n"
        "    else:tar_link_rejected=False\n"
        "  except OSError:pass\n"
        "  try:os.link(target,source/'hard');hardlink=True\n"
        "  except OSError:pass\n"
        "print(json.dumps({'architecture':platform.machine() or "
        "f'{struct.calcsize(\"P\") * 8}-bit','case_sensitive':case_sensitive,"
        "'hardlink_fixture':hardlink,'platform':platform.system(),"
        "'m10_dispositions':{'portable_identity':'passed',"
        "'tar_source_symlink':'rejected' if tar_link_rejected else 'unproved',"
        "'zip_source_symlink':'rejected' if zip_link_rejected else 'unproved'},"
        "'python':platform.python_version(),"
        "'symlink_fixture':link,'tar_source_symlink_rejected':tar_link_rejected,"
        "'zip_source_symlink_rejected':zip_link_rejected},sort_keys=True))\n"
    )
    completed = _run(
        "platform-probe",
        [str(product.python), "-I", "-c", program],
        cwd=product.workspace,
        environment=product.environment,
        secret_marker=product.secret_marker,
    )
    return _json_object("platform-probe", completed.stdout)


def _validate_platform_evidence(evidence: dict[str, object]) -> None:
    platform_name = evidence.get("platform")
    if platform_name == "Windows":
        if not isinstance(evidence.get("case_sensitive"), bool):
            raise HarnessFailure("platform-validation", "windows-case-evidence-unavailable")
        return
    if platform_name != "Linux":
        raise HarnessFailure("platform-validation", "unsupported-platform-blocked")
    for name in (
        "case_sensitive",
        "hardlink_fixture",
        "symlink_fixture",
        "tar_source_symlink_rejected",
        "zip_source_symlink_rejected",
    ):
        if evidence.get(name) is not True:
            raise HarnessFailure("platform-validation", f"linux-required-{name}-blocked")
    if evidence.get("m10_dispositions") != {
        "portable_identity": "passed",
        "tar_source_symlink": "rejected",
        "zip_source_symlink": "rejected",
    }:
        raise HarnessFailure("platform-validation", "linux-m10-disposition-blocked")


def _assert_privacy(product: InstalledProduct) -> None:
    private_markers = (
        product.secret_marker.encode(),
        str(ROOT).encode(),
        str(product.workspace.parent).encode(),
    )
    for path in _bounded_regular_files(product.workspace, stage="m11-privacy"):
        data = path.read_bytes()
        if any(marker in data for marker in private_markers):
            identity = "-".join(path.relative_to(product.workspace).parts)
            raise HarnessFailure("m11-privacy", f"private-marker-in-{identity}")


def _validate(
    wheel: WheelEvidence,
    corpus_source: Path,
    pyyaml_wheel: Path,
    expected_version: str | None,
) -> dict[str, object]:
    corpus_identity = _load_corpus(corpus_source)
    temporary_path: Path | None = None
    with tempfile.TemporaryDirectory(prefix="flow-m11-corpus-") as temporary:
        temporary_path = Path(temporary).resolve()
        _assert_external_temporary_root(temporary_path)
        product = _create_product(temporary_path, f"m11-secret-{secrets.token_hex(12)}")
        product.output_validator = lambda stage, data: _assert_public_output(
            stage, data, temporary_path
        )
        pinned = _pin_wheel(wheel, temporary_path / "supplied-wheel", stage="pin-wheel")
        _install(product, pinned, upgrade=False)
        _pip(product, "install-pyyaml", "install", "--no-index", "--no-deps", str(pyyaml_wheel))
        identity = _installed_identity(product, stage="installed-identity")
        version = identity.get("flow_version")
        if expected_version is not None and version != expected_version:
            raise HarnessFailure("installed-identity", "version-mismatch")
        corpus = product.workspace / "corpus"
        shutil.copytree(corpus_source, corpus)
        if not isinstance(version, str):
            raise HarnessFailure("installed-identity", "version-missing")
        direct = _direct_and_authoring(product, corpus, version)
        project = _project_lifecycle(product, corpus)
        policy_uncertainty = _policy_uncertainty(product, corpus)
        migration = _migration(product, corpus)
        extensions = _extensions(product, corpus)
        platform = _platform_probe(product)
        _validate_platform_evidence(platform)
        _assert_executed_surfaces(
            corpus_identity,
            _executed_surface_map(direct, project, policy_uncertainty, migration, extensions),
        )
        _pip(product, "pip-check", "check")
        _assert_privacy(product)
        evidence = {
            "corpus": corpus_identity,
            "direct_authoring": direct,
            "extensions_sqlite": extensions,
            "installed_version": version,
            "migration": migration,
            "no_source_fallback": True,
            "pip_check": True,
            "platform": platform,
            "policy_uncertainty": policy_uncertainty,
            "project": project,
            "pyyaml_wheel_sha256": hashlib.sha256(pyyaml_wheel.read_bytes()).hexdigest(),
            "wheel": {
                "filename": wheel.filename,
                "sha256": wheel.sha256,
                "size": wheel.size,
            },
        }
    if temporary_path is None or temporary_path.exists():
        raise HarnessFailure("cleanup", "temporary-workspace-remained")
    return {**evidence, "temporary_workspace_removed": True}


def _probe_installed(probe_root: Path, corpus_source: Path) -> dict[str, object]:
    probe_root = probe_root.resolve()
    probe_root.mkdir(parents=True, exist_ok=True)
    corpus_identity = _load_corpus(corpus_source)
    product = InstalledProduct(
        root=Path(sys.prefix).resolve(),
        workspace=probe_root,
        environment=dict(os.environ),
        secret_marker=os.environ.get("FLOW_DOGFOOD_SECRET", "m11-probe"),
    )
    identity = _installed_identity(product, stage="probe-installed-identity")
    corpus = probe_root / "corpus"
    shutil.copytree(corpus_source, corpus)
    try:
        version = identity.get("flow_version")
        if not isinstance(version, str):
            raise HarnessFailure("probe-installed-identity", "version-missing")
        direct = _direct_and_authoring(product, corpus, version)
        project = _project_lifecycle(product, corpus)
        policy_uncertainty = _policy_uncertainty(product, corpus)
        migration = _migration(product, corpus)
        extensions = _extensions(product, corpus)
        platform = _platform_probe(product)
        _validate_platform_evidence(platform)
        _assert_executed_surfaces(
            corpus_identity,
            _executed_surface_map(direct, project, policy_uncertainty, migration, extensions),
        )
        _assert_privacy(product)
        evidence = {
            "corpus": corpus_identity,
            "direct_authoring": direct,
            "extensions_sqlite": extensions,
            "installed_version": identity.get("flow_version"),
            "migration": migration,
            "no_source_fallback": True,
            "platform": platform,
            "policy_uncertainty": policy_uncertainty,
            "project": project,
        }
    finally:
        shutil.rmtree(corpus, ignore_errors=True)
    if any(probe_root.iterdir()):
        raise HarnessFailure("probe-cleanup", "workspace-residue")
    return {**evidence, "probe_workspace_cleaned": True}


def _parse(arguments: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wheel", type=Path, nargs="?")
    parser.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS)
    parser.add_argument("--expected-version")
    parser.add_argument("--pyyaml-wheel", type=Path)
    parser.add_argument("--probe", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--probe-root", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--probe-corpus", type=Path, help=argparse.SUPPRESS)
    return parser.parse_args(arguments)


def main(arguments: Sequence[str] | None = None) -> int:
    parsed = _parse(arguments)
    if parsed.probe:
        if parsed.probe_root is None or parsed.probe_corpus is None:
            return 2
        try:
            evidence = _probe_installed(parsed.probe_root, parsed.probe_corpus)
        except HarnessFailure as error:
            print(
                json.dumps(
                    {"detail": error.detail, "result": "failed", "stage": error.stage},
                    sort_keys=True,
                    separators=(",", ":"),
                ),
                file=sys.stderr,
            )
            return 1
        print(json.dumps(evidence, sort_keys=True, separators=(",", ":")))
        return 0
    try:
        if parsed.wheel is None or parsed.pyyaml_wheel is None:
            raise HarnessFailure("arguments", "wheel-and-pyyaml-wheel-required")
        wheel = _validate_wheel(parsed.wheel, stage="candidate-wheel")
        pyyaml_wheel = parsed.pyyaml_wheel.resolve()
        if not pyyaml_wheel.is_file() or pyyaml_wheel.suffix != ".whl":
            raise HarnessFailure("pyyaml-wheel", "wheel-required")
        evidence = _validate(wheel, parsed.corpus, pyyaml_wheel, parsed.expected_version)
    except HarnessFailure as error:
        print(
            json.dumps(
                {
                    "detail": error.detail,
                    "harness": "m11-corpus-wheel-v1",
                    "result": "failed",
                    "stage": error.stage,
                },
                sort_keys=True,
                separators=(",", ":"),
            ),
            file=sys.stderr,
        )
        return 1
    print(
        json.dumps(
            {"harness": "m11-corpus-wheel-v1", "result": "passed", **evidence},
            sort_keys=True,
            separators=(",", ":"),
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
