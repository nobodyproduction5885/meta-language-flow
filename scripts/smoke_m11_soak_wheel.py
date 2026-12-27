"""Run measured DF-022 soak workloads from one exact supplied Flow wheel."""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import os
import secrets
import shutil
import sqlite3
import sys
import tarfile
import tempfile
import time
import zipfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

SCRIPT_ROOT = Path(__file__).resolve().parent
if str(SCRIPT_ROOT) not in sys.path:
    sys.path.insert(0, str(SCRIPT_ROOT))

from smoke_dogfood_upgrade import (  # noqa: E402
    HarnessFailure,
    InstalledProduct,
    WheelEvidence,
    _assert_external_temporary_root,
    _assert_public_output,
    _create_product,
    _install,
    _installed_identity,
    _json_object,
    _pin_wheel,
    _pip,
    _run,
    _validate_wheel,
)
from smoke_dogfood_wheel import _LspClient, _result  # noqa: E402
from smoke_m11_corpus_wheel import DEFAULT_CORPUS, _load_corpus  # noqa: E402

CHECK_FORMAT_CYCLES = 100
PROJECT_ARTIFACT_CYCLES = 25
POLICY_CYCLES = 100
ARCHIVE_CYCLES = 50
MIGRATION_CYCLES = 50
SQLITE_EXTENSION_CYCLES = 100
LSP_REQUESTS = 500
WATCHED_REFRESHES = 50
EXTENSION_BOUNDARY_CYCLES = 10


def _timed(function: Any) -> tuple[dict[str, object], float]:
    started = time.perf_counter()
    result = function()
    return result, round(time.perf_counter() - started, 3)


def _invoke_cli(
    arguments: list[str],
    *,
    cwd: Path,
    expected: int = 0,
) -> tuple[str, str]:
    from flow import cli  # noqa: PLC0415 - probe interpreter owns the installed import

    stdout = io.StringIO()
    stderr = io.StringIO()
    previous = Path.cwd()
    returncode = 0
    try:
        os.chdir(cwd)
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            try:
                cli.main(arguments)
            except SystemExit as error:
                returncode = int(error.code or 0)
    finally:
        os.chdir(previous)
    if returncode != expected:
        label = "-".join(arguments[:2])
        raise RuntimeError(f"cli-{label}-status-{returncode}")
    return stdout.getvalue(), stderr.getvalue()


def _check_format_probe(root: Path) -> dict[str, object]:
    from flow.authoring import report_source  # noqa: PLC0415 - installed probe only
    from flow.formatter import format_source  # noqa: PLC0415 - installed probe only

    source = (root / "corpus" / "authoring" / "workspace.flow").read_text(encoding="utf-8")
    expected_report = report_source(source, file="workspace.flow").to_json()
    expected_format = format_source(source)
    maximum = max(len(expected_report.encode()), len(expected_format.encode()))
    for _ in range(CHECK_FORMAT_CYCLES):
        if report_source(source, file="workspace.flow").to_json() != expected_report:
            raise RuntimeError("check-repeat-drift")
        if (
            format_source(source) != expected_format
            or format_source(expected_format) != expected_format
        ):
            raise RuntimeError("format-repeat-drift")
    return {
        "check_cycles": CHECK_FORMAT_CYCLES,
        "format_cycles": CHECK_FORMAT_CYCLES,
        "max_output_bytes": maximum,
    }


def _project_probe(root: Path) -> dict[str, object]:
    project = root / "project"
    shutil.copytree(root / "corpus" / "canonical", project)
    (project / "workspace" / "outputs").mkdir(parents=True)
    (project / "audit-workspace" / "outputs").mkdir(parents=True)
    lock_hashes: set[str] = set()
    bundle_hashes: set[str] = set()
    maximum_artifact = 0
    for index in range(PROJECT_ARTIFACT_CYCLES):
        _invoke_cli(["project", "lock", "--format", "json"], cwd=project)
        lock = project / "flow.project.lock.json"
        lock_bytes = lock.read_bytes()
        lock_hashes.add(hashlib.sha256(lock_bytes).hexdigest())
        maximum_artifact = max(maximum_artifact, len(lock_bytes))
        bundle = project / f"cycle-{index:02d}.flowbundle"
        _invoke_cli(
            ["project", "bundle", "--output", bundle.name, "--format", "json"],
            cwd=project,
        )
        _invoke_cli(["project", "verify", bundle.name, "--format", "json"], cwd=project)
        bundle_bytes = bundle.read_bytes()
        bundle_hashes.add(hashlib.sha256(bundle_bytes).hexdigest())
        maximum_artifact = max(maximum_artifact, len(bundle_bytes))
        receipt = project / f"cycle-{index:02d}.receipt.json"
        _invoke_cli(
            [
                "run",
                "--entry",
                "main",
                "--allow-destructive",
                "--receipt",
                receipt.name,
            ],
            cwd=project,
        )
        _invoke_cli(["receipt", "verify", receipt.name, "--format", "json"], cwd=project)
        maximum_artifact = max(maximum_artifact, receipt.stat().st_size)
    if len(lock_hashes) != 1 or len(bundle_hashes) != 1:
        raise RuntimeError("project-artifact-drift")
    return {
        "bundle_cycles": PROJECT_ARTIFACT_CYCLES,
        "deterministic_bundle_hashes": len(bundle_hashes),
        "deterministic_lock_hashes": len(lock_hashes),
        "lock_cycles": PROJECT_ARTIFACT_CYCLES,
        "max_artifact_bytes": maximum_artifact,
        "receipt_cycles": PROJECT_ARTIFACT_CYCLES,
    }


def _policy_probe(root: Path) -> dict[str, object]:
    project = root / "project"
    maximum = 0
    for _ in range(POLICY_CYCLES):
        check, check_error = _invoke_cli(
            ["policy", "check", "--entry", "main", "--format", "json"],
            cwd=project,
        )
        explain, explain_error = _invoke_cli(
            ["policy", "explain", "--entry", "main", "--format", "json"],
            cwd=project,
        )
        maximum = max(
            maximum,
            len(check.encode()) + len(check_error.encode()),
            len(explain.encode()) + len(explain_error.encode()),
        )
    return {
        "check_cycles": POLICY_CYCLES,
        "explain_cycles": POLICY_CYCLES,
        "max_output_bytes": maximum,
    }


def _archive_probe(root: Path) -> dict[str, object]:  # noqa: PLR0915
    from flow import archive  # noqa: PLC0415 - installed probe only

    archive_root = root / "archives"
    archive_root.mkdir()
    maximum = 0
    for index in range(ARCHIVE_CYCLES):
        cycle = archive_root / f"cycle-{index:02d}"
        source = cycle / "source"
        source.mkdir(parents=True)
        (source / "payload.txt").write_text(f"public-{index:02d}", encoding="utf-8")
        clean = cycle / "clean.zip"
        archive.create_zip(str(clean), str(source))
        destination = cycle / "extracted"
        archive.extract_zip(str(clean), str(destination))
        if (destination / "payload.txt").read_text(encoding="utf-8") != f"public-{index:02d}":
            raise RuntimeError("archive-content")
        hostile = cycle / "hostile.zip"
        with zipfile.ZipFile(hostile, "w", compression=zipfile.ZIP_STORED) as handle:
            handle.writestr("../escape.txt", "blocked")
        try:
            archive.extract_zip(str(hostile), str(cycle / "hostile-output"))
        except archive.ArchiveError:
            pass
        else:
            raise RuntimeError("archive-hostile-accepted")
        clean_tar = cycle / "clean.tar"
        archive.create_tar(str(clean_tar), str(source), None)
        tar_destination = cycle / "extracted-tar"
        archive.extract_tar(str(clean_tar), str(tar_destination))
        if (tar_destination / "source" / "payload.txt").read_text(
            encoding="utf-8"
        ) != f"public-{index:02d}":
            raise RuntimeError("tar-content")
        hostile_tar = cycle / "hostile.tar"
        with tarfile.open(hostile_tar, "w") as handle:
            item = tarfile.TarInfo("escape-link")
            item.type = tarfile.SYMTYPE
            item.linkname = "../escape.txt"
            handle.addfile(item)
        try:
            archive.extract_tar(str(hostile_tar), str(cycle / "hostile-tar-output"))
        except archive.ArchiveError:
            pass
        else:
            raise RuntimeError("tar-hostile-accepted")

        for kind, artifact, extractor in (
            ("zip", clean, archive.extract_zip),
            ("tar", clean_tar, archive.extract_tar),
        ):
            recovery = cycle / f"recovery-{kind}"
            recovery.mkdir()
            original_rename = archive._rename_directory
            calls = 0

            def fail_publication(
                source_path: Path,
                target_path: Path,
                *,
                _rename: Any = original_rename,
            ) -> None:
                nonlocal calls
                calls += 1
                if calls == 2:
                    raise PermissionError("injected")
                _rename(source_path, target_path)

            archive._rename_directory = fail_publication
            try:
                try:
                    extractor(str(artifact), str(recovery))
                except archive.ArchiveError:
                    pass
                else:
                    raise RuntimeError(f"archive-{kind}-recovery-failure-not-rejected")
            finally:
                archive._rename_directory = original_rename
            residue = [
                path for path in cycle.iterdir() if path.name.startswith(".flow-archive-")
            ]
            if calls != 3 or not recovery.is_dir() or list(recovery.iterdir()) or residue:
                raise RuntimeError(f"archive-{kind}-recovery-residue")
        maximum = max(
            maximum,
            clean.stat().st_size,
            hostile.stat().st_size,
            clean_tar.stat().st_size,
            hostile_tar.stat().st_size,
        )
    return {
        "cycles": ARCHIVE_CYCLES,
        "max_artifact_bytes": maximum,
        "publication_recoveries": ARCHIVE_CYCLES * 2,
        "rejections": ARCHIVE_CYCLES * 2,
        "successes": ARCHIVE_CYCLES * 2,
        "tar_cycles": ARCHIVE_CYCLES,
        "zip_cycles": ARCHIVE_CYCLES,
    }


def _migration_probe(root: Path) -> dict[str, object]:
    from flow.migration import MigrationError, migrate_project  # noqa: PLC0415

    migration_root = root / "migrations"
    migration_root.mkdir()
    maximum = 0
    for index in range(MIGRATION_CYCLES):
        cycle = migration_root / f"cycle-{index:02d}"
        flows = cycle / "flows"
        flows.mkdir(parents=True)
        (flows / "main.flow").write_text('print "M11"\n', encoding="utf-8")
        legacy = cycle / "flow.json"
        legacy.write_text(
            json.dumps({"entry": "flows/main.flow", "name": f"m11-{index:02d}"}) + "\n",
            encoding="utf-8",
        )
        report = migrate_project(legacy)
        result = migrate_project(legacy, write=True)
        maximum = max(
            maximum,
            len(report.to_json().encode()),
            (cycle / "flow.toml").stat().st_size,
        )
        if result.target_path != cycle / "flow.toml":
            raise RuntimeError("migration-target")
        try:
            migrate_project(legacy, write=True)
        except MigrationError:
            pass
        else:
            raise RuntimeError("migration-replacement-accepted")
        invalid = cycle / "invalid.json"
        invalid.write_text('{"entry":"a","entry":"b"}\n', encoding="utf-8")
        try:
            migrate_project(invalid)
        except MigrationError:
            pass
        else:
            raise RuntimeError("migration-invalid-accepted")
    return {
        "cycles": MIGRATION_CYCLES,
        "failures": MIGRATION_CYCLES,
        "max_artifact_bytes": maximum,
        "refusals": MIGRATION_CYCLES,
        "successes": MIGRATION_CYCLES,
    }


def _sqlite_extension_probe(root: Path) -> dict[str, object]:
    from flow.extensions.sqlite import (  # noqa: PLC0415 - installed probe only
        EXTENSION,
        execute,
        query,
        transaction,
    )

    sqlite_root = root / "sqlite"
    sqlite_root.mkdir()
    database = sqlite_root / "m11.sqlite"
    execute(database, "CREATE TABLE item (id INTEGER PRIMARY KEY, value TEXT)")
    manifest = EXTENSION.manifest().to_dict()
    for index in range(SQLITE_EXTENSION_CYCLES):
        if EXTENSION.manifest().to_dict() != manifest:
            raise RuntimeError("extension-manifest-drift")
        execute(database, "INSERT INTO item (value) VALUES (?)", [f"public-{index:03d}"])
        rows = query(database, "SELECT value FROM item WHERE id = ?", [index + 1])
        if rows != [{"value": f"public-{index:03d}"}]:
            raise RuntimeError("sqlite-query")
        try:
            transaction(
                database,
                [
                    {"sql": "INSERT INTO item (value) VALUES (?)", "params": ["rollback"]},
                    {"sql": "INSERT INTO missing(value) VALUES (?)", "params": ["blocked"]},
                ],
            )
        except sqlite3.Error:
            pass
        else:
            raise RuntimeError("sqlite-rollback-failure-not-raised")
        rollback_rows = query(database, "SELECT value FROM item WHERE value = ?", ["rollback"])
        if rollback_rows:
            raise RuntimeError("sqlite-rollback-row-retained")
    execute(database, "DROP TABLE item")
    database.unlink()
    sidecars = [path.name for path in sqlite_root.iterdir()]
    if sidecars:
        raise RuntimeError("sqlite-sidecar-residue")
    return {
        "cycles": SQLITE_EXTENSION_CYCLES,
        "manifest_deterministic": True,
        "rollback_cycles": SQLITE_EXTENSION_CYCLES,
        "sidecar_residue": 0,
    }


def _extension_boundary_probe(root: Path) -> dict[str, object]:  # noqa: PLR0912, PLR0915
    extension_root = root / "corpus" / "extensions"
    source = extension_root / "use_data.flow"
    lock = extension_root / "soak.extensions.lock.json"
    marker = extension_root / "soak-import.marker"
    module_name = "m11_data_extension"
    existing_path = os.environ.get("PYTHONPATH")
    prior_marker = os.environ.get("FLOW_M11_EXTENSION_IMPORT_MARKER")
    os.environ["PYTHONPATH"] = (
        str(extension_root)
        if not existing_path
        else str(extension_root) + os.pathsep + existing_path
    )
    os.environ["FLOW_M11_EXTENSION_IMPORT_MARKER"] = str(marker)
    sys.path.insert(0, str(extension_root))
    common = ["--extension", module_name, "--lockfile", str(lock)]
    static_commands = 0
    executions = 0
    try:
        _invoke_cli(
            ["extensions", "lock", "--extension", module_name, "--lockfile", str(lock)],
            cwd=extension_root,
        )
        marker.unlink(missing_ok=True)
        for _ in range(EXTENSION_BOUNDARY_CYCLES):
            sys.modules.pop(module_name, None)
            for command in ("inspect", "plan", "run"):
                arguments = [command, str(source)]
                if command == "run":
                    arguments.extend(["--dry-run", "--format", "json"])
                else:
                    arguments.extend(["--format", "json"])
                _invoke_cli([*arguments, *common], cwd=extension_root)
                static_commands += 1
            if marker.exists() or module_name in sys.modules:
                raise RuntimeError("extension-static-import")
            sys.modules.pop(module_name, None)
            stdout, _stderr = _invoke_cli(
                ["run", str(source), *common], cwd=extension_root
            )
            executions += 1
            if stdout.strip() != "m11:public" or not marker.is_file():
                raise RuntimeError("extension-explicit-execution")
            marker.unlink()
            sys.modules.pop(module_name, None)
            shutil.rmtree(extension_root / "__pycache__", ignore_errors=True)
    finally:
        sys.modules.pop(module_name, None)
        marker.unlink(missing_ok=True)
        shutil.rmtree(extension_root / "__pycache__", ignore_errors=True)
        if sys.path and sys.path[0] == str(extension_root):
            sys.path.pop(0)
        if existing_path is None:
            os.environ.pop("PYTHONPATH", None)
        else:
            os.environ["PYTHONPATH"] = existing_path
        if prior_marker is None:
            os.environ.pop("FLOW_M11_EXTENSION_IMPORT_MARKER", None)
        else:
            os.environ["FLOW_M11_EXTENSION_IMPORT_MARKER"] = prior_marker
    if marker.exists() or (extension_root / "__pycache__").exists():
        raise RuntimeError("extension-boundary-residue")
    return {
        "execution_imports": executions,
        "iterations": EXTENSION_BOUNDARY_CYCLES,
        "private_marker_escapes": 0,
        "static_no_import_commands": static_commands,
    }


def _lsp_probe(product: InstalledProduct, root: Path) -> dict[str, object]:
    project = root / "project"
    document = project / "flows" / "main.flow"
    original = document.read_bytes()
    marker = project / "lsp-executed.txt"
    source = original + b'write("lsp-executed.txt", "must-not-run")\n'
    watched_sent = 0
    watched_verified = 0
    completed_requests = 0
    sessions = (200, 200, 100)
    manifest = project / "flow.toml"
    manifest_original = manifest.read_bytes()
    manifest_invalid = manifest_original + b"\ninvalid = [\n"
    watched_state_invalid = False
    for session_index, request_count in enumerate(sessions):
        client = _LspClient(product, project, f"M11-soak-lsp-{session_index}")
        try:
            _result(
                client.request("initialize", {"rootUri": project.as_uri()}),
                f"M11-lsp-init-{session_index}",
            )
            client.notify("initialized", {})
            client.notify(
                "textDocument/didOpen",
                {
                    "textDocument": {
                        "languageId": "flow",
                        "text": source.decode("utf-8"),
                        "uri": document.resolve().as_uri(),
                        "version": 1,
                    }
                },
            )
            prior_publication = client.publication()
            prior_diagnostics = json.dumps(
                prior_publication.get("params", {}).get("diagnostics", []), sort_keys=True
            )
            params = {
                "position": {"character": 2, "line": 2},
                "textDocument": {"uri": document.resolve().as_uri()},
            }
            manifest_uri = (project / "flow.toml").resolve().as_uri()
            for index in range(request_count):
                method = (
                    "textDocument/hover" if index % 2 == 0 else "textDocument/completion"
                )
                _result(
                    client.request(method, params),
                    f"M11-lsp-{session_index}-{index}",
                )
                completed_requests += 1
                if (index + 1) % 10 == 0:
                    watched_state_invalid = not watched_state_invalid
                    manifest.write_bytes(
                        manifest_invalid if watched_state_invalid else manifest_original
                    )
                    client.notify(
                        "workspace/didChangeWatchedFiles",
                        {"changes": [{"type": 2, "uri": manifest_uri}]},
                    )
                    watched_sent += 1
                    publication = client.publication()
                    diagnostics = json.dumps(
                        publication.get("params", {}).get("diagnostics", []), sort_keys=True
                    )
                    if diagnostics == prior_diagnostics:
                        raise RuntimeError("lsp-watched-outcome-not-observed")
                    prior_diagnostics = diagnostics
                    watched_verified += 1
            client.stop()
        finally:
            client.abort(prior=sys.exception())
    manifest.write_bytes(manifest_original)
    if (
        watched_sent != WATCHED_REFRESHES
        or watched_verified != WATCHED_REFRESHES
        or marker.exists()
        or document.read_bytes() != original
        or manifest.read_bytes() != manifest_original
    ):
        raise RuntimeError("lsp-state-or-refresh")
    if completed_requests != LSP_REQUESTS:
        raise RuntimeError("lsp-request-count")
    return {
        "owned_processes_reaped": len(sessions),
        "requests": completed_requests,
        "static_execution": False,
        "watched_notifications_sent": watched_sent,
        "watched_refreshes_verified": watched_verified,
    }


def _probe(root: Path, corpus: Path) -> dict[str, object]:
    soak_root = root / "soak"
    soak_root.mkdir()
    shutil.copytree(corpus, soak_root / "corpus")
    groups: dict[str, object] = {}
    durations: dict[str, float] = {}
    for name, function in (
        ("check_format", lambda: _check_format_probe(soak_root)),
        ("project_artifacts", lambda: _project_probe(soak_root)),
        ("policy", lambda: _policy_probe(soak_root)),
        ("archives", lambda: _archive_probe(soak_root)),
        ("migration", lambda: _migration_probe(soak_root)),
        ("sqlite_extension", lambda: _sqlite_extension_probe(soak_root)),
        ("extension_boundary", lambda: _extension_boundary_probe(soak_root)),
    ):
        groups[name], durations[name] = _timed(function)
    product = InstalledProduct(
        root=Path(sys.prefix),
        workspace=root,
        environment=dict(os.environ),
        secret_marker=os.environ.get("FLOW_DOGFOOD_SECRET", "m11-probe"),
    )
    groups["lsp"], durations["lsp"] = _timed(lambda: _lsp_probe(product, soak_root))
    generated_files = [path for path in soak_root.rglob("*") if path.is_file()]
    generated_bytes = sum(path.stat().st_size for path in generated_files)
    maximum_file = max((path.stat().st_size for path in generated_files), default=0)
    shutil.rmtree(soak_root)
    if soak_root.exists():
        raise RuntimeError("soak-root-remained")
    return {
        "durations_seconds": durations,
        "generated_bytes_before_cleanup": generated_bytes,
        "generated_files_before_cleanup": len(generated_files),
        "groups": groups,
        "max_file_bytes": maximum_file,
        "residue_count": 0,
    }


def _controller(
    wheel: WheelEvidence,
    corpus_source: Path,
    pyyaml_wheel: Path,
    expected_version: str | None,
) -> dict[str, object]:
    _load_corpus(corpus_source)
    temporary_path: Path | None = None
    with tempfile.TemporaryDirectory(prefix="flow-m11-soak-") as temporary:
        temporary_path = Path(temporary).resolve()
        _assert_external_temporary_root(temporary_path)
        product = _create_product(temporary_path, f"m11-soak-secret-{secrets.token_hex(12)}")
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
        completed = _run(
            "soak-probe",
            [
                str(product.python),
                str(Path(__file__).resolve()),
                "--probe",
                "--probe-root",
                str(product.workspace),
                "--probe-corpus",
                str(corpus),
            ],
            cwd=product.workspace,
            environment=product.environment,
            timeout=900,
            secret_marker=product.secret_marker,
        )
        evidence = _json_object("soak-probe", completed.stdout)
        _pip(product, "pip-check", "check")
        result = {
            **evidence,
            "installed_version": version,
            "pip_check": True,
            "wheel": {
                "filename": wheel.filename,
                "sha256": wheel.sha256,
                "size": wheel.size,
            },
        }
    if temporary_path is None or temporary_path.exists():
        raise HarnessFailure("cleanup", "temporary-workspace-remained")
    return {**result, "temporary_workspace_removed": True}


def _parse(arguments: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wheel", type=Path, nargs="?")
    parser.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS)
    parser.add_argument("--expected-version")
    parser.add_argument("--probe", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--pyyaml-wheel", type=Path)
    parser.add_argument("--probe-root", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--probe-corpus", type=Path, help=argparse.SUPPRESS)
    return parser.parse_args(arguments)


def main(arguments: Sequence[str] | None = None) -> int:
    parsed = _parse(arguments)
    if parsed.probe:
        if parsed.probe_root is None or parsed.probe_corpus is None:
            return 2
        print(json.dumps(_probe(parsed.probe_root, parsed.probe_corpus), sort_keys=True,
                         separators=(",", ":")))
        return 0
    try:
        if parsed.wheel is None or parsed.pyyaml_wheel is None:
            raise HarnessFailure("arguments", "wheel-and-pyyaml-wheel-required")
        wheel = _validate_wheel(parsed.wheel, stage="candidate-wheel")
        pyyaml_wheel = parsed.pyyaml_wheel.resolve()
        if not pyyaml_wheel.is_file() or pyyaml_wheel.suffix != ".whl":
            raise HarnessFailure("pyyaml-wheel", "wheel-required")
        evidence = _controller(wheel, parsed.corpus, pyyaml_wheel, parsed.expected_version)
    except HarnessFailure as error:
        print(
            json.dumps(
                {
                    "detail": error.detail,
                    "harness": "m11-soak-wheel-v1",
                    "result": "failed",
                    "stage": error.stage,
                },
                sort_keys=True,
                separators=(",", ":"),
            ),
            file=sys.stderr,
        )
        return 1
    print(json.dumps({"harness": "m11-soak-wheel-v1", "result": "passed", **evidence},
                     sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
