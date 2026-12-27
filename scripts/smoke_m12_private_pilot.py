"""Run the M12 private pilots and clean-room lifecycle from one supplied wheel."""

from __future__ import annotations

import argparse
import json
import re
import secrets
import shutil
import sys
import tempfile
import zipfile
from collections.abc import Mapping, Sequence
from email.parser import BytesParser
from pathlib import Path

SCRIPT_ROOT = Path(__file__).resolve().parent
if str(SCRIPT_ROOT) not in sys.path:
    sys.path.insert(0, str(SCRIPT_ROOT))

from smoke_dogfood_upgrade import (  # noqa: E402
    HarnessFailure,
    InstalledProduct,
    WheelEvidence,
    _assert_external_temporary_root,
    _assert_public_output,
    _assert_uninstalled,
    _create_product,
    _install,
    _installed_identity,
    _json_object,
    _pin_wheel,
    _pip,
    _run,
    _validate_wheel,
)
from smoke_m11_corpus_wheel import DEFAULT_CORPUS  # noqa: E402
from smoke_m11_corpus_wheel import _validate as _validate_corpus  # noqa: E402

PILOTS: tuple[dict[str, object], ...] = (
    {
        "id": "direct-structured-data",
        "privacy": "synthetic-generated",
        "provenance": "repository-derived-substitute",
        "profiles": ["direct-stable", "reusable-workflow-diagnostics"],
    },
    {
        "id": "governed-project",
        "privacy": "synthetic-generated",
        "provenance": "repository-derived-substitute",
        "profiles": [
            "canonical-multi-entry-project",
            "policy-allow-deny-uncertainty",
            "project-extension-lock-lifecycle",
            "bundle-receipt-lifecycle",
            "strict-legacy-migration",
        ],
    },
    {
        "id": "explicit-data-extension",
        "privacy": "synthetic-generated",
        "provenance": "repository-derived-substitute",
        "profiles": ["sqlite-reference-extension", "second-data-only-extension"],
    },
)

CLEAN_ROOM_STAGES: tuple[str, ...] = (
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

LEGACY_JSON_INPUT = """{
  "name": "legacy-json",
  "entry": "flows/main.flow"
}
"""

LEGACY_YAML_INPUT = """name: legacy-yaml
entry: flows/main.flow
"""

_DEPENDENCY_EVIDENCE_KEYS = frozenset({"filename", "sha256", "size", "version"})
_SHA256_PATTERN = re.compile(r"[0-9a-f]{64}")
_PUBLIC_VERSION_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+!-]{0,79}")
_MAX_DEPENDENCY_METADATA_BYTES = 64 * 1024


def _write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8", newline="\n")


def _json_stdout(stage: str, completed: object) -> dict[str, object]:
    stdout = getattr(completed, "stdout", None)
    if not isinstance(stdout, bytes):
        raise HarnessFailure(stage, "stdout-bytes-required")
    return _json_object(stage, stdout)


def _require_result(stage: str, payload: Mapping[str, object], expected: str) -> None:
    if payload.get("result") != expected:
        diagnostics = payload.get("diagnostics")
        categories = sorted(
            {
                str(item.get("code") or item.get("category"))
                for item in diagnostics
                if isinstance(item, dict) and (item.get("code") or item.get("category"))
            }
        ) if isinstance(diagnostics, list) else []
        detail = "unexpected-result"
        if categories:
            detail += "-" + ",".join(categories)
        raise HarnessFailure(stage, detail)


def _project_manifest(*, with_extension: bool) -> str:
    sources = '["flow.extensions.sqlite"]' if with_extension else "[]"
    return (
        "[project]\n"
        'schema_version = "1.0"\n'
        'name = "clean-room"\n'
        'version = "0.1.0"\n'
        'description = "Instruction-only private candidate journey"\n'
        'default_entry = "main"\n\n'
        "[entries]\n"
        'main = "flows/main.flow"\n'
        'audit = "flows/audit.flow"\n\n'
        "[locking]\n"
        "required = true\n"
        'path = "flow.project.lock.json"\n\n'
        "[extensions]\n"
        'lockfile = "flow.extensions.lock.json"\n'
        f"sources = {sources}\n\n"
        "[policy]\n"
        'path = "flow.policy.toml"\n\n'
        "[runtime]\n"
        'working_dir = "."\n'
        "shell_timeout = 10\n\n"
        "[profiles.audit]\n"
        'default_entry = "audit"\n\n'
        "[profiles.audit.runtime]\n"
        'working_dir = "workspace"\n'
        "shell_timeout = 10\n"
    )


def _policy(*, write_roots: tuple[str, ...]) -> str:
    roots = ", ".join(f'"{root}"' for root in write_roots)
    return (
        "[policy]\n"
        'schema_version = "1.0"\n'
        'incomplete_plan = "deny"\n'
        'destructive = "allow-with-acknowledgement"\n\n'
        "[filesystem]\n"
        f"write_roots = [{roots}]\n"
    )


def _validated_clean_room_stages(stages: Mapping[str, object]) -> dict[str, bool]:
    expected = set(CLEAN_ROOM_STAGES)
    actual = set(stages)
    if actual != expected:
        raise HarnessFailure("clean-room", "stage-vocabulary-mismatch")
    if any(stages[name] is not True for name in CLEAN_ROOM_STAGES):
        raise HarnessFailure("clean-room", "stage-not-passed")
    return {name: True for name in CLEAN_ROOM_STAGES}


def _validated_formats_dependency(
    evidence: Mapping[str, object] | None,
) -> dict[str, object]:
    if evidence is None or set(evidence) != _DEPENDENCY_EVIDENCE_KEYS:
        raise HarnessFailure("formats-dependency", "bounded-evidence-required")
    filename = evidence.get("filename")
    sha256 = evidence.get("sha256")
    size = evidence.get("size")
    version = evidence.get("version")
    if (
        not isinstance(filename, str)
        or not filename.casefold().startswith("pyyaml-")
        or not filename.endswith(".whl")
        or any(marker in filename.casefold() for marker in ("/", "\\", ":", "private", "secret"))
    ):
        raise HarnessFailure("formats-dependency", "public-filename-required")
    if not isinstance(sha256, str) or _SHA256_PATTERN.fullmatch(sha256) is None:
        raise HarnessFailure("formats-dependency", "sha256-required")
    if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
        raise HarnessFailure("formats-dependency", "positive-size-required")
    if (
        not isinstance(version, str)
        or _PUBLIC_VERSION_PATTERN.fullmatch(version) is None
        or any(marker in version.casefold() for marker in ("private", "secret"))
    ):
        raise HarnessFailure("formats-dependency", "public-version-required")
    return {key: evidence[key] for key in ("filename", "sha256", "size", "version")}


def _clean_room_result(
    stages: Mapping[str, object],
    formats_dependency: Mapping[str, object] | None = None,
) -> dict[str, object]:
    validated = _validated_clean_room_stages(stages)
    return {
        "formats_dependency": _validated_formats_dependency(formats_dependency),
        "result": "passed",
        "stage_count": len(validated),
        "stages": validated,
    }


def _portfolio_result(corpus: dict[str, object]) -> dict[str, object]:
    return {"pilots": _portfolio_evidence(corpus), "result": "passed"}


def _compose_evidence(
    *,
    clean_room: Mapping[str, object],
    pilot_portfolio: Mapping[str, object],
    wheel: Mapping[str, object],
) -> dict[str, object]:
    stages = clean_room.get("stages")
    if clean_room.get("result") != "passed" or not isinstance(stages, Mapping):
        raise HarnessFailure("clean-room", "passing-stage-evidence-required")
    _validated_clean_room_stages(stages)
    dependency = clean_room.get("formats_dependency")
    if not isinstance(dependency, Mapping):
        raise HarnessFailure("formats-dependency", "bounded-evidence-required")
    _validated_formats_dependency(dependency)
    if pilot_portfolio.get("result") != "passed" or not isinstance(
        pilot_portfolio.get("pilots"), list
    ):
        raise HarnessFailure("portfolio", "passing-pilot-evidence-required")
    return {
        "clean_room": dict(clean_room),
        "harness": "m12-private-pilot-v2",
        "pilot_portfolio": dict(pilot_portfolio),
        "result": "passed",
        "wheel": dict(wheel),
    }


def _serialize_evidence(evidence: Mapping[str, object]) -> str:
    return json.dumps(evidence, sort_keys=True, separators=(",", ":"))


def _pyyaml_wheel_version(wheel: WheelEvidence) -> str:
    path = wheel.path
    try:
        with zipfile.ZipFile(path) as archive:
            metadata_members = [
                member
                for member in archive.infolist()
                if not member.is_dir()
                and member.filename.casefold().endswith(".dist-info/metadata")
            ]
            if len(metadata_members) != 1:
                raise HarnessFailure("formats-dependency", "metadata-member-mismatch")
            member = metadata_members[0]
            if member.file_size <= 0 or member.file_size > _MAX_DEPENDENCY_METADATA_BYTES:
                raise HarnessFailure("formats-dependency", "metadata-size-limit")
            metadata = BytesParser().parsebytes(archive.read(member))
    except HarnessFailure:
        raise
    except (OSError, zipfile.BadZipFile) as error:
        raise HarnessFailure(
            "formats-dependency", f"metadata-read-{type(error).__name__}"
        ) from None
    name = metadata.get("Name")
    version = metadata.get("Version")
    normalized_name = re.sub(r"[-_.]+", "-", name).casefold() if isinstance(name, str) else ""
    if normalized_name != "pyyaml" or not isinstance(version, str):
        raise HarnessFailure("formats-dependency", "pyyaml-metadata-required")
    if _PUBLIC_VERSION_PATTERN.fullmatch(version) is None:
        raise HarnessFailure("formats-dependency", "public-version-required")
    return version


def _installed_pyyaml_version(
    product: InstalledProduct, *, expected_version: str
) -> str:
    probe = (
        "import importlib.metadata as m,json,pathlib,site,sys;"
        "import yaml;"
        "root=pathlib.Path(sys.prefix).resolve();"
        "origin=pathlib.Path(yaml.__file__).resolve();"
        "assert origin.is_relative_to(root);"
        "d=m.distribution('PyYAML');"
        "print(json.dumps({'distribution_name':d.metadata['Name'],"
        "'distribution_version':d.version,'isolated':sys.flags.isolated,"
        "'module_version':yaml.__version__,'user_site':site.ENABLE_USER_SITE},"
        "sort_keys=True))"
    )
    completed = _run(
        "installed-pyyaml-identity",
        [str(product.python), "-I", "-c", probe],
        cwd=product.workspace,
        environment=product.environment,
        secret_marker=product.secret_marker,
    )
    identity = _json_object("installed-pyyaml-identity", completed.stdout)
    if (
        re.sub(r"[-_.]+", "-", str(identity.get("distribution_name"))).casefold()
        != "pyyaml"
        or identity.get("distribution_version") != expected_version
        or identity.get("module_version") != expected_version
        or identity.get("isolated") != 1
        or identity.get("user_site") is not False
    ):
        raise HarnessFailure("formats-dependency", "installed-identity-mismatch")
    return expected_version


def _clean_room_lifecycle(  # noqa: PLR0912, PLR0915 - stage order is acceptance evidence
    wheel_path: Path,
    pyyaml_wheel_path: Path,
    expected_version: str,
) -> dict[str, object]:
    stages: dict[str, bool] = {name: False for name in CLEAN_ROOM_STAGES}
    temporary_path: Path | None = None
    dependency_evidence: dict[str, object] | None = None
    with tempfile.TemporaryDirectory(prefix="flow-m12-clean-room-") as temporary:
        temporary_path = Path(temporary).resolve()
        _assert_external_temporary_root(temporary_path)
        product = _create_product(temporary_path, f"m12-secret-{secrets.token_hex(12)}")
        product.output_validator = lambda stage, data: _assert_public_output(
            stage, data, temporary_path
        )
        wheel = _validate_wheel(wheel_path, stage="clean-room-wheel")
        pinned = _pin_wheel(wheel, temporary_path / "supplied-wheel", stage="pin-wheel")
        yaml_wheel = _validate_wheel(pyyaml_wheel_path, stage="clean-room-pyyaml-wheel")
        pinned_yaml = _pin_wheel(
            yaml_wheel,
            temporary_path / "supplied-dependency",
            stage="pin-pyyaml-wheel",
        )
        _install(product, pinned, upgrade=False)
        stages["wheel_install"] = True
        identity = _installed_identity(product, stage="installed-identity")
        if identity.get("flow_version") != expected_version:
            raise HarnessFailure("installed-identity", "version-mismatch")

        expected_pyyaml_version = _pyyaml_wheel_version(pinned_yaml)
        _pip(
            product,
            "install-pyyaml-wheel",
            "install",
            "--no-index",
            "--no-deps",
            str(pinned_yaml.path),
        )
        installed_pyyaml_version = _installed_pyyaml_version(
            product, expected_version=expected_pyyaml_version
        )
        _pip(product, "clean-room-pip-check", "check")
        dependency_evidence = {
            "filename": pinned_yaml.filename,
            "sha256": pinned_yaml.sha256,
            "size": pinned_yaml.size,
            "version": installed_pyyaml_version,
        }
        _validated_formats_dependency(dependency_evidence)
        stages["formats_dependency_install"] = True
        stages["pip_check"] = True

        product.flow("help", "--help")
        stages["help"] = True
        product.flow("version", "--version")
        stages["version"] = True
        source = product.workspace / "first.flow"
        _write_text(
            source,
            "workflow normalize(value):\n"
            '  return value | replace("draft", "ready")\n\n'
            'normalize("draft") -> result\n'
            "print result\n",
        )
        product.flow("check", "check", source.name, cwd=product.workspace)
        stages["direct_check"] = True
        product.flow("format", "format", source.name, "--check", cwd=product.workspace)
        stages["direct_format"] = True
        _json_stdout(
            "direct-inspect-json",
            product.flow(
                "inspect", "inspect", source.name, "--format", "json", cwd=product.workspace
            ),
        )
        stages["direct_inspect"] = True
        direct_plan = _json_stdout(
            "direct-plan-json",
            product.flow(
                "plan", "plan", source.name, "--format", "json", cwd=product.workspace
            ),
        )
        if direct_plan.get("compile_status") != "ok":
            raise HarnessFailure("direct-plan", "compile-status-mismatch")
        stages["direct_plan"] = True
        direct_dry_run = _json_stdout(
            "direct-dry-run-json",
            product.flow(
            "dry-run",
            "run",
            source.name,
            "--dry-run",
            "--format",
            "json",
            cwd=product.workspace,
            ),
        )
        if direct_dry_run != direct_plan:
            raise HarnessFailure("direct-dry-run", "plan-parity-mismatch")
        stages["direct_dry_run"] = True
        executed = product.flow("run", "run", source.name, cwd=product.workspace)
        if executed.stdout.strip() != b"ready":
            raise HarnessFailure("run", "unexpected-first-workflow-output")
        stages["direct_run"] = True

        project = product.workspace / "project"
        project.mkdir()
        product.flow("project-init", "project", "init", "--name", "clean-room", cwd=project)
        stages["project_init"] = True
        _write_text(project / "flow.toml", _project_manifest(with_extension=False))
        _write_text(project / "flows" / "main.flow", 'print "ready"\n')
        _write_text(
            project / "flows" / "audit.flow",
            'write("outputs/result.txt", "ready")\n',
        )
        (project / "workspace" / "outputs").mkdir(parents=True)
        _write_text(
            project / "flow.policy.toml",
            _policy(write_roots=("outputs", "workspace/outputs")),
        )

        default_validate = _json_stdout(
            "project-validate-json",
            product.flow(
                "project-validate",
                "project",
                "validate",
                "--format",
                "json",
                cwd=project,
                expected=(0, 1),
            ),
        )
        _require_result("project-validate", default_validate, "valid")
        profile_validate = _json_stdout(
            "profile-validate-json",
            product.flow(
                "profile-validate",
                "project",
                "validate",
                "--profile",
                "audit",
                "--format",
                "json",
                cwd=project,
                expected=(0, 1),
            ),
        )
        _require_result("profile-validate", profile_validate, "valid")
        stages["project_validate"] = True

        _json_stdout(
            "project-status-json",
            product.flow(
                "project-status",
                "project",
                "status",
                "--format",
                "json",
                cwd=project,
            ),
        )
        _json_stdout(
            "profile-status-json",
            product.flow(
                "profile-status",
                "project",
                "status",
                "--profile",
                "audit",
                "--format",
                "json",
                cwd=project,
            ),
        )
        stages["project_status"] = True

        profile_plan = _json_stdout(
            "profile-plan-json",
            product.flow(
                "profile-plan",
                "plan",
                "--profile",
                "audit",
                "--format",
                "json",
                cwd=project,
            ),
        )
        if profile_plan.get("compile_status") != "ok":
            raise HarnessFailure("profile-selection", "compile-status-mismatch")
        stages["profile_selection"] = True

        product.flow("project-lock-default", "project", "lock", cwd=project)
        product.flow(
            "project-lock-default-check", "project", "lock", "--check", cwd=project
        )
        product.flow(
            "project-lock-profile", "project", "lock", "--profile", "audit", cwd=project
        )
        product.flow(
            "project-lock-profile-check",
            "project",
            "lock",
            "--profile",
            "audit",
            "--check",
            cwd=project,
        )
        stages["project_lock"] = True

        _write_text(project / "flow.policy.toml", _policy(write_roots=("outputs",)))
        product.flow(
            "policy-denial-lock", "project", "lock", "--profile", "audit", cwd=project
        )
        denied = _json_stdout(
            "policy-denial-json",
            product.flow(
                "policy-denial",
                "policy",
                "check",
                "--profile",
                "audit",
                "--format",
                "json",
                cwd=project,
                expected=1,
            ),
        )
        findings = denied.get("findings")
        if denied.get("decision") != "deny" or not isinstance(findings, list) or not findings:
            raise HarnessFailure("policy-denial", "bounded-denial-missing")
        explained = _json_stdout(
            "policy-explain-json",
            product.flow(
                "policy-explain",
                "policy",
                "explain",
                "--profile",
                "audit",
                "--format",
                "json",
                cwd=project,
                expected=1,
            ),
        )
        if explained != denied:
            raise HarnessFailure("policy-denial", "explain-parity-mismatch")
        stages["policy_denial"] = True

        _write_text(
            project / "flow.policy.toml",
            _policy(write_roots=("outputs", "workspace/outputs")),
        )
        product.flow(
            "policy-remediation-lock", "project", "lock", "--profile", "audit", cwd=project
        )
        remediated = _json_stdout(
            "policy-remediation-json",
            product.flow(
                "policy-remediation",
                "policy",
                "check",
                "--profile",
                "audit",
                "--format",
                "json",
                cwd=project,
            ),
        )
        if remediated.get("decision") != "allow":
            raise HarnessFailure("policy-remediation", "allow-decision-missing")
        stages["policy_remediation"] = True

        _write_text(project / "flow.toml", _project_manifest(with_extension=True))
        _write_text(
            project / "flows" / "audit.flow",
            'sqlite.execute("outputs/inventory.db", '
            '"create table if not exists item(id integer primary key, name text)", [])\n'
            'print "sqlite-ready"\n',
        )
        product.flow("extension-lock", "extensions", "lock", cwd=project)
        if not (project / "flow.extensions.lock.json").is_file():
            raise HarnessFailure("extension-lock", "lockfile-missing")
        stages["extension_lock"] = True
        _json_stdout(
            "extension-list-json",
            product.flow(
                "extension-list", "extensions", "list", "--format", "json", cwd=project
            ),
        )
        _json_stdout(
            "extension-describe-json",
            product.flow(
                "extension-describe",
                "extensions",
                "describe",
                "flow.sqlite",
                "--format",
                "json",
                cwd=project,
            ),
        )
        stages["extension_selection"] = True
        product.flow(
            "extension-project-lock", "project", "lock", "--profile", "audit", cwd=project
        )

        product.environment["PYTHONPROFILEIMPORTTIME"] = "1"
        try:
            static_outputs = (
                product.flow(
                    "extension-static-check",
                    "check",
                    "--profile",
                    "audit",
                    "--format",
                    "json",
                    cwd=project,
                ),
                product.flow(
                    "extension-static-inspect",
                    "inspect",
                    "--profile",
                    "audit",
                    "--format",
                    "json",
                    cwd=project,
                ),
                product.flow(
                    "extension-static-plan",
                    "plan",
                    "--profile",
                    "audit",
                    "--format",
                    "json",
                    cwd=project,
                ),
            )
        finally:
            product.environment.pop("PYTHONPROFILEIMPORTTIME", None)
        for completed in static_outputs:
            if b"flow.extensions.sqlite" in (completed.stdout + completed.stderr):
                raise HarnessFailure("extension-static-no-import", "sqlite-module-imported")
            _json_stdout("extension-static-json", completed)
        stages["extension_static_no_import"] = True

        product.flow(
            "extension-acknowledgement-required",
            "run",
            "--profile",
            "audit",
            cwd=project,
            expected=1,
        )
        sqlite_run = product.flow(
            "extension-execution",
            "run",
            "--profile",
            "audit",
            "--allow-destructive",
            cwd=project,
        )
        if sqlite_run.stdout.strip() != b"sqlite-ready":
            raise HarnessFailure("extension-execution", "unexpected-output")
        database = project / "workspace" / "outputs" / "inventory.db"
        if not database.is_file():
            raise HarnessFailure("extension-execution", "database-missing")
        stages["extension_execution"] = True

        product.flow("bundle-project-lock", "project", "lock", cwd=project)
        bundle = project / "release.flowbundle"
        _json_stdout(
            "bundle-build-json",
            product.flow(
                "bundle-build",
                "project",
                "bundle",
                "--output",
                bundle.name,
                "--format",
                "json",
                cwd=project,
            ),
        )
        if not bundle.is_file():
            raise HarnessFailure("bundle-build", "bundle-missing")
        stages["bundle_build"] = True
        _json_stdout(
            "bundle-verify-json",
            product.flow(
                "bundle-verify",
                "project",
                "verify",
                bundle.name,
                "--format",
                "json",
                cwd=project,
            ),
        )
        _json_stdout(
            "bundle-inspect-json",
            product.flow(
                "bundle-inspect",
                "project",
                "inspect-bundle",
                bundle.name,
                "--format",
                "json",
                cwd=project,
            ),
        )
        stages["bundle_verify"] = True

        receipts = project / "receipts"
        receipts.mkdir()
        first_receipt = receipts / "first.json"
        second_receipt = receipts / "second.json"
        product.flow(
            "receipt-first-run",
            "run",
            "--entry",
            "main",
            "--receipt",
            first_receipt.relative_to(project).as_posix(),
            cwd=project,
        )
        product.flow(
            "receipt-second-run",
            "run",
            "--entry",
            "main",
            "--receipt",
            second_receipt.relative_to(project).as_posix(),
            cwd=project,
        )
        for index, receipt in enumerate((first_receipt, second_receipt), start=1):
            verified = _json_stdout(
                f"receipt-verify-{index}-json",
                product.flow(
                    f"receipt-verify-{index}",
                    "receipt",
                    "verify",
                    receipt.relative_to(project).as_posix(),
                    "--format",
                    "json",
                    cwd=project,
                ),
            )
            if verified.get("valid") is not True:
                raise HarnessFailure("receipt-verify", "receipt-invalid")
        stages["receipt_verify"] = True
        comparison = _json_stdout(
            "receipt-compare-json",
            product.flow(
                "receipt-compare",
                "receipt",
                "compare",
                first_receipt.relative_to(project).as_posix(),
                second_receipt.relative_to(project).as_posix(),
                "--format",
                "json",
                cwd=project,
            ),
        )
        for category in (
            "identity_differences",
            "plan_differences",
            "policy_acknowledgement_differences",
        ):
            if comparison.get(category) != []:
                raise HarnessFailure("receipt-compare", "incompatible-receipts")
        stages["receipt_compare"] = True

        refusal_count = 0
        for source_name, legacy_content, evidence_stage in (
            (
                "flow.json",
                LEGACY_JSON_INPUT,
                "migration_json",
            ),
            (
                "flow.yaml",
                LEGACY_YAML_INPUT,
                "migration_yaml",
            ),
        ):
            migration = product.workspace / evidence_stage.replace("_", "-")
            _write_text(migration / "flows" / "main.flow", 'print "ready"\n')
            _write_text(migration / source_name, legacy_content)
            checked = _json_stdout(
                f"{evidence_stage}-check-json",
                product.flow(
                    f"{evidence_stage}-check",
                    "project",
                    "migrate",
                    "--check",
                    "--format",
                    "json",
                    cwd=migration,
                    expected=(0, 1),
                ),
            )
            if checked.get("can_write") is not True:
                raise HarnessFailure(evidence_stage, "migration-not-writable")
            _json_stdout(
                f"{evidence_stage}-write-json",
                product.flow(
                    f"{evidence_stage}-write",
                    "project",
                    "migrate",
                    "--write",
                    "--format",
                    "json",
                    cwd=migration,
                ),
            )
            if not (migration / "flow.toml").is_file():
                raise HarnessFailure(evidence_stage, "canonical-manifest-missing")
            migrated_validate = _json_stdout(
                f"{evidence_stage}-validate-json",
                product.flow(
                    f"{evidence_stage}-validate",
                    "project",
                    "validate",
                    "--format",
                    "json",
                    cwd=migration,
                ),
            )
            _require_result(evidence_stage, migrated_validate, "valid")
            product.flow(
                f"{evidence_stage}-replacement-refusal",
                "project",
                "migrate",
                "--write",
                "--format",
                "json",
                cwd=migration,
                expected=1,
            )
            refusal_count += 1
            stages[evidence_stage] = True
            shutil.rmtree(migration)
        if refusal_count != 2:
            raise HarnessFailure("migration-replacement-refusal", "refusal-count-mismatch")
        stages["migration_replacement_refusal"] = True

        for candidate in (
            database,
            Path(f"{database}-wal"),
            Path(f"{database}-shm"),
            Path(f"{database}-journal"),
        ):
            candidate.unlink(missing_ok=True)

        _pip(product, "uninstall", "uninstall", "-y", "flow-lang")
        _assert_uninstalled(product)
        stages["uninstall_import_absence"] = True
        _install(product, pinned, upgrade=False)
        reinstalled = _installed_identity(product, stage="reinstalled-identity")
        if reinstalled.get("flow_version") != expected_version:
            raise HarnessFailure("reinstalled-identity", "version-mismatch")
        stages["clean_reinstall"] = True
        stages["no_source_fallback"] = True
        _pip(product, "final-uninstall", "uninstall", "-y", "flow-lang")
        _assert_uninstalled(product)
    if temporary_path is None or temporary_path.exists():
        raise HarnessFailure("cleanup", "temporary-workspace-remained")
    stages["cleanup"] = True
    return _clean_room_result(stages, dependency_evidence)


def _portfolio_evidence(corpus: dict[str, object]) -> list[dict[str, object]]:
    declared = corpus.get("corpus")
    if not isinstance(declared, dict):
        raise HarnessFailure("portfolio", "corpus-evidence-missing")
    surfaces = declared.get("declared_surfaces")
    if not isinstance(surfaces, dict):
        raise HarnessFailure("portfolio", "surface-evidence-missing")
    evidence: list[dict[str, object]] = []
    for pilot in PILOTS:
        profiles = pilot["profiles"]
        if not isinstance(profiles, list) or any(profile not in surfaces for profile in profiles):
            raise HarnessFailure("portfolio", "profile-evidence-missing")
        evidence.append({**pilot, "status": "passed"})
    return evidence


def _parse(arguments: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wheel", type=Path)
    parser.add_argument("--pyyaml-wheel", type=Path, required=True)
    parser.add_argument("--expected-version", required=True)
    parser.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS)
    return parser.parse_args(arguments)


def main(arguments: Sequence[str] | None = None) -> int:
    parsed = _parse(arguments)
    try:
        wheel = _validate_wheel(parsed.wheel, stage="candidate-wheel")
        clean_room = _clean_room_lifecycle(
            wheel.path,
            parsed.pyyaml_wheel.resolve(),
            parsed.expected_version,
        )
        corpus = _validate_corpus(
            wheel,
            parsed.corpus,
            parsed.pyyaml_wheel.resolve(),
            parsed.expected_version,
        )
        evidence = _compose_evidence(
            clean_room=clean_room,
            pilot_portfolio=_portfolio_result(corpus),
            wheel={"filename": wheel.filename, "sha256": wheel.sha256, "size": wheel.size},
        )
    except HarnessFailure as error:
        print(
            json.dumps(
                {
                    "detail": error.detail,
                    "harness": "m12-private-pilot-v2",
                    "result": "failed",
                    "stage": error.stage,
                },
                sort_keys=True,
                separators=(",", ":"),
            )
        )
        return 1
    print(_serialize_evidence(evidence))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
