"""Data-only project lock and status helpers shared by CLI lifecycle commands."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from .atomic import canonical_json_bytes
from .extensions.lock import ExtensionError, ExtensionSelection, load_extension_lock
from .policy import PolicyError, load_policy
from .project_lock import (
    ExtensionLockDigest,
    PolicyDigest,
    ProfileArtifactDigest,
    ProjectLock,
    ProjectLockCheck,
    ProjectLockError,
    check_project_lock,
    create_project_lock,
    project_lock_digest,
)
from .project_manifest import (
    ProjectManifestError,
    ProjectSelection,
    ResolvedProjectConfig,
    confined_path,
    load_manifest,
)

_MANIFEST_IDENTITY: Final = "flow.toml"


class ProjectLifecycleError(RuntimeError):
    """A bounded lifecycle failure that never contains resolved environment values."""

    def __init__(self, category: str, *, exception_type: str | None = None) -> None:
        self.category = category
        self.exception_type = exception_type
        detail = f"category={category}"
        if exception_type is not None:
            detail += f", exception_type={exception_type}"
        super().__init__(f"Project lifecycle error ({detail})")

    def to_dict(self) -> dict[str, str | None]:
        return {"category": self.category, "exception_type": self.exception_type}


@dataclass(frozen=True)
class ProjectStatus:
    """Public lock/status evidence that is safe for non-executing commands."""

    selection: ProjectSelection
    lock: ProjectLockCheck
    project_lock_sha256: str | None = None

    def to_dict(self) -> dict[str, object]:
        result: dict[str, object] = {
            "lock": self.lock.to_dict(),
            "selection": self.selection.to_dict(),
        }
        if self.project_lock_sha256 is not None:
            result["project_lock_sha256"] = self.project_lock_sha256
        return result

    @classmethod
    def from_dict(cls, raw: Mapping[str, object]) -> ProjectStatus:
        """Restore public status evidence without touching project files."""

        if set(raw) - {"selection", "lock", "project_lock_sha256"} or not {
            "selection",
            "lock",
        } <= set(raw):
            raise ProjectLifecycleError("malformed-project-status")
        raw_selection = raw["selection"]
        raw_lock = raw["lock"]
        digest = raw.get("project_lock_sha256")
        if not isinstance(raw_selection, Mapping) or not isinstance(raw_lock, Mapping):
            raise ProjectLifecycleError("malformed-project-status")
        if digest is not None and (
            not isinstance(digest, str)
            or len(digest) != 64
            or any(character not in "0123456789abcdef" for character in digest)
        ):
            raise ProjectLifecycleError("malformed-project-status")
        try:
            return cls(
                selection=ProjectSelection.from_dict(raw_selection),
                lock=ProjectLockCheck.from_dict(raw_lock),
                project_lock_sha256=digest,
            )
        except (ProjectLockError, ProjectManifestError) as exc:
            raise ProjectLifecycleError(
                "malformed-project-status",
                exception_type=type(exc).__name__,
            ) from None

    def to_json(self) -> str:
        """Return deterministic canonical JSON public status evidence."""

        return canonical_json_bytes(self.to_dict()).decode("utf-8")


def _identity(root: Path, path: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except (OSError, ValueError) as exc:
        raise ProjectLifecycleError(
            "path-outside-project", exception_type=type(exc).__name__
        ) from None


def _require_project(selection: ProjectSelection) -> tuple[Path, Path]:
    if selection.project_root is None or selection.manifest_path is None:
        raise ProjectLifecycleError("project-selection-required")
    return selection.project_root, selection.manifest_path


def _artifact_evidence(
    root: Path,
    resolved: ResolvedProjectConfig,
    *,
    flow_version: str,
) -> tuple[ExtensionLockDigest | None, PolicyDigest | None]:
    """Capture one resolved profile's data-only extension and policy evidence."""

    # This lifecycle module consumes only data-only profile fields and never
    # activates any environment definitions.
    extension_config = resolved.extensions
    extension_path = confined_path(
        root,
        extension_config.lockfile,
        label="extensions.lockfile",
    )
    extensions: ExtensionLockDigest | None = None
    if extension_path.exists():
        selection = ExtensionSelection.parse(
            extension_config.sources,
            include_environment=False,
        )
        load_extension_lock(
            extension_path,
            flow_version=flow_version,
            selection=selection,
        )
        extensions = ExtensionLockDigest(
            lock_path=_identity(root, extension_path),
            sha256=hashlib.sha256(extension_path.read_bytes()).hexdigest(),
            sources=tuple(sorted(extension_config.sources)),
        )
    elif extension_config.sources:
        raise ProjectLifecycleError("missing-extension-lock")

    policy_path_value = resolved.policy_path
    policy: PolicyDigest | None = None
    if policy_path_value is not None:
        policy_path = confined_path(root, policy_path_value, label="policy.path")
        if not policy_path.is_file():
            raise ProjectLifecycleError("missing-policy")
        load_policy(policy_path)
        policy_bytes = policy_path.read_bytes()
        policy = PolicyDigest(
            path=_identity(root, policy_path),
            sha256=hashlib.sha256(policy_bytes).hexdigest(),
        )
    return extensions, policy


def expected_project_lock(selection: ProjectSelection, *, flow_version: str) -> ProjectLock:
    """Build current public lock evidence without importing code or resolving secrets."""

    root, manifest_path = _require_project(selection)
    try:
        manifest = load_manifest(manifest_path)
        manifest_bytes = manifest_path.read_bytes()
        entries: dict[str, tuple[str, bytes]] = {}
        for name, relative_path in manifest.entries:
            source_path = root / relative_path
            entries[name] = (relative_path, source_path.read_bytes())
        default_extensions, default_policy = _artifact_evidence(
            root,
            manifest.resolve_profile(),
            flow_version=flow_version,
        )
        profile_artifacts: list[ProfileArtifactDigest] = []
        for profile in manifest.profiles:
            extensions, policy = _artifact_evidence(
                root,
                manifest.resolve_profile(profile.name),
                flow_version=flow_version,
            )
            profile_artifacts.append(
                ProfileArtifactDigest(
                    name=profile.name,
                    extensions=extensions,
                    policy=policy,
                )
            )
        return create_project_lock(
            flow_version=flow_version,
            project_name=manifest.project.name,
            project_version=manifest.project.version,
            manifest_path=_MANIFEST_IDENTITY,
            manifest_bytes=manifest_bytes,
            entries=entries,
            extension_lock_path=(
                None if default_extensions is None else default_extensions.lock_path
            ),
            extension_lock_bytes=(
                None
                if default_extensions is None
                else (root / default_extensions.lock_path).read_bytes()
            ),
            extension_sources=(
                () if default_extensions is None else default_extensions.sources
            ),
            policy_path=None if default_policy is None else default_policy.path,
            policy_bytes=(
                None
                if default_policy is None
                else (root / default_policy.path).read_bytes()
            ),
            profile_artifacts=tuple(profile_artifacts),
        )
    except (
        ExtensionError,
        OSError,
        PolicyError,
        ProjectLockError,
        ProjectManifestError,
    ) as exc:
        raise ProjectLifecycleError(
            "cannot-build-lock", exception_type=type(exc).__name__
        ) from None


def check_selected_project_lock(
    selection: ProjectSelection,
    *,
    flow_version: str,
) -> ProjectLockCheck:
    """Classify current project lock freshness without workflow execution."""

    if selection.lock_path is None:
        raise ProjectLifecycleError("lock-path-unavailable")
    expected = expected_project_lock(selection, flow_version=flow_version)
    return check_project_lock(selection.lock_path, expected)


def project_status(selection: ProjectSelection, *, flow_version: str) -> ProjectStatus:
    """Build a public non-executing status report for a project selection."""

    lock_status = check_selected_project_lock(selection, flow_version=flow_version)
    digest: str | None = None
    if lock_status.is_fresh and selection.lock_path is not None:
        try:
            digest = project_lock_digest(
                expected_project_lock(selection, flow_version=flow_version)
            )
        except ProjectLifecycleError:
            digest = None
    return ProjectStatus(selection=selection, lock=lock_status, project_lock_sha256=digest)


def validate_lock_enforcement(selection: ProjectSelection, *, flow_version: str) -> None:
    """Fail before environment activation or extension import when a lock is stale."""

    if not selection.lock_required:
        return
    status = check_selected_project_lock(selection, flow_version=flow_version)
    if not status.is_fresh:
        raise ProjectLifecycleError(f"project-lock-{status.status}")


def public_project_summary(status: ProjectStatus) -> Mapping[str, object]:
    """Return an intentionally small public status mapping for CLI JSON output."""

    selection = status.selection.to_dict()
    return {
        "entry": selection["entry"],
        "lock": status.lock.to_dict(),
        "profile": selection["profile"],
        "project": selection["project"],
        "project_lock_sha256": status.project_lock_sha256,
    }


__all__ = [
    "ProjectLifecycleError",
    "ProjectStatus",
    "check_selected_project_lock",
    "expected_project_lock",
    "project_status",
    "public_project_summary",
    "validate_lock_enforcement",
]
