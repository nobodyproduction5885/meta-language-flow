"""Static, deterministic execution-policy evaluation for Flow plans.

The policy engine consumes the planner's public metadata only.  It never
evaluates an unresolved expression, resolves an environment value, imports an
extension, or invokes a workflow operation.
"""

from __future__ import annotations

import hashlib
import json
import keyword
import re
import shlex
import tomllib
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final, Literal, TypeAlias, cast
from urllib.parse import urlsplit

from .planning import PlanArgument, PlanReport, PlanStep
from .portability import PathRole, PortabilityError, path_identity

POLICY_SCHEMA_VERSION: Final = "1.0"
POLICY_EVALUATION_SCHEMA_VERSION: Final = "1.0"

PolicyDecision: TypeAlias = Literal["allow", "deny", "uncertain"]
IncompletePlanPolicy: TypeAlias = PolicyDecision
DestructivePolicy: TypeAlias = Literal["allow", "deny", "allow-with-acknowledgement"]
EffectivePathFailure: TypeAlias = Literal[
    "invalid-project-working-dir",
    "invalid-source-path",
]

_POLICY_DECISIONS: Final = frozenset({"allow", "deny", "uncertain"})
_INCOMPLETE_PLAN_POLICIES: Final = _POLICY_DECISIONS
_DESTRUCTIVE_POLICIES: Final = frozenset({"allow", "deny", "allow-with-acknowledgement"})
_TOKEN_RE: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]*\Z")
_NAMESPACE_RE: Final = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
_HOST_RE: Final = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?\Z")
_EXECUTABLE_RE: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*\Z")
_SHA256_RE: Final = re.compile(r"[0-9a-f]{64}\Z")


class PolicyError(ValueError):
    """A stable validation error for policy configuration or payloads."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(f"policy-error:{code}")


@dataclass(frozen=True)
class EffectiveProjectPath:
    """One data-only filesystem identity used for static root comparisons.

    The public fields intentionally contain only normalized project-relative
    identities.  Invalid source literals therefore never become policy
    evidence, which avoids exposing absolute workstation paths in policy output.
    """

    source_path: str | None
    working_dir: str | None
    project_path: str | None
    failure: EffectivePathFailure | None = None


def _canonical_json(value: object) -> str:
    """Serialize public policy data without non-finite JSON extensions."""

    return (
        json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )


def _require_text(value: object, code: str, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str) or (not allow_empty and not value):
        raise PolicyError(code)
    if value != value.strip() or "\x00" in value:
        raise PolicyError(code)
    return value


def _is_sequence(value: object) -> bool:
    return isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray))


def _require_mapping(value: object, code: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping) or not all(isinstance(key, str) for key in value):
        raise PolicyError(code)
    return cast(Mapping[str, object], value)


def _require_known_keys(
    raw: Mapping[str, object],
    *,
    allowed: frozenset[str],
    required: frozenset[str] = frozenset(),
    code: str,
) -> None:
    if not required <= set(raw) or not set(raw) <= allowed:
        raise PolicyError(code)


def _normalise_collection(
    value: object,
    *,
    code: str,
    normalise: Callable[[str], str],
) -> tuple[str, ...]:
    if not _is_sequence(value):
        raise PolicyError(code)
    normalised: list[str] = []
    for item in cast(Sequence[object], value):
        raw = _require_text(item, code)
        normalised.append(normalise(raw))
    if len(set(normalised)) != len(normalised):
        raise PolicyError(code)
    return tuple(sorted(normalised))


def _normalise_token(value: str) -> str:
    if _TOKEN_RE.fullmatch(value) is None:
        raise PolicyError("invalid-policy-token")
    return value


def _normalise_namespace(value: str) -> str:
    if _NAMESPACE_RE.fullmatch(value) is None or keyword.iskeyword(value):
        raise PolicyError("invalid-extension-namespace")
    return value


def _normalise_host(value: str) -> str:
    normalised = value.rstrip(".").lower()
    if not normalised or _HOST_RE.fullmatch(normalised) is None:
        raise PolicyError("invalid-network-host")
    return normalised


def _normalise_executable(value: str) -> str:
    if _EXECUTABLE_RE.fullmatch(value) is None:
        raise PolicyError("invalid-shell-executable")
    return value


def _normalise_relative_path(
    value: str,
    *,
    code: str,
    reject_backslashes: bool = False,
    reject_empty_components: bool = False,
) -> str:
    """Return a stable public project-relative path or reject it."""

    del reject_empty_components  # every public path role rejects empty components
    role: PathRole = "source-literal" if reject_backslashes else "working-directory"
    try:
        return path_identity(value, role=role)
    except PortabilityError:
        raise PolicyError(code) from None


def _normalise_root(value: str) -> str:
    return _normalise_relative_path(value, code="invalid-filesystem-root")


def effective_project_path(
    project_working_dir: str,
    source_literal_path: str,
) -> EffectiveProjectPath:
    """Combine a source path with a selected project working-directory identity.

    This is static metadata handling only: no filesystem, symlink, environment,
    or process state is consulted.  ``project_working_dir`` is expected to be a
    manifest-validated project-relative identity.  It is normalized defensively
    so programmatic callers receive a bounded failure instead of host-path
    behavior.  Source literals deliberately reject backslashes because their
    platform-dependent interpretation would make a static policy ambiguous.
    """

    try:
        if not isinstance(project_working_dir, str) or not project_working_dir.strip():
            raise PolicyError("invalid-project-working-dir")
        working_dir = _normalise_relative_path(
            project_working_dir.strip(),
            code="invalid-project-working-dir",
            reject_empty_components=True,
        )
    except PolicyError:
        return EffectiveProjectPath(
            source_path=None,
            working_dir=None,
            project_path=None,
            failure="invalid-project-working-dir",
        )
    try:
        source_path = _normalise_relative_path(
            source_literal_path,
            code="invalid-source-path",
            reject_backslashes=True,
            reject_empty_components=True,
        )
    except PolicyError:
        return EffectiveProjectPath(
            source_path=None,
            working_dir=working_dir,
            project_path=None,
            failure="invalid-source-path",
        )
    project_path = (
        source_path
        if working_dir == "."
        else working_dir
        if source_path == "."
        else f"{working_dir}/{source_path}"
    )
    return EffectiveProjectPath(
        source_path=source_path,
        working_dir=working_dir,
        project_path=project_path,
    )


def _collection_from_section(
    raw: Mapping[str, object],
    name: str,
    *,
    normalise: Callable[[str], str],
    code: str,
) -> tuple[str, ...]:
    return _normalise_collection(raw.get(name, ()), code=code, normalise=normalise)


@dataclass(frozen=True)
class ExecutionPolicy:
    """Schema-``1.0`` static execution-policy configuration.

    Empty allowlists mean that the corresponding category is not constrained.
    Denylists always take precedence and overlapping allow/deny entries are
    rejected when a policy is constructed or loaded.
    """

    schema_version: str = POLICY_SCHEMA_VERSION
    incomplete_plan: IncompletePlanPolicy = "deny"
    destructive: DestructivePolicy = "allow-with-acknowledgement"
    capabilities_allow: tuple[str, ...] = field(default_factory=tuple)
    capabilities_deny: tuple[str, ...] = field(default_factory=tuple)
    side_effects_allow: tuple[str, ...] = field(default_factory=tuple)
    side_effects_deny: tuple[str, ...] = field(default_factory=tuple)
    extension_allow_namespaces: tuple[str, ...] = field(default_factory=tuple)
    network_allow_hosts: tuple[str, ...] = field(default_factory=tuple)
    shell_allow_executables: tuple[str, ...] = field(default_factory=tuple)
    filesystem_read_roots: tuple[str, ...] = field(default_factory=tuple)
    filesystem_write_roots: tuple[str, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        if self.schema_version != POLICY_SCHEMA_VERSION:
            raise PolicyError("unsupported-policy-schema")
        if self.incomplete_plan not in _INCOMPLETE_PLAN_POLICIES:
            raise PolicyError("invalid-incomplete-plan-policy")
        if self.destructive not in _DESTRUCTIVE_POLICIES:
            raise PolicyError("invalid-destructive-policy")

        capabilities_allow = _normalise_collection(
            self.capabilities_allow,
            code="invalid-capability-list",
            normalise=_normalise_token,
        )
        capabilities_deny = _normalise_collection(
            self.capabilities_deny,
            code="invalid-capability-list",
            normalise=_normalise_token,
        )
        side_effects_allow = _normalise_collection(
            self.side_effects_allow,
            code="invalid-side-effect-list",
            normalise=_normalise_token,
        )
        side_effects_deny = _normalise_collection(
            self.side_effects_deny,
            code="invalid-side-effect-list",
            normalise=_normalise_token,
        )
        extension_allow_namespaces = _normalise_collection(
            self.extension_allow_namespaces,
            code="invalid-extension-namespace-list",
            normalise=_normalise_namespace,
        )
        network_allow_hosts = _normalise_collection(
            self.network_allow_hosts,
            code="invalid-network-host-list",
            normalise=_normalise_host,
        )
        shell_allow_executables = _normalise_collection(
            self.shell_allow_executables,
            code="invalid-shell-executable-list",
            normalise=_normalise_executable,
        )
        filesystem_read_roots = _normalise_collection(
            self.filesystem_read_roots,
            code="invalid-filesystem-root-list",
            normalise=_normalise_root,
        )
        filesystem_write_roots = _normalise_collection(
            self.filesystem_write_roots,
            code="invalid-filesystem-root-list",
            normalise=_normalise_root,
        )

        if set(capabilities_allow) & set(capabilities_deny):
            raise PolicyError("conflicting-capability-rules")
        if set(side_effects_allow) & set(side_effects_deny):
            raise PolicyError("conflicting-side-effect-rules")

        object.__setattr__(self, "capabilities_allow", capabilities_allow)
        object.__setattr__(self, "capabilities_deny", capabilities_deny)
        object.__setattr__(self, "side_effects_allow", side_effects_allow)
        object.__setattr__(self, "side_effects_deny", side_effects_deny)
        object.__setattr__(self, "extension_allow_namespaces", extension_allow_namespaces)
        object.__setattr__(self, "network_allow_hosts", network_allow_hosts)
        object.__setattr__(self, "shell_allow_executables", shell_allow_executables)
        object.__setattr__(self, "filesystem_read_roots", filesystem_read_roots)
        object.__setattr__(self, "filesystem_write_roots", filesystem_write_roots)

    @property
    def capability_allow(self) -> tuple[str, ...]:
        """Compatibility-friendly singular alias for ``capabilities_allow``."""

        return self.capabilities_allow

    @property
    def capability_deny(self) -> tuple[str, ...]:
        """Compatibility-friendly singular alias for ``capabilities_deny``."""

        return self.capabilities_deny

    @property
    def side_effect_allow(self) -> tuple[str, ...]:
        """Compatibility-friendly singular alias for ``side_effects_allow``."""

        return self.side_effects_allow

    @property
    def side_effect_deny(self) -> tuple[str, ...]:
        """Compatibility-friendly singular alias for ``side_effects_deny``."""

        return self.side_effects_deny

    def to_dict(self) -> dict[str, object]:
        """Return the canonical public policy payload."""

        return {
            "policy": {
                "destructive": self.destructive,
                "incomplete_plan": self.incomplete_plan,
                "schema_version": self.schema_version,
            },
            "capabilities": {
                "allow": list(self.capabilities_allow),
                "deny": list(self.capabilities_deny),
            },
            "side_effects": {
                "allow": list(self.side_effects_allow),
                "deny": list(self.side_effects_deny),
            },
            "extensions": {
                "allow_namespaces": list(self.extension_allow_namespaces),
            },
            "network": {"allow_hosts": list(self.network_allow_hosts)},
            "shell": {"allow_executables": list(self.shell_allow_executables)},
            "filesystem": {
                "read_roots": list(self.filesystem_read_roots),
                "write_roots": list(self.filesystem_write_roots),
            },
        }

    def to_json(self) -> str:
        """Return canonical sorted UTF-8 JSON text with one trailing newline."""

        return _canonical_json(self.to_dict())

    def to_toml(self) -> str:
        """Return the narrow deterministic TOML representation for schema ``1.0``."""

        def string(value: str) -> str:
            return json.dumps(value, ensure_ascii=False, allow_nan=False)

        def strings(values: tuple[str, ...]) -> str:
            return "[" + ", ".join(string(value) for value in values) + "]"

        lines = [
            "[policy]",
            f"destructive = {string(self.destructive)}",
            f"incomplete_plan = {string(self.incomplete_plan)}",
            f"schema_version = {string(self.schema_version)}",
            "",
            "[capabilities]",
            f"allow = {strings(self.capabilities_allow)}",
            f"deny = {strings(self.capabilities_deny)}",
            "",
            "[side_effects]",
            f"allow = {strings(self.side_effects_allow)}",
            f"deny = {strings(self.side_effects_deny)}",
            "",
            "[extensions]",
            f"allow_namespaces = {strings(self.extension_allow_namespaces)}",
            "",
            "[network]",
            f"allow_hosts = {strings(self.network_allow_hosts)}",
            "",
            "[shell]",
            f"allow_executables = {strings(self.shell_allow_executables)}",
            "",
            "[filesystem]",
            f"read_roots = {strings(self.filesystem_read_roots)}",
            f"write_roots = {strings(self.filesystem_write_roots)}",
        ]
        return "\n".join(lines) + "\n"

    @property
    def sha256(self) -> str:
        """Return the SHA-256 identity of the canonical JSON representation."""

        return hashlib.sha256(self.to_json().encode("utf-8")).hexdigest()

    @property
    def digest(self) -> str:
        """Alias for the canonical policy SHA-256 identity."""

        return self.sha256

    @classmethod
    def from_dict(cls, raw: Mapping[str, object]) -> ExecutionPolicy:
        """Validate and construct a schema-``1.0`` policy payload."""

        payload = _require_mapping(raw, "policy-object-required")
        _require_known_keys(
            payload,
            allowed=frozenset(
                {
                    "policy",
                    "capabilities",
                    "side_effects",
                    "extensions",
                    "network",
                    "shell",
                    "filesystem",
                }
            ),
            required=frozenset({"policy"}),
            code="invalid-policy-schema",
        )

        policy_raw = _require_mapping(payload["policy"], "invalid-policy-section")
        _require_known_keys(
            policy_raw,
            allowed=frozenset({"schema_version", "incomplete_plan", "destructive"}),
            required=frozenset({"schema_version"}),
            code="invalid-policy-section",
        )
        schema_version = _require_text(
            policy_raw["schema_version"], "invalid-policy-schema-version"
        )
        incomplete_plan = _require_text(
            policy_raw.get("incomplete_plan", "deny"),
            "invalid-incomplete-plan-policy",
        )
        destructive = _require_text(
            policy_raw.get("destructive", "allow-with-acknowledgement"),
            "invalid-destructive-policy",
        )

        capabilities_raw = _require_mapping(
            payload.get("capabilities", {}), "invalid-capabilities-section"
        )
        _require_known_keys(
            capabilities_raw,
            allowed=frozenset({"allow", "deny"}),
            code="invalid-capabilities-section",
        )
        side_effects_raw = _require_mapping(
            payload.get("side_effects", {}), "invalid-side-effects-section"
        )
        _require_known_keys(
            side_effects_raw,
            allowed=frozenset({"allow", "deny"}),
            code="invalid-side-effects-section",
        )
        extensions_raw = _require_mapping(
            payload.get("extensions", {}), "invalid-extensions-section"
        )
        _require_known_keys(
            extensions_raw,
            allowed=frozenset({"allow_namespaces"}),
            code="invalid-extensions-section",
        )
        network_raw = _require_mapping(payload.get("network", {}), "invalid-network-section")
        _require_known_keys(
            network_raw,
            allowed=frozenset({"allow_hosts"}),
            code="invalid-network-section",
        )
        shell_raw = _require_mapping(payload.get("shell", {}), "invalid-shell-section")
        _require_known_keys(
            shell_raw,
            allowed=frozenset({"allow_executables"}),
            code="invalid-shell-section",
        )
        filesystem_raw = _require_mapping(
            payload.get("filesystem", {}), "invalid-filesystem-section"
        )
        _require_known_keys(
            filesystem_raw,
            allowed=frozenset({"read_roots", "write_roots"}),
            code="invalid-filesystem-section",
        )

        return cls(
            schema_version=schema_version,
            incomplete_plan=cast(IncompletePlanPolicy, incomplete_plan),
            destructive=cast(DestructivePolicy, destructive),
            capabilities_allow=_collection_from_section(
                capabilities_raw,
                "allow",
                normalise=_normalise_token,
                code="invalid-capability-list",
            ),
            capabilities_deny=_collection_from_section(
                capabilities_raw,
                "deny",
                normalise=_normalise_token,
                code="invalid-capability-list",
            ),
            side_effects_allow=_collection_from_section(
                side_effects_raw,
                "allow",
                normalise=_normalise_token,
                code="invalid-side-effect-list",
            ),
            side_effects_deny=_collection_from_section(
                side_effects_raw,
                "deny",
                normalise=_normalise_token,
                code="invalid-side-effect-list",
            ),
            extension_allow_namespaces=_collection_from_section(
                extensions_raw,
                "allow_namespaces",
                normalise=_normalise_namespace,
                code="invalid-extension-namespace-list",
            ),
            network_allow_hosts=_collection_from_section(
                network_raw,
                "allow_hosts",
                normalise=_normalise_host,
                code="invalid-network-host-list",
            ),
            shell_allow_executables=_collection_from_section(
                shell_raw,
                "allow_executables",
                normalise=_normalise_executable,
                code="invalid-shell-executable-list",
            ),
            filesystem_read_roots=_collection_from_section(
                filesystem_raw,
                "read_roots",
                normalise=_normalise_root,
                code="invalid-filesystem-root-list",
            ),
            filesystem_write_roots=_collection_from_section(
                filesystem_raw,
                "write_roots",
                normalise=_normalise_root,
                code="invalid-filesystem-root-list",
            ),
        )

    @classmethod
    def from_json(cls, source: str | bytes) -> ExecutionPolicy:
        """Load a strict JSON policy document without duplicate-key ambiguity."""

        if isinstance(source, bytes):
            try:
                source = source.decode("utf-8")
            except UnicodeDecodeError as error:
                raise PolicyError("invalid-policy-encoding") from error
        if not isinstance(source, str):
            raise PolicyError("invalid-policy-json")
        try:
            payload = json.loads(
                source,
                object_pairs_hook=_json_object_without_duplicates,
                parse_constant=_reject_json_constant,
            )
        except (json.JSONDecodeError, PolicyError) as error:
            if isinstance(error, PolicyError):
                raise
            raise PolicyError("invalid-policy-json") from error
        return cls.from_dict(_require_mapping(payload, "policy-object-required"))

    @classmethod
    def from_toml(cls, source: str | bytes) -> ExecutionPolicy:
        """Load a strict TOML policy document using the standard-library parser."""

        if isinstance(source, bytes):
            try:
                source = source.decode("utf-8")
            except UnicodeDecodeError as error:
                raise PolicyError("invalid-policy-encoding") from error
        if not isinstance(source, str):
            raise PolicyError("invalid-policy-toml")
        try:
            payload = tomllib.loads(source)
        except tomllib.TOMLDecodeError as error:
            raise PolicyError("invalid-policy-toml") from error
        return cls.from_dict(_require_mapping(payload, "policy-object-required"))


@dataclass(frozen=True)
class PolicyFinding:
    """One deterministic policy-rule result associated with a plan step."""

    code: str
    decision: PolicyDecision
    rule: str
    message: str
    remediation: str
    line: int | None = None
    step_index: int | None = None
    operation: str | None = None
    workflow: str | None = None
    evidence: tuple[str, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        _require_text(self.code, "invalid-policy-finding")
        _require_text(self.rule, "invalid-policy-finding")
        _require_text(self.message, "invalid-policy-finding")
        _require_text(self.remediation, "invalid-policy-finding")
        if self.decision not in _POLICY_DECISIONS:
            raise PolicyError("invalid-policy-decision")
        for numeric_value in (self.line, self.step_index):
            if numeric_value is not None and (
                not isinstance(numeric_value, int)
                or isinstance(numeric_value, bool)
                or numeric_value < 1
            ):
                raise PolicyError("invalid-policy-finding")
        for text_value in (self.operation, self.workflow):
            if text_value is not None:
                _require_text(text_value, "invalid-policy-finding")
        evidence = _normalise_collection(
            self.evidence,
            code="invalid-policy-finding",
            normalise=lambda value: value,
        )
        object.__setattr__(self, "evidence", evidence)

    def to_dict(self) -> dict[str, object]:
        """Return a deterministic public finding payload."""

        return {
            "code": self.code,
            "decision": self.decision,
            "evidence": list(self.evidence),
            "line": self.line,
            "message": self.message,
            "operation": self.operation,
            "remediation": self.remediation,
            "rule": self.rule,
            "step_index": self.step_index,
            "workflow": self.workflow,
        }

    def to_json(self) -> str:
        """Return canonical JSON with exactly one trailing newline."""

        return _canonical_json(self.to_dict())

    @classmethod
    def from_dict(cls, raw: Mapping[str, object]) -> PolicyFinding:
        """Validate one public finding payload."""

        payload = _require_mapping(raw, "invalid-policy-finding")
        _require_known_keys(
            payload,
            allowed=frozenset(
                {
                    "code",
                    "decision",
                    "rule",
                    "message",
                    "remediation",
                    "line",
                    "step_index",
                    "operation",
                    "workflow",
                    "evidence",
                }
            ),
            required=frozenset(
                {
                    "code",
                    "decision",
                    "rule",
                    "message",
                    "remediation",
                    "line",
                    "step_index",
                    "operation",
                    "workflow",
                    "evidence",
                }
            ),
            code="invalid-policy-finding",
        )
        line = payload["line"]
        step_index = payload["step_index"]
        operation = payload["operation"]
        workflow = payload["workflow"]
        if line is not None and (not isinstance(line, int) or isinstance(line, bool)):
            raise PolicyError("invalid-policy-finding")
        if step_index is not None and (
            not isinstance(step_index, int) or isinstance(step_index, bool)
        ):
            raise PolicyError("invalid-policy-finding")
        if operation is not None and not isinstance(operation, str):
            raise PolicyError("invalid-policy-finding")
        if workflow is not None and not isinstance(workflow, str):
            raise PolicyError("invalid-policy-finding")
        return cls(
            code=_require_text(payload["code"], "invalid-policy-finding"),
            decision=cast(
                PolicyDecision,
                _require_text(payload["decision"], "invalid-policy-decision"),
            ),
            rule=_require_text(payload["rule"], "invalid-policy-finding"),
            message=_require_text(payload["message"], "invalid-policy-finding"),
            remediation=_require_text(payload["remediation"], "invalid-policy-finding"),
            line=line,
            step_index=step_index,
            operation=operation,
            workflow=workflow,
            evidence=_normalise_collection(
                payload["evidence"],
                code="invalid-policy-finding",
                normalise=lambda value: value,
            ),
        )


def _finding_sort_key(finding: PolicyFinding) -> tuple[int, int, str, str, str]:
    return (
        -1 if finding.line is None else finding.line,
        -1 if finding.step_index is None else finding.step_index,
        finding.rule,
        finding.code,
        finding.message,
    )


@dataclass(frozen=True)
class PolicyEvaluation:
    """The immutable static result of evaluating one policy against one plan."""

    decision: PolicyDecision
    findings: tuple[PolicyFinding, ...]
    policy_sha256: str
    plan_file: str
    plan_complete: bool
    destructive_acknowledgement_required: bool
    schema_version: str = POLICY_EVALUATION_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.decision not in _POLICY_DECISIONS:
            raise PolicyError("invalid-policy-decision")
        if self.schema_version != POLICY_EVALUATION_SCHEMA_VERSION:
            raise PolicyError("unsupported-policy-evaluation-schema")
        if _SHA256_RE.fullmatch(self.policy_sha256) is None:
            raise PolicyError("invalid-policy-digest")
        _require_text(self.plan_file, "invalid-policy-evaluation")
        if not isinstance(self.plan_complete, bool) or not isinstance(
            self.destructive_acknowledgement_required, bool
        ):
            raise PolicyError("invalid-policy-evaluation")
        if not _is_sequence(self.findings) or not all(
            isinstance(finding, PolicyFinding) for finding in self.findings
        ):
            raise PolicyError("invalid-policy-evaluation")
        findings = tuple(cast(Sequence[PolicyFinding], self.findings))
        object.__setattr__(self, "findings", tuple(sorted(findings, key=_finding_sort_key)))

    @property
    def policy_digest(self) -> str:
        """Alias for ``policy_sha256`` used by policy and receipt surfaces."""

        return self.policy_sha256

    @property
    def requires_destructive_acknowledgement(self) -> bool:
        """Alias for the acknowledgement signal kept separate from permission."""

        return self.destructive_acknowledgement_required

    def to_dict(self) -> dict[str, object]:
        """Return a canonical, public policy-evaluation payload."""

        return {
            "decision": self.decision,
            "destructive_acknowledgement_required": self.destructive_acknowledgement_required,
            "findings": [finding.to_dict() for finding in self.findings],
            "plan_complete": self.plan_complete,
            "plan_file": self.plan_file,
            "policy_sha256": self.policy_sha256,
            "schema_version": self.schema_version,
        }

    def to_json(self) -> str:
        """Return canonical JSON with exactly one trailing newline."""

        return _canonical_json(self.to_dict())

    @classmethod
    def from_dict(cls, raw: Mapping[str, object]) -> PolicyEvaluation:
        """Validate one serialized static policy evaluation."""

        payload = _require_mapping(raw, "invalid-policy-evaluation")
        required = frozenset(
            {
                "schema_version",
                "decision",
                "findings",
                "policy_sha256",
                "plan_file",
                "plan_complete",
                "destructive_acknowledgement_required",
            }
        )
        _require_known_keys(
            payload,
            allowed=required,
            required=required,
            code="invalid-policy-evaluation",
        )
        findings_raw = payload["findings"]
        if not _is_sequence(findings_raw):
            raise PolicyError("invalid-policy-evaluation")
        findings = tuple(
            PolicyFinding.from_dict(_require_mapping(item, "invalid-policy-finding"))
            for item in cast(Sequence[object], findings_raw)
        )
        if not isinstance(payload["plan_complete"], bool) or not isinstance(
            payload["destructive_acknowledgement_required"], bool
        ):
            raise PolicyError("invalid-policy-evaluation")
        return cls(
            decision=cast(
                PolicyDecision,
                _require_text(payload["decision"], "invalid-policy-decision"),
            ),
            findings=findings,
            policy_sha256=_require_text(payload["policy_sha256"], "invalid-policy-digest"),
            plan_file=_require_text(payload["plan_file"], "invalid-policy-evaluation"),
            plan_complete=payload["plan_complete"],
            destructive_acknowledgement_required=payload["destructive_acknowledgement_required"],
            schema_version=_require_text(
                payload["schema_version"], "unsupported-policy-evaluation-schema"
            ),
        )

    @classmethod
    def from_json(cls, source: str | bytes) -> PolicyEvaluation:
        """Load a serialized policy evaluation without duplicate JSON keys."""

        if isinstance(source, bytes):
            try:
                source = source.decode("utf-8")
            except UnicodeDecodeError as error:
                raise PolicyError("invalid-policy-encoding") from error
        if not isinstance(source, str):
            raise PolicyError("invalid-policy-json")
        try:
            payload = json.loads(
                source,
                object_pairs_hook=_json_object_without_duplicates,
                parse_constant=_reject_json_constant,
            )
        except (json.JSONDecodeError, PolicyError) as error:
            if isinstance(error, PolicyError):
                raise
            raise PolicyError("invalid-policy-json") from error
        return cls.from_dict(_require_mapping(payload, "invalid-policy-evaluation"))


def _json_object_without_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise PolicyError("duplicate-policy-json-key")
        result[key] = value
    return result


def _reject_json_constant(_constant: str) -> object:
    raise PolicyError("invalid-policy-json")


def load_policy(path: str | Path) -> ExecutionPolicy:
    """Load a strict schema-``1.0`` TOML or JSON policy file.

    The function reads only the supplied file and performs no project discovery,
    environment resolution, extension loading, or workflow execution.
    """

    policy_path = Path(path)
    try:
        source = policy_path.read_bytes()
    except OSError as error:
        raise PolicyError("policy-read-failed") from error
    suffix = policy_path.suffix.lower()
    if suffix == ".toml":
        return ExecutionPolicy.from_toml(source)
    if suffix == ".json":
        return ExecutionPolicy.from_json(source)
    raise PolicyError("unsupported-policy-format")


def _make_finding(  # noqa: PLR0913
    *,
    code: str,
    decision: PolicyDecision,
    rule: str,
    message: str,
    remediation: str,
    step: PlanStep | None = None,
    evidence: tuple[str, ...] = (),
) -> PolicyFinding:
    return PolicyFinding(
        code=code,
        decision=decision,
        rule=rule,
        message=message,
        remediation=remediation,
        line=None if step is None else step.line,
        step_index=None if step is None else step.index,
        operation=None if step is None else step.operation,
        workflow=None if step is None else step.enclosing_workflow,
        evidence=evidence,
    )


def _incomplete_plan_finding(policy: ExecutionPolicy) -> PolicyFinding:
    decision = policy.incomplete_plan
    if decision == "deny":
        message = "The static execution plan is incomplete and policy denies uncertainty."
        remediation = "Make the plan complete or set policy.incomplete_plan explicitly."
    elif decision == "allow":
        message = "The static execution plan is incomplete; policy permits that uncertainty."
        remediation = "Make the plan complete to retain auditable execution evidence."
    else:
        message = "The static execution plan is incomplete and remains uncertain."
        remediation = "Make the plan complete or choose allow or deny for policy.incomplete_plan."
    return _make_finding(
        code="incomplete-plan",
        decision=decision,
        rule="policy.incomplete_plan",
        message=message,
        remediation=remediation,
    )


def _capability_findings(policy: ExecutionPolicy, step: PlanStep) -> tuple[PolicyFinding, ...]:
    if not policy.capabilities_allow and not policy.capabilities_deny:
        return ()
    capability = step.capability
    if capability is None:
        return ()
    if capability in {"unknown", "dynamic-callable"}:
        return (
            _make_finding(
                code="capability-uncertain",
                decision="uncertain",
                rule="capabilities",
                message="The operation capability cannot be determined statically.",
                remediation="Use a statically known operation before applying capability rules.",
                step=step,
            ),
        )
    evidence = (f"capability={capability}",)
    if capability in policy.capabilities_deny:
        return (
            _make_finding(
                code="capability-denied",
                decision="deny",
                rule="capabilities.deny",
                message=f"Capability {capability!r} is denied by policy.",
                remediation="Remove the operation or remove the capability from capabilities.deny.",
                step=step,
                evidence=evidence,
            ),
        )
    if policy.capabilities_allow and capability not in policy.capabilities_allow:
        return (
            _make_finding(
                code="capability-not-allowed",
                decision="deny",
                rule="capabilities.allow",
                message=f"Capability {capability!r} is not in capabilities.allow.",
                remediation="Use an allowed capability or add it to capabilities.allow.",
                step=step,
                evidence=evidence,
            ),
        )
    return (
        _make_finding(
            code="capability-allowed",
            decision="allow",
            rule="capabilities",
            message=f"Capability {capability!r} is permitted by policy.",
            remediation="No policy change is required.",
            step=step,
            evidence=evidence,
        ),
    )


def _side_effect_findings(policy: ExecutionPolicy, step: PlanStep) -> tuple[PolicyFinding, ...]:
    if not policy.side_effects_allow and not policy.side_effects_deny:
        return ()
    findings: list[PolicyFinding] = []
    for effect in sorted(set(step.side_effects)):
        evidence = (f"side_effect={effect}",)
        if effect in policy.side_effects_deny:
            findings.append(
                _make_finding(
                    code="side-effect-denied",
                    decision="deny",
                    rule="side_effects.deny",
                    message=f"Side effect {effect!r} is denied by policy.",
                    remediation="Remove the operation or remove the effect from side_effects.deny.",
                    step=step,
                    evidence=evidence,
                )
            )
        elif policy.side_effects_allow and effect not in policy.side_effects_allow:
            findings.append(
                _make_finding(
                    code="side-effect-not-allowed",
                    decision="deny",
                    rule="side_effects.allow",
                    message=f"Side effect {effect!r} is not in side_effects.allow.",
                    remediation="Use an allowed effect or add it to side_effects.allow.",
                    step=step,
                    evidence=evidence,
                )
            )
        else:
            findings.append(
                _make_finding(
                    code="side-effect-allowed",
                    decision="allow",
                    rule="side_effects",
                    message=f"Side effect {effect!r} is permitted by policy.",
                    remediation="No policy change is required.",
                    step=step,
                    evidence=evidence,
                )
            )
    if step.dynamic_callback_effects:
        findings.append(
            _make_finding(
                code="dynamic-side-effects-uncertain",
                decision="uncertain",
                rule="side_effects",
                message=(
                    "A callback can introduce side effects that static planning cannot determine."
                ),
                remediation=(
                    "Avoid dynamic callbacks or use an incomplete-plan policy that handles "
                    "uncertainty."
                ),
                step=step,
            )
        )
    return tuple(findings)


def _destructive_finding(policy: ExecutionPolicy, step: PlanStep) -> PolicyFinding | None:
    destructive_status = step.destructive_status
    is_candidate = step.destructive or destructive_status in {"proven", "possible"}
    if not is_candidate:
        return None
    evidence = (f"destructive_status={destructive_status}",)
    if policy.destructive == "deny":
        return _make_finding(
            code="destructive-operation-denied",
            decision="deny",
            rule="policy.destructive",
            message="A destructive operation is denied by policy.",
            remediation=(
                "Remove the destructive operation or change policy.destructive deliberately."
            ),
            step=step,
            evidence=evidence,
        )
    if destructive_status == "possible":
        return _make_finding(
            code="destructive-operation-uncertain",
            decision="uncertain",
            rule="policy.destructive",
            message="The plan indicates a possibly destructive operation.",
            remediation="Make destructive behavior statically explicit before execution.",
            step=step,
            evidence=evidence,
        )
    if policy.destructive == "allow-with-acknowledgement":
        return _make_finding(
            code="destructive-acknowledgement-required",
            decision="allow",
            rule="policy.destructive",
            message=(
                "Destructive behavior is policy-permitted only with action-time acknowledgement."
            ),
            remediation="Provide --allow-destructive separately at execution time.",
            step=step,
            evidence=evidence,
        )
    return _make_finding(
        code="destructive-operation-allowed",
        decision="allow",
        rule="policy.destructive",
        message="Destructive behavior is permitted by policy.",
        remediation="Action-time destructive acknowledgement remains independently required.",
        step=step,
        evidence=evidence,
    )


def _extension_namespace(step: PlanStep) -> str | None:
    operation = step.operation
    if operation is None or "." not in operation:
        return None
    namespace, _separator, _rest = operation.partition(".")
    if _NAMESPACE_RE.fullmatch(namespace) is None:
        return None
    return namespace


def _extension_finding(policy: ExecutionPolicy, step: PlanStep) -> PolicyFinding | None:
    if not policy.extension_allow_namespaces:
        return None
    namespace = _extension_namespace(step)
    if namespace is None:
        return None
    evidence = (f"extension_namespace={namespace}",)
    if namespace not in policy.extension_allow_namespaces:
        return _make_finding(
            code="extension-namespace-denied",
            decision="deny",
            rule="extensions.allow_namespaces",
            message=f"Extension namespace {namespace!r} is not allowed by policy.",
            remediation=(
                "Use an allowed extension namespace or add it to extensions.allow_namespaces."
            ),
            step=step,
            evidence=evidence,
        )
    return _make_finding(
        code="extension-namespace-allowed",
        decision="allow",
        rule="extensions.allow_namespaces",
        message=f"Extension namespace {namespace!r} is permitted by policy.",
        remediation="No policy change is required.",
        step=step,
        evidence=evidence,
    )


def _argument_for(
    step: PlanStep,
    *,
    names: tuple[str, ...],
    positions: tuple[int, ...],
) -> PlanArgument | None:
    for name in names:
        for argument in step.arguments:
            if argument.name == name:
                return argument
    for position in positions:
        for argument in step.arguments:
            if argument.position == position:
                return argument
    return None


def _literal_string(argument: PlanArgument | None) -> str | None:
    if argument is None or argument.certainty != "literal" or not isinstance(argument.value, str):
        return None
    return argument.value


def _host_from_url(url: str) -> str | None:
    try:
        parsed = urlsplit(url)
    except ValueError:
        return None
    if parsed.scheme not in {"http", "https"} or parsed.hostname is None:
        return None
    try:
        return _normalise_host(parsed.hostname)
    except PolicyError:
        return None


def _network_finding(policy: ExecutionPolicy, step: PlanStep) -> PolicyFinding | None:
    if not policy.network_allow_hosts or "network" not in step.side_effects:
        return None
    is_extension = step.extension_argument_schema_version is not None
    if is_extension:
        contracts = tuple(item for item in step.argument_metadata if "network-host" in item.roles)
        argument = (
            _argument_for(
                step,
                names=(contracts[0].name,),
                positions=(contracts[0].position,),
            )
            if len(contracts) == 1
            else None
        )
        literal = _literal_string(argument)
        try:
            host = None if literal is None else _normalise_host(literal)
        except PolicyError:
            host = None
    else:
        argument = _argument_for(step, names=("url", "uri"), positions=(0,))
        literal = _literal_string(argument)
        host = None if literal is None else _host_from_url(literal)
    if host is None:
        remediation = (
            "Use a literal host whose value is in network.allow_hosts."
            if is_extension
            else "Use a literal HTTP(S) URL whose host is in network.allow_hosts."
        )
        return _make_finding(
            code="network-host-uncertain",
            decision="uncertain",
            rule="network.allow_hosts",
            message="The network host is not a statically known literal.",
            remediation=remediation,
            step=step,
        )
    evidence = (f"host={host}",)
    if host not in policy.network_allow_hosts:
        return _make_finding(
            code="network-host-denied",
            decision="deny",
            rule="network.allow_hosts",
            message=f"Network host {host!r} is not in network.allow_hosts.",
            remediation="Use an allowed host or add it to network.allow_hosts.",
            step=step,
            evidence=evidence,
        )
    return _make_finding(
        code="network-host-allowed",
        decision="allow",
        rule="network.allow_hosts",
        message=f"Network host {host!r} is permitted by policy.",
        remediation="No policy change is required.",
        step=step,
        evidence=evidence,
    )


def _shell_executable(command: str) -> str | None:
    if not command.strip() or any(character in command for character in ";|&<>`\n\r$"):
        return None
    try:
        parts = shlex.split(command, posix=True)
    except ValueError:
        return None
    if not parts or "=" in parts[0]:
        return None
    return parts[0]


def _shell_finding(policy: ExecutionPolicy, step: PlanStep) -> PolicyFinding | None:
    if not policy.shell_allow_executables or "process" not in step.side_effects:
        return None
    is_extension = step.extension_argument_schema_version is not None
    if is_extension:
        contracts = tuple(
            item for item in step.argument_metadata if "shell-executable" in item.roles
        )
        argument = (
            _argument_for(
                step,
                names=(contracts[0].name,),
                positions=(contracts[0].position,),
            )
            if len(contracts) == 1
            else None
        )
        literal = _literal_string(argument)
        try:
            executable = None if literal is None else _normalise_executable(literal)
        except PolicyError:
            executable = None
    elif step.operation == "sh":
        command = _literal_string(_argument_for(step, names=("cmd", "command"), positions=(0,)))
        executable = None if command is None else _shell_executable(command)
    else:
        return None
    if executable is None:
        return _make_finding(
            code="shell-executable-uncertain",
            decision="uncertain",
            rule="shell.allow_executables",
            message="The shell executable cannot be determined from a simple literal command.",
            remediation="Use a literal single-command shell invocation with an allowed executable.",
            step=step,
        )
    evidence = (f"executable={executable}",)
    if executable not in policy.shell_allow_executables:
        return _make_finding(
            code="shell-executable-denied",
            decision="deny",
            rule="shell.allow_executables",
            message=f"Shell executable {executable!r} is not in shell.allow_executables.",
            remediation="Use an allowed executable or add it to shell.allow_executables.",
            step=step,
            evidence=evidence,
        )
    return _make_finding(
        code="shell-executable-allowed",
        decision="allow",
        rule="shell.allow_executables",
        message=f"Shell executable {executable!r} is permitted by policy.",
        remediation="No policy change is required.",
        step=step,
        evidence=evidence,
    )


@dataclass(frozen=True)
class _PathArgumentSpec:
    name: str
    position: int


_READ_PATH_ARGUMENTS: Final[dict[str, tuple[_PathArgumentSpec, ...]]] = {
    "read": (_PathArgumentSpec("path", 0),),
    "exists": (_PathArgumentSpec("path", 0),),
    "files": (_PathArgumentSpec("dir", 1),),
    "cp": (_PathArgumentSpec("src", 0),),
    "mv": (_PathArgumentSpec("src", 0),),
    "csv_read": (_PathArgumentSpec("path", 0),),
    "template_file": (_PathArgumentSpec("path", 0),),
    "zip_create": (_PathArgumentSpec("source_path", 1),),
    "zip_extract": (_PathArgumentSpec("zip_path", 0),),
    "tar_create": (_PathArgumentSpec("source_path", 1),),
    "tar_extract": (_PathArgumentSpec("tar_path", 0),),
}
_WRITE_PATH_ARGUMENTS: Final[dict[str, tuple[_PathArgumentSpec, ...]]] = {
    "write": (_PathArgumentSpec("path", 0),),
    "append": (_PathArgumentSpec("path", 0),),
    "mkdir": (_PathArgumentSpec("path", 0),),
    "rm": (_PathArgumentSpec("path", 0),),
    "cp": (_PathArgumentSpec("dst", 1),),
    "mv": (_PathArgumentSpec("src", 0), _PathArgumentSpec("dst", 1)),
    "csv_write": (_PathArgumentSpec("path", 0),),
    "zip_create": (_PathArgumentSpec("zip_path", 0),),
    "zip_extract": (_PathArgumentSpec("extract_path", 1),),
    "tar_create": (_PathArgumentSpec("tar_path", 0),),
    "tar_extract": (_PathArgumentSpec("extract_path", 1),),
}


def _path_arguments(step: PlanStep, mode: Literal["read", "write"]) -> tuple[PlanArgument, ...]:
    role_names = (
        {"filesystem-read-path"}
        if mode == "read"
        else {"filesystem-write-path", "filesystem-delete-path"}
    )
    if step.extension_argument_schema_version is not None:
        extension_arguments: list[PlanArgument] = []
        extension_seen: set[tuple[str | None, int]] = set()
        for contract in step.argument_metadata:
            if not role_names.intersection(contract.roles):
                continue
            argument = _argument_for(
                step,
                names=(contract.name,),
                positions=(contract.position,),
            )
            if argument is not None and (argument.name, argument.position) not in extension_seen:
                extension_arguments.append(argument)
                extension_seen.add((argument.name, argument.position))
        return tuple(extension_arguments)
    operation = step.operation
    if operation is None:
        return ()
    specifications = (_READ_PATH_ARGUMENTS if mode == "read" else _WRITE_PATH_ARGUMENTS).get(
        operation, ()
    )
    builtin_arguments: list[PlanArgument] = []
    builtin_seen: set[tuple[str | None, int]] = set()
    for specification in specifications:
        argument = _argument_for(
            step,
            names=(specification.name,),
            positions=(specification.position,),
        )
        if argument is not None and (argument.name, argument.position) not in builtin_seen:
            builtin_arguments.append(argument)
            builtin_seen.add((argument.name, argument.position))
    return tuple(builtin_arguments)


def _path_within_roots(path: str, roots: tuple[str, ...]) -> bool:
    return any(root in (".", path) or path.startswith(f"{root}/") for root in roots)


def _filesystem_findings(
    policy: ExecutionPolicy,
    step: PlanStep,
    *,
    mode: Literal["read", "write"],
    project_working_dir: str,
) -> tuple[PolicyFinding, ...]:
    roots = policy.filesystem_read_roots if mode == "read" else policy.filesystem_write_roots
    if not roots:
        return ()
    has_effect = (
        bool({"filesystem-read", "archive-read"} & set(step.side_effects))
        if mode == "read"
        else bool({"filesystem-write", "filesystem-delete"} & set(step.side_effects))
    )
    if not has_effect:
        return ()
    rule = "filesystem.read_roots" if mode == "read" else "filesystem.write_roots"
    readable = "read" if mode == "read" else "write"
    arguments = _path_arguments(step, mode)
    if not arguments:
        return (
            _make_finding(
                code=f"filesystem-{readable}-path-uncertain",
                decision="uncertain",
                rule=rule,
                message=f"The filesystem {readable} path cannot be determined statically.",
                remediation=f"Use a literal project-relative path under {rule}.",
                step=step,
            ),
        )
    findings: list[PolicyFinding] = []
    for argument in arguments:
        literal_path = _literal_string(argument)
        if literal_path is None:
            findings.append(
                _make_finding(
                    code=f"filesystem-{readable}-path-uncertain",
                    decision="uncertain",
                    rule=rule,
                    message=f"The filesystem {readable} path is not a statically known literal.",
                    remediation=f"Use a literal project-relative path under {rule}.",
                    step=step,
                )
            )
            continue
        effective_path = effective_project_path(project_working_dir, literal_path)
        if effective_path.failure is not None:
            message = (
                "The selected project working directory is not a valid project-relative identity."
                if effective_path.failure == "invalid-project-working-dir"
                else f"The literal filesystem {readable} path is not a portable "
                "project-relative path."
            )
            findings.append(
                _make_finding(
                    code=f"filesystem-{readable}-path-denied",
                    decision="deny",
                    rule=rule,
                    message=message,
                    remediation=f"Use a path contained by {rule}.",
                    step=step,
                )
            )
            continue
        assert effective_path.source_path is not None
        assert effective_path.working_dir is not None
        assert effective_path.project_path is not None
        evidence = (
            f"source_path={effective_path.source_path}",
            f"working_dir={effective_path.working_dir}",
            f"project_path={effective_path.project_path}",
        )
        if not _path_within_roots(effective_path.project_path, roots):
            findings.append(
                _make_finding(
                    code=f"filesystem-{readable}-path-denied",
                    decision="deny",
                    rule=rule,
                    message=(
                        f"Filesystem {readable} project path "
                        f"{effective_path.project_path!r} is outside the allowed roots."
                    ),
                    remediation=f"Use a path contained by {rule}.",
                    step=step,
                    evidence=evidence,
                )
            )
            continue
        findings.append(
            _make_finding(
                code=f"filesystem-{readable}-path-allowed",
                decision="allow",
                rule=rule,
                message=(
                    f"Filesystem {readable} project path "
                    f"{effective_path.project_path!r} is within an allowed root."
                ),
                remediation="No policy change is required.",
                step=step,
                evidence=evidence,
            )
        )
    return tuple(findings)


def _resolve_decision(policy: ExecutionPolicy, findings: Sequence[PolicyFinding]) -> PolicyDecision:
    if any(finding.decision == "deny" for finding in findings):
        return "deny"
    if not any(finding.decision == "uncertain" for finding in findings):
        return "allow"
    return policy.incomplete_plan


def evaluate_policy(
    policy: ExecutionPolicy,
    report: PlanReport,
    *,
    project_root: str | Path | None = None,
    project_working_dir: str = ".",
) -> PolicyEvaluation:
    """Evaluate a policy over a static plan without resolving any runtime state.

    ``project_root`` remains a compatibility-only argument and is neither read
    nor resolved.  Literal filesystem paths are first combined with the
    explicitly supplied, selected project working-directory identity; roots
    themselves remain project-relative.  The policy engine never consults the
    host cwd, filesystem, symlinks, environment, or runtime values.
    """

    if not isinstance(policy, ExecutionPolicy):
        raise PolicyError("policy-object-required")
    if not isinstance(report, PlanReport):
        raise PolicyError("plan-report-required")
    if project_root is not None and not isinstance(project_root, (str, Path)):
        raise PolicyError("invalid-project-root")
    if not isinstance(project_working_dir, str):
        raise PolicyError("invalid-project-working-dir")
    working_dir_result = effective_project_path(project_working_dir, ".")
    if working_dir_result.failure is not None or working_dir_result.working_dir is None:
        raise PolicyError("invalid-project-working-dir")
    working_dir = working_dir_result.working_dir

    findings: list[PolicyFinding] = []
    if not report.plan_complete:
        findings.append(_incomplete_plan_finding(policy))

    destructive_candidate = report.destructive_acknowledgement_required
    for step in sorted(report.steps, key=lambda item: (item.index, item.line)):
        findings.extend(_capability_findings(policy, step))
        findings.extend(_side_effect_findings(policy, step))
        destructive = _destructive_finding(policy, step)
        if destructive is not None:
            findings.append(destructive)
            destructive_candidate = True
        extension = _extension_finding(policy, step)
        if extension is not None:
            findings.append(extension)
        network = _network_finding(policy, step)
        if network is not None:
            findings.append(network)
        shell = _shell_finding(policy, step)
        if shell is not None:
            findings.append(shell)
        findings.extend(
            _filesystem_findings(
                policy,
                step,
                mode="read",
                project_working_dir=working_dir,
            )
        )
        findings.extend(
            _filesystem_findings(
                policy,
                step,
                mode="write",
                project_working_dir=working_dir,
            )
        )

    return PolicyEvaluation(
        decision=_resolve_decision(policy, findings),
        findings=tuple(findings),
        policy_sha256=policy.sha256,
        plan_file=report.file,
        plan_complete=report.plan_complete,
        destructive_acknowledgement_required=destructive_candidate,
    )


__all__ = [
    "POLICY_EVALUATION_SCHEMA_VERSION",
    "POLICY_SCHEMA_VERSION",
    "DestructivePolicy",
    "EffectiveProjectPath",
    "ExecutionPolicy",
    "IncompletePlanPolicy",
    "PolicyDecision",
    "PolicyError",
    "PolicyEvaluation",
    "PolicyFinding",
    "effective_project_path",
    "evaluate_policy",
    "load_policy",
]
