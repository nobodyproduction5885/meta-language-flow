"""Truthful capability metadata for the Flow language.

The runtime historically accumulated helpers faster than the language contract
could stabilize. This module makes audited maturity explicit so documentation,
tests, agents, and future CLI surfaces can distinguish dependable core behavior
from preview integrations and compatibility stubs.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Final, Literal

CAPABILITY_CONTRACT_VERSION: Final = "1.0"
SIDE_EFFECT_CONTRACT_VERSION: Final = "1.0"

CapabilityStatus = Literal["stable", "preview", "simulated"]
CAPABILITY_STATUS_VALUES: Final = frozenset({"stable", "preview", "simulated"})
SideEffect = Literal[
    "none",
    "filesystem-read",
    "filesystem-write",
    "filesystem-delete",
    "process",
    "network",
    "environment-read",
    "environment-write",
    "archive-read",
    "archive-write",
    "extension-load",
]
SIDE_EFFECT_VALUES = frozenset(
    {
        "none",
        "filesystem-read",
        "filesystem-write",
        "filesystem-delete",
        "process",
        "network",
        "environment-read",
        "environment-write",
        "archive-read",
        "archive-write",
        "extension-load",
    }
)
CapabilityArea = Literal[
    "language",
    "filesystem",
    "process",
    "text",
    "data",
    "network",
    "archive",
    "integration",
    "tooling",
]


@dataclass(frozen=True)
class Capability:
    """Describe one user-visible Flow capability."""

    name: str
    status: CapabilityStatus
    area: CapabilityArea
    summary: str
    core: bool = False
    optional_dependency: str | None = None
    side_effects: tuple[SideEffect, ...] = ()

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-serializable representation."""

        return asdict(self)


CAPABILITIES: tuple[Capability, ...] = (
    Capability(
        "language-service", "preview", "tooling", "Provide static Flow editor queries."
    ),
    Capability(
        "language-server", "preview", "tooling", "Serve Flow authoring features over stdio."
    ),
    Capability(
        "vscode-integration", "preview", "tooling", "Run an unpublished local VS Code Flow client."
    ),
    Capability(
        "authoring-diagnostics",
        "preview",
        "tooling",
        "Report deterministic static diagnostics without executing Flow.",
        side_effects=("filesystem-read",),
    ),
    Capability(
        "formatter",
        "preview",
        "tooling",
        "Format valid Flow source only after compiler-equivalence validation.",
        side_effects=("filesystem-read", "filesystem-write"),
    ),
    Capability(
        "variables",
        "stable",
        "language",
        "Assign values with '=' or capture operation results with '->'.",
        core=True,
    ),
    Capability(
        "conditions",
        "stable",
        "language",
        "Use if, elif, and else blocks with two-space indentation.",
        core=True,
    ),
    Capability(
        "loops",
        "stable",
        "language",
        "Iterate over values with for blocks.",
        core=True,
    ),
    Capability(
        "pipelines",
        "stable",
        "language",
        "Compose values and transformation stages with the pipe operator.",
        core=True,
    ),
    Capability(
        "filesystem",
        "stable",
        "filesystem",
        "Read, write, append, list, copy, move, create, and remove paths.",
        core=True,
        side_effects=("filesystem-read", "filesystem-write", "filesystem-delete"),
    ),
    Capability(
        "text-processing",
        "stable",
        "text",
        "Filter, replace, split, join, sort, count, and select text lines.",
        core=True,
    ),
    Capability(
        "json-csv",
        "stable",
        "data",
        "Parse and emit JSON and read or write CSV files.",
        core=True,
        side_effects=("filesystem-read", "filesystem-write"),
    ),
    Capability(
        "shell",
        "stable",
        "process",
        "Run a local shell command with a bounded timeout and capture output.",
        core=True,
        side_effects=("process", "environment-read"),
    ),
    Capability(
        "reusable-workflows",
        "stable",
        "language",
        "Define contract-validated named workflows with parameters and return values.",
        core=True,
    ),
    Capability(
        "http",
        "preview",
        "network",
        "Send GET and POST requests and return normalized response mappings.",
        optional_dependency="requests>=2.31",
        side_effects=("network",),
    ),
    Capability(
        "archives",
        "preview",
        "archive",
        "Create and extract ZIP and TAR archives with traversal checks.",
        side_effects=(
            "filesystem-read",
            "filesystem-write",
            "archive-read",
            "archive-write",
        ),
    ),
    Capability(
        "yaml",
        "preview",
        "data",
        "Parse and emit YAML; a limited fallback is used without PyYAML.",
        optional_dependency="PyYAML>=6.0",
    ),
    Capability(
        "toml",
        "preview",
        "data",
        "Parse and emit TOML when compatible reader and writer packages are installed.",
        optional_dependency="toml>=0.10.2, tomli-w>=1.0",
    ),
    Capability(
        "extensions",
        "preview",
        "tooling",
        "Load explicitly configured Python extensions into the runtime.",
        side_effects=("extension-load",),
    ),
    Capability(
        "canonical-projects",
        "preview",
        "tooling",
        "Resolve canonical flow.toml projects, entries, and named profiles.",
        side_effects=("filesystem-read", "environment-read", "environment-write"),
    ),
    Capability(
        "project-locks",
        "preview",
        "tooling",
        "Create and enforce exact-byte canonical project reproducibility evidence.",
        side_effects=("filesystem-read", "filesystem-write"),
    ),
    Capability(
        "execution-policy",
        "preview",
        "tooling",
        "Evaluate schema-1.0 policy against static plans before execution.",
        side_effects=("filesystem-read",),
    ),
    Capability(
        "project-bundles",
        "preview",
        "tooling",
        "Create and verify bounded deterministic local project bundles.",
        side_effects=("filesystem-read", "filesystem-write", "archive-read", "archive-write"),
    ),
    Capability(
        "execution-receipts",
        "preview",
        "tooling",
        "Write, verify, and compare canonical privacy-safe execution receipts.",
        side_effects=("filesystem-read", "filesystem-write"),
    ),
    Capability(
        "project-migration",
        "preview",
        "tooling",
        "Check or explicitly migrate legacy JSON/YAML projects to canonical flow.toml.",
        side_effects=("filesystem-read", "filesystem-write"),
    ),
    Capability(
        "extension-sdk",
        "preview",
        "tooling",
        "Define schema-1.0 extension manifests, locks, namespaces, and lifecycle hooks.",
        side_effects=("extension-load",),
    ),
    Capability(
        "sqlite-extension",
        "preview",
        "integration",
        "Provide the explicitly selected standard-library SQLite reference extension.",
        side_effects=("filesystem-read", "filesystem-write", "extension-load"),
    ),
    Capability(
        "observability",
        "preview",
        "tooling",
        "Expose local health, metrics, event, and trace diagnostics.",
        side_effects=("network",),
    ),
    Capability(
        "environment",
        "preview",
        "tooling",
        "Read or update process environment variables.",
        side_effects=("environment-read", "environment-write"),
    ),
    Capability(
        "browser",
        "preview",
        "network",
        "Ask the operating system to open a URL in the configured browser.",
        side_effects=("process", "network"),
    ),
    Capability(
        "concurrency",
        "preview",
        "tooling",
        "Run provided callables in bounded in-process worker pools.",
        side_effects=("none",),
    ),
    Capability(
        "encoding",
        "preview",
        "data",
        "Encode, decode, and hash in-memory text values.",
        side_effects=("none",),
    ),
    Capability(
        "markdown",
        "preview",
        "text",
        "Render Markdown text as HTML.",
        optional_dependency="Markdown>=3.5",
        side_effects=("none",),
    ),
    Capability(
        "templating",
        "preview",
        "text",
        "Render in-memory templates or explicitly read template files.",
        side_effects=("filesystem-read",),
    ),
    Capability(
        "error-handling",
        "preview",
        "language",
        "Wrap a callable and capture or ignore its raised exception.",
        side_effects=("none",),
    ),
    Capability(
        "database",
        "simulated",
        "integration",
        "Removed from the default runtime; explicit legacy markers fail instead of simulating.",
        side_effects=("none",),
    ),
    Capability(
        "redis",
        "simulated",
        "integration",
        "Removed from the default runtime; explicit legacy markers fail instead of simulating.",
        side_effects=("none",),
    ),
    Capability(
        "scheduler",
        "simulated",
        "integration",
        "Removed from the default runtime; explicit legacy markers fail instead of simulating.",
        side_effects=("none",),
    ),
    Capability(
        "message-queue",
        "simulated",
        "integration",
        "Removed from the default runtime; explicit legacy markers fail instead of simulating.",
        side_effects=("none",),
    ),
)


def list_capabilities(
    *,
    status: CapabilityStatus | None = None,
    core: bool | None = None,
) -> tuple[Capability, ...]:
    """Return capabilities filtered by maturity and core membership."""

    return tuple(
        capability
        for capability in CAPABILITIES
        if (status is None or capability.status == status)
        and (core is None or capability.core is core)
    )


def get_capability(name: str) -> Capability:
    """Return one capability or raise a clear lookup error."""

    if name == "project-profiles":
        name = "canonical-projects"
    for capability in CAPABILITIES:
        if capability.name == name:
            return capability
    raise KeyError(f"Unknown Flow capability: {name}")


def validate_manifest() -> None:
    """Reject duplicate names or simulated features marked as core."""

    names = [capability.name for capability in CAPABILITIES]
    duplicates = sorted({name for name in names if names.count(name) > 1})
    if duplicates:
        raise ValueError(f"Duplicate capability names: {', '.join(duplicates)}")

    simulated_core = [
        capability.name
        for capability in CAPABILITIES
        if capability.core and capability.status == "simulated"
    ]
    if simulated_core:
        raise ValueError(
            "Simulated capabilities cannot be part of Flow Core: " + ", ".join(simulated_core)
        )


validate_manifest()

__all__ = [
    "CAPABILITIES",
    "CAPABILITY_CONTRACT_VERSION",
    "CAPABILITY_STATUS_VALUES",
    "SIDE_EFFECT_CONTRACT_VERSION",
    "SIDE_EFFECT_VALUES",
    "Capability",
    "CapabilityArea",
    "CapabilityStatus",
    "SideEffect",
    "get_capability",
    "list_capabilities",
    "validate_manifest",
]
