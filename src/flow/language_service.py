"""Immutable, non-executing Flow language-service queries."""

# Derived lexical views and query dispatch deliberately cover every supported
# symbol kind in one module.
# ruff: noqa: PLR0911, PLR0912

from __future__ import annotations

import hashlib
import posixpath
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from types import MappingProxyType
from typing import Final
from urllib.parse import unquote, urlparse

from . import __version__
from .authoring import (
    AuthoringDiagnostic,
    AuthoringPosition,
    AuthoringRange,
    AuthoringReport,
    public_identity,
    report_source,
)
from .compiler import DECLARATIVE_PATTERNS, CompileError, strip_comment
from .extensions.contracts import (
    MANIFEST_SCHEMA_VERSION,
    ExtensionArgument,
    ExtensionError,
    ExtensionManifest,
    extension_operation_metadata,
)
from .extensions.lock import ExtensionSelection, load_extension_lock
from .formatter import FormatError, format_source
from .language_positions import (
    LspPosition,
    LspRange,
    PositionError,
    index_to_position,
    line_bounds,
    line_count,
    position_to_index,
    range_from_indices,
)
from .operations import OPERATION_METADATA, SAFE_PYTHON_BUILTIN_NAMES
from .policy import PolicyError, load_policy
from .project_lifecycle import ProjectLifecycleError, check_selected_project_lock
from .project_manifest import (
    ProjectManifestError,
    discover_manifest,
    load_manifest,
    resolve_project_selection,
)
from .workflows import (
    WorkflowAnalysis,
    WorkflowAnalysisContext,
    WorkflowDefinition,
    analyze_workflows,
)

LANGUAGE_SERVICE_CONTRACT_VERSION: Final = "1.0"
MAX_DOCUMENT_BYTES: Final = 4_000_000
MAX_DOCUMENT_IDENTITY_LENGTH: Final = 2_048
MAX_COMPLETION_ITEMS: Final = 256
MAX_REFERENCE_RESULTS: Final = 1_024
MAX_DIAGNOSTICS: Final = 256
MAX_HOVER_CHARACTERS: Final = 2_000

_KEYWORDS: Final = ("elif", "else", "for", "if", "in", "let", "return", "workflow")
_TOKEN_START: Final = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_")
_TOKEN_BODY: Final = _TOKEN_START | frozenset("0123456789")
_NAVIGATION_BLOCKERS: Final = frozenset(
    {
        "duplicate-workflow-definition",
        "recursive-workflow-cycle",
    }
)
_CALL_LINE_BLOCKERS: Final = frozenset(
    {
        "transitive-workflow-before-definition",
        "workflow-call-before-definition",
    }
)
_SEVERITY: Final = {"error": 1, "warning": 2, "information": 3, "hint": 4}
_DIAGNOSTIC_TAG: Final = {"unnecessary": 1, "deprecated": 2}


def _bounded(value: object, *, maximum: int = MAX_HOVER_CHARACTERS) -> str:
    return str(value)[:maximum]


def _metadata_value(metadata: object, name: str, default: object) -> object:
    if isinstance(metadata, Mapping):
        return metadata.get(name, default)
    return getattr(metadata, name, default)


def _normalize_identity(value: str) -> str:
    if not isinstance(value, str) or not value or len(value) > MAX_DOCUMENT_IDENTITY_LENGTH:
        raise ValueError("document-identity")
    if any(ord(character) < 32 for character in value):
        raise ValueError("document-identity")
    if re.match(r"^[A-Za-z]:[\\/]", value) or value.startswith(("/", "\\\\")):
        return public_identity(value)
    parsed = urlparse(value)
    if parsed.scheme:
        return value
    return public_identity(value)


def watched_uri_identity(value: str) -> str:
    """Canonicalize file-watcher URIs without changing POSIX path case."""

    parsed = urlparse(value)
    if parsed.scheme.casefold() != "file" or parsed.query or parsed.fragment:
        return value
    netloc = unquote(parsed.netloc)
    path = unquote(parsed.path).replace("\\", "/")
    windows_drive = re.match(r"^/[A-Za-z]:(?:/|$)", path) is not None
    if windows_drive or netloc:
        netloc = netloc.casefold()
        path = path.casefold()
    normalized = posixpath.normpath(path)
    if path.startswith("/") and not normalized.startswith("/"):
        normalized = f"/{normalized}"
    return f"file://{netloc}{normalized}"


def _freeze_metadata(value: object) -> object:
    if isinstance(value, Mapping):
        return MappingProxyType(
            {
                str(key): _freeze_metadata(item)
                for key, item in sorted(value.items(), key=lambda item: str(item[0]))
            }
        )
    if isinstance(value, (list, tuple)):
        return tuple(_freeze_metadata(item) for item in value)
    if isinstance(value, (set, frozenset)):
        return frozenset(_freeze_metadata(item) for item in value)
    return value


def _normalized_context(context: WorkflowAnalysisContext | None) -> WorkflowAnalysisContext | None:
    if context is None:
        return None
    if not isinstance(context, WorkflowAnalysisContext):
        raise ValueError("document-context")
    operations = MappingProxyType(
        {
            name: _freeze_metadata(metadata)
            for name, metadata in sorted(context.extension_operations.items())
        }
    )
    return WorkflowAnalysisContext(
        runtime_names=frozenset(context.runtime_names),
        safe_builtin_names=frozenset(context.safe_builtin_names),
        language_reserved_names=frozenset(context.language_reserved_names),
        extension_namespaces=frozenset(context.extension_namespaces),
        extension_operations=operations,
    )


@dataclass(frozen=True)
class DocumentSnapshot:
    """One exact immutable in-memory document and its data-only context."""

    uri: str
    version: int
    text: str
    disk_bytes: bytes | None = None
    context: WorkflowAnalysisContext | None = None
    project: str | None = None
    entry: str | None = None
    entry_names: tuple[str, ...] = ()
    profile: str | None = None
    watch_uris: tuple[str, ...] = ()
    context_diagnostics: tuple[AuthoringDiagnostic, ...] = ()
    analysis: WorkflowAnalysis | None = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "uri", _normalize_identity(self.uri))
        if isinstance(self.version, bool) or not isinstance(self.version, int) or self.version < 0:
            raise ValueError("document-version")
        if not isinstance(self.text, str):
            raise ValueError("document-text")
        try:
            encoded = self.text.encode("utf-8")
        except UnicodeEncodeError:
            raise ValueError("document-unicode") from None
        if len(encoded) > MAX_DOCUMENT_BYTES:
            raise ValueError("document-limit")
        if self.disk_bytes is not None:
            if not isinstance(self.disk_bytes, bytes):
                raise ValueError("document-bytes")
            try:
                decoded = self.disk_bytes.decode("utf-8-sig")
            except UnicodeDecodeError:
                raise ValueError("document-encoding") from None
            if decoded != self.text:
                raise ValueError("document-byte-mismatch")
        for field_name in ("project", "entry", "profile"):
            value = getattr(self, field_name)
            if value is not None:
                if not isinstance(value, str) or not value or len(value) > 256:
                    raise ValueError("document-context")
                object.__setattr__(self, field_name, public_identity(value))
        if (
            not isinstance(self.entry_names, tuple)
            or any(
                not isinstance(name, str) or not name or len(name) > 256
                for name in self.entry_names
            )
            or len(set(self.entry_names)) != len(self.entry_names)
        ):
            raise ValueError("document-entries")
        object.__setattr__(self, "entry_names", tuple(sorted(self.entry_names)))
        if not isinstance(self.watch_uris, tuple) or any(
            not isinstance(uri, str) or not uri for uri in self.watch_uris
        ):
            raise ValueError("document-watch-context")
        object.__setattr__(self, "watch_uris", tuple(sorted(set(self.watch_uris))))
        if not isinstance(self.context_diagnostics, tuple) or any(
            not isinstance(item, AuthoringDiagnostic) for item in self.context_diagnostics
        ):
            raise ValueError("document-diagnostics")
        object.__setattr__(self, "context", _normalized_context(self.context))
        try:
            analysis = analyze_workflows(self.text, context=self.context)
        except (CompileError, MemoryError, RecursionError, TypeError, ValueError):
            analysis = None
        if analysis is not None:
            analysis = WorkflowAnalysis(
                definitions=analysis.definitions,
                calls=analysis.calls,
                call_graph=analysis.call_graph,
                cycles=analysis.cycles,
                diagnostics=analysis.diagnostics,
                scopes=MappingProxyType(dict(analysis.scopes)),
            )
        object.__setattr__(self, "analysis", analysis)

    @property
    def fingerprint(self) -> str:
        return hashlib.sha256(self.text.encode("utf-8")).hexdigest()

    @property
    def encoding(self) -> str:
        if self.disk_bytes is not None and self.disk_bytes.startswith(b"\xef\xbb\xbf"):
            return "utf-8-sig"
        return "utf-8"

    @property
    def newline(self) -> str:
        newlines = set(re.findall(r"\r\n|\r|\n", self.text))
        if not newlines:
            return "none"
        if len(newlines) > 1:
            return "mixed"
        return {"\r\n": "crlf", "\r": "cr", "\n": "lf"}[newlines.pop()]


@dataclass(frozen=True, order=True)
class Location:
    uri: str
    start: LspPosition
    end: LspPosition

    def __post_init__(self) -> None:
        _normalize_identity(self.uri)
        LspRange(self.start, self.end)

    @property
    def range(self) -> LspRange:
        return LspRange(self.start, self.end)

    def to_dict(self) -> dict[str, object]:
        return {"range": self.range.to_dict(), "uri": self.uri}


@dataclass(frozen=True)
class CompletionItem:
    label: str
    kind: int
    detail: str
    documentation: str | None = None
    replacement: LspRange | None = None
    deprecated: bool = False
    symbol_id: str | None = None

    def to_dict(self) -> dict[str, object]:
        result: dict[str, object] = {
            "detail": self.detail,
            "kind": self.kind,
            "label": self.label,
            "sortText": self.label.casefold() + "\x00" + self.label,
        }
        if self.documentation:
            result["documentation"] = {
                "kind": "markdown",
                "value": _bounded(self.documentation),
            }
        if self.replacement is not None:
            result["textEdit"] = {
                "newText": self.label,
                "range": self.replacement.to_dict(),
            }
        if self.deprecated:
            result["deprecated"] = True
            result["tags"] = [1]
        if self.symbol_id:
            result["data"] = {"symbol_id": self.symbol_id}
        return result


@dataclass(frozen=True)
class HoverResult:
    value: str
    range: LspRange

    def to_dict(self) -> dict[str, object]:
        return {
            "contents": {"kind": "markdown", "value": _bounded(self.value)},
            "range": self.range.to_dict(),
        }


@dataclass(frozen=True)
class DocumentSymbol:
    name: str
    kind: int
    range: LspRange
    selection_range: LspRange
    children: tuple[DocumentSymbol, ...] = ()
    detail: str | None = None

    def to_dict(self) -> dict[str, object]:
        result: dict[str, object] = {
            "kind": self.kind,
            "name": self.name,
            "range": self.range.to_dict(),
            "selectionRange": self.selection_range.to_dict(),
        }
        if self.children:
            result["children"] = [child.to_dict() for child in self.children]
        if self.detail:
            result["detail"] = self.detail
        return result


@dataclass(frozen=True)
class TextEdit:
    range: LspRange
    new_text: str

    def to_dict(self) -> dict[str, object]:
        return {"newText": self.new_text, "range": self.range.to_dict()}


@dataclass(frozen=True)
class ProjectEntryContext:
    project: str | None
    entry: str | None
    profile: str | None
    entries: tuple[str, ...]
    extension_namespaces: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "entries": list(self.entries),
            "entry": self.entry,
            "extension_namespaces": list(self.extension_namespaces),
            "profile": self.profile,
            "project": self.project,
        }


def _context_diagnostic(code: str, message: str, subsystem: str) -> AuthoringDiagnostic:
    return AuthoringDiagnostic(
        code,
        "warning",
        message,
        subsystem,
        AuthoringRange(AuthoringPosition(1, 1)),
        suggestion="Refresh or repair the canonical project metadata.",
    )


def _file_path(uri: str) -> Path | None:
    parsed = urlparse(uri)
    if parsed.scheme.casefold() != "file":
        return None
    path = unquote(parsed.path)
    if parsed.netloc:
        path = f"//{parsed.netloc}{path}"
    if re.match(r"^/[A-Za-z]:/", path):
        path = path[1:]
    return Path(path)


def _extension_context(manifests: tuple[ExtensionManifest, ...]) -> WorkflowAnalysisContext:
    operations: dict[str, object] = {}
    namespaces: set[str] = set()
    for manifest in manifests:
        namespaces.add(manifest.namespace)
        for hook in manifest.hooks:
            operations[f"{manifest.namespace}.{hook.name}"] = extension_operation_metadata(
                manifest, hook
            )
    return WorkflowAnalysisContext.with_extensions(
        operations,
        namespaces=frozenset(namespaces),
    )


def resolve_document_snapshot(
    uri: str,
    version: int,
    text: str,
    *,
    profile: str | None = None,
    previous_context: DocumentSnapshot | None = None,
) -> DocumentSnapshot:
    """Resolve canonical, data-only context for one file-backed document.

    The resolver uses only strict project and lock models.  It never activates
    project environments, resolves references, or imports extension modules.
    """

    path = _file_path(uri)
    if path is None:
        return DocumentSnapshot(uri, version, text)
    try:
        manifest_path = discover_manifest(path)
    except ProjectManifestError:
        return DocumentSnapshot(
            uri,
            version,
            text,
            context_diagnostics=(
                _context_diagnostic(
                    "project-context-error",
                    "Canonical project authoring context is unavailable.",
                    "project",
                ),
            ),
            watch_uris=(uri,),
        )
    if manifest_path is None:
        if previous_context is not None and previous_context.project is not None:
            return DocumentSnapshot(
                uri,
                version,
                text,
                project=previous_context.project,
                entry=previous_context.entry,
                entry_names=previous_context.entry_names,
                profile=profile,
                watch_uris=previous_context.watch_uris,
                context_diagnostics=(
                    _context_diagnostic(
                        "project-context-error",
                        "Canonical project authoring context is unavailable.",
                        "project",
                    ),
                ),
            )
        return DocumentSnapshot(uri, version, text, watch_uris=(uri,))
    try:
        selection = resolve_project_selection(
            file=path,
            profile=profile,
            start=path,
        )
        if not selection.is_project:
            return DocumentSnapshot(uri, version, text, watch_uris=(uri,))
        manifest = load_manifest(manifest_path)
    except ProjectManifestError:
        prior_project = previous_context.project if previous_context is not None else None
        prior_entry = previous_context.entry if previous_context is not None else None
        prior_entries = previous_context.entry_names if previous_context is not None else ()
        prior_watch = previous_context.watch_uris if previous_context is not None else ()
        return DocumentSnapshot(
            uri,
            version,
            text,
            context_diagnostics=(
                _context_diagnostic(
                    "project-context-error",
                    "Canonical project authoring context is unavailable.",
                    "project",
                ),
            ),
            project=prior_project,
            entry=prior_entry,
            entry_names=prior_entries,
            profile=profile,
            watch_uris=tuple(
                watched_uri_identity(item)
                for item in {*prior_watch, uri, manifest_path.resolve().as_uri()}
            ),
        )

    watched_paths = (
        selection.manifest_path,
        selection.source_path,
        selection.lock_path,
        selection.extension_lock_path,
        selection.policy_path,
    )
    watch_uris = tuple(
        watched_uri_identity(path.resolve().as_uri())
        for path in watched_paths
        if path is not None
    )
    context = WorkflowAnalysisContext()
    diagnostics: list[AuthoringDiagnostic] = []
    if selection.policy_path is not None:
        try:
            load_policy(selection.policy_path)
        except PolicyError:
            diagnostics.append(
                _context_diagnostic(
                    "policy-context-error",
                    "Canonical execution-policy metadata is unavailable.",
                    "policy",
                )
            )
    if selection.lock_path is not None:
        if selection.lock_path.exists():
            try:
                lock_check = check_selected_project_lock(
                    selection,
                    flow_version=__version__,
                )
            except ProjectLifecycleError:
                diagnostics.append(
                    _context_diagnostic(
                        "project-lock-error",
                        "Canonical project-lock metadata is unavailable.",
                        "project-lock",
                    )
                )
            else:
                if lock_check.status in {"malformed", "stale"}:
                    diagnostics.append(
                        _context_diagnostic(
                            f"project-lock-{lock_check.status}",
                            f"Canonical project lock is {lock_check.status}.",
                            "project-lock",
                        )
                    )
        elif selection.lock_required:
            diagnostics.append(
                _context_diagnostic(
                    "project-lock-missing",
                    "The required canonical project lock is missing.",
                    "project-lock",
                )
            )
    lock_path = selection.extension_lock_path
    try:
        extension_selection = ExtensionSelection.parse(
            selection.extension_sources,
            include_environment=False,
        )
        if lock_path is not None and (lock_path.exists() or extension_selection.sources):
            lock = load_extension_lock(
                lock_path,
                flow_version=__version__,
                selection=extension_selection if extension_selection.sources else None,
            )
            context = _extension_context(tuple(item.manifest for item in lock.extensions))
    except ExtensionError:
        diagnostics.append(
            _context_diagnostic(
                "extension-lock-error",
                "Selected extension metadata is unavailable.",
                "extension-lock",
            )
        )
    return DocumentSnapshot(
        uri,
        version,
        text,
        context=context,
        project=selection.project_name,
        entry=selection.entry_name,
        entry_names=tuple(manifest.entry_map),
        profile=selection.profile,
        watch_uris=watch_uris,
        context_diagnostics=tuple(diagnostics),
    )


@dataclass(frozen=True)
class _Token:
    text: str
    start: int
    end: int
    line: int

    def range(self, source: str) -> LspRange:
        return range_from_indices(source, self.start, self.end)


@dataclass(frozen=True)
class _ResolvedSymbol:
    kind: str
    name: str
    definition_line: int
    owner: str | None = None


@dataclass(frozen=True)
class _LexicalView:
    tokens: tuple[_Token, ...]
    lines: tuple[tuple[_Token, ...], ...]


@lru_cache(maxsize=4)
def _lexical_view(text: str) -> _LexicalView:
    result: list[_Token] = []
    by_line: list[tuple[_Token, ...]] = []
    for line_number in range(line_count(text)):
        start, end = line_bounds(text, line_number)
        line_tokens: list[_Token] = []
        index = start
        quote: str | None = None
        escaped = False
        while index < end:
            character = text[index]
            if quote is not None:
                if escaped:
                    escaped = False
                elif character == "\\":
                    escaped = True
                elif character == quote:
                    quote = None
                index += 1
                continue
            if character in {"'", '"'}:
                quote = character
                index += 1
                continue
            if character == "#":
                break
            if character not in _TOKEN_START:
                index += 1
                continue
            token_start = index
            index += 1
            while index < end and text[index] in _TOKEN_BODY:
                index += 1
            while index < end and text[index] == ".":
                component = index + 1
                if component >= end or text[component] not in _TOKEN_START:
                    break
                index = component + 1
                while index < end and text[index] in _TOKEN_BODY:
                    index += 1
            token = _Token(text[token_start:index], token_start, index, line_number)
            line_tokens.append(token)
            result.append(token)
        by_line.append(tuple(line_tokens))
    return _LexicalView(tuple(result), tuple(by_line))


def _tokens(document: DocumentSnapshot, *, line: int | None = None) -> tuple[_Token, ...]:
    view = _lexical_view(document.text)
    if line is None:
        return view.tokens
    return view.lines[line] if 0 <= line < len(view.lines) else ()


def _token_at(document: DocumentSnapshot, position: LspPosition) -> _Token | None:
    try:
        index = position_to_index(document.text, position)
    except PositionError:
        return None
    candidates = _tokens(document, line=position.line)
    return next(
        (
            token
            for token in candidates
            if token.start <= index < token.end or (token.start < index == token.end)
        ),
        None,
    )


def _is_code_position(document: DocumentSnapshot, position: LspPosition) -> bool:
    """Return whether a cursor is outside a quoted string and comment."""

    try:
        index = position_to_index(document.text, position)
        start, _end = line_bounds(document.text, position.line)
    except PositionError:
        return False
    quote: str | None = None
    escaped = False
    for character in document.text[start:index]:
        if quote is not None:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == quote:
                quote = None
            continue
        if character in {"'", '"'}:
            quote = character
        elif character == "#":
            return False
    return quote is None


def _analysis(document: DocumentSnapshot) -> WorkflowAnalysis | None:
    return document.analysis


def _line_tokens(document: DocumentSnapshot, one_based_line: int) -> tuple[_Token, ...]:
    return _tokens(document, line=one_based_line - 1)


def _definition_token(document: DocumentSnapshot, definition: WorkflowDefinition) -> _Token | None:
    line_tokens = _line_tokens(document, definition.line)
    for index, token in enumerate(line_tokens[:-1]):
        if token.text == "workflow" and line_tokens[index + 1].text == definition.name:
            return line_tokens[index + 1]
    return None


def _parameter_tokens(
    document: DocumentSnapshot, definition: WorkflowDefinition
) -> tuple[_Token, ...]:
    name_token = _definition_token(document, definition)
    if name_token is None:
        return ()
    candidates = [
        token
        for token in _line_tokens(document, definition.line)
        if token.start > name_token.end and token.text in definition.parameter_names
    ]
    selected: list[_Token] = []
    cursor = 0
    for parameter in definition.parameters:
        while cursor < len(candidates):
            candidate = candidates[cursor]
            cursor += 1
            if candidate.text == parameter.name:
                selected.append(candidate)
                break
    return tuple(selected)


def _call_tokens(document: DocumentSnapshot, *, line: int, name: str) -> tuple[_Token, ...]:
    result: list[_Token] = []
    _start, end = line_bounds(document.text, line - 1)
    for token in _line_tokens(document, line):
        if token.text != name:
            continue
        trailing = document.text[token.end : end].lstrip()
        if trailing.startswith("("):
            result.append(token)
    return tuple(result)


def _location(document: DocumentSnapshot, token: _Token) -> Location:
    token_range = token.range(document.text)
    return Location(document.uri, token_range.start, token_range.end)


def _is_named_argument(document: DocumentSnapshot, token: _Token) -> bool:
    try:
        line_start, line_end = line_bounds(document.text, token.line)
    except PositionError:
        return False
    before = document.text[line_start : token.start].rstrip()
    after = document.text[token.end : line_end].lstrip()
    return bool(before) and before[-1] in {"(", ","} and after.startswith("=")


def _symbol_id(kind: str, name: str, identity: str = "") -> str:
    payload = f"{kind}\x00{name}\x00{identity}".encode()
    return hashlib.sha256(payload).hexdigest()[:24]


def _navigation_is_safe(analysis: WorkflowAnalysis, *, line: int | None = None) -> bool:
    if any(item.code in _NAVIGATION_BLOCKERS for item in analysis.diagnostics):
        return False
    return line is None or not any(
        item.line == line and item.code in _CALL_LINE_BLOCKERS for item in analysis.diagnostics
    )


def _resolved_symbol(
    document: DocumentSnapshot,
    position: LspPosition,
    analysis: WorkflowAnalysis,
) -> _ResolvedSymbol | None:
    token = _token_at(document, position)
    if token is None:
        return None

    for definition in analysis.definitions:
        definition_token = _definition_token(document, definition)
        if definition_token == token and _navigation_is_safe(analysis):
            return _ResolvedSymbol("workflow", definition.name, definition.line)
        for parameter, parameter_token in zip(
            definition.parameters,
            _parameter_tokens(document, definition),
            strict=False,
        ):
            if parameter_token == token:
                return _ResolvedSymbol(
                    "parameter", parameter.name, definition.line, definition.name
                )

    owner = analysis.scopes.get(token.line + 1)
    if owner is not None:
        scoped_definition = next(
            (item for item in analysis.definitions if item.name == owner),
            None,
        )
        if scoped_definition is not None and token.text in scoped_definition.parameter_names:
            return _ResolvedSymbol("parameter", token.text, scoped_definition.line, owner)

    call_candidates = [
        call for call in analysis.calls if call.line == token.line + 1 and call.name == token.text
    ]
    if call_candidates and token in _call_tokens(document, line=token.line + 1, name=token.text):
        call = call_candidates[0]
        if (
            call.binding == "workflow"
            and call.selected_definition_line is not None
            and _navigation_is_safe(analysis, line=call.line)
        ):
            return _ResolvedSymbol("workflow", call.name, call.selected_definition_line)

    if token.text.isidentifier():
        if _is_named_argument(document, token):
            for call in analysis.calls:
                if call.line != token.line + 1 or call.selected_definition_line is None:
                    continue
                for binding in call.argument_bindings:
                    if binding.argument_name == token.text and binding.parameter == token.text:
                        return _ResolvedSymbol(
                            "parameter",
                            token.text,
                            call.selected_definition_line,
                            call.name,
                        )
    return None


def _completion_range(document: DocumentSnapshot, position: LspPosition) -> LspRange | None:
    try:
        index = position_to_index(document.text, position)
        line_start, line_end = line_bounds(document.text, position.line)
    except PositionError:
        return None
    token = _token_at(document, position)
    if token is not None:
        return token.range(document.text)
    prefix = index
    while prefix > line_start and document.text[prefix - 1] in (_TOKEN_BODY | frozenset(".")):
        prefix -= 1
    suffix = index
    while suffix < line_end and document.text[suffix] in (_TOKEN_BODY | frozenset(".")):
        suffix += 1
    return range_from_indices(document.text, prefix, suffix)


def _operation_detail(name: str, metadata: object) -> tuple[str, str]:
    signature = _bounded(_metadata_value(metadata, "signature", f"{name}(...)"), maximum=300)
    maturity = _bounded(_metadata_value(metadata, "maturity", "unknown"), maximum=40)
    capability = _bounded(_metadata_value(metadata, "capability", "unknown"), maximum=80)
    effects_value = _metadata_value(metadata, "side_effects", ())
    effects = (
        tuple(str(item) for item in effects_value)
        if isinstance(effects_value, (tuple, list))
        else ()
    )
    destructive = bool(_metadata_value(metadata, "destructive", False))
    executes = bool(_metadata_value(metadata, "executes_callable", False))
    optional = _metadata_value(metadata, "optional_dependency", None)
    summary = f"{signature} · {maturity} · {capability}"
    docs = [f"`{signature}`", "", f"Maturity: **{maturity}**", f"Capability: `{capability}`"]
    docs.append(f"Side effects: {', '.join(effects) if effects else 'none'}")
    docs.append(f"Destructive: {'yes' if destructive else 'no'}")
    docs.append(f"Executes callbacks: {'yes' if executes else 'no'}")
    if optional is not None:
        docs.append(f"Optional dependency: `{_bounded(optional, maximum=200)}`")
    raw_arguments = _metadata_value(metadata, "arguments", ())
    arguments = (
        tuple(item for item in raw_arguments if isinstance(item, ExtensionArgument))
        if isinstance(raw_arguments, (tuple, list))
        else ()
    )
    argument_schema = _metadata_value(metadata, "argument_schema_version", None)
    if argument_schema == MANIFEST_SCHEMA_VERSION:
        for argument in arguments:
            status = "required" if argument.required else "optional"
            sensitivity = "sensitive" if argument.sensitive else "public"
            docs.append(
                f"Argument `{argument.name}` ({status}, {sensitivity}): "
                f"{', '.join(argument.roles)} — {argument.description}"
            )
    elif isinstance(argument_schema, str):
        docs.append("Argument semantics: unavailable in legacy manifest metadata")
    description = _metadata_value(metadata, "description", None)
    if description:
        docs.extend(("", _bounded(description, maximum=500)))
    return summary, "\n\n".join(docs[:2]) + "\n\n" + "  \n".join(docs[2:])


@dataclass(frozen=True)
class LanguageService:
    """Derived views over snapshots; never constructs a runtime namespace."""

    include_preview_completions: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.include_preview_completions, bool):
            raise ValueError("completion-configuration")

    def diagnostics(self, document: DocumentSnapshot) -> AuthoringReport:
        report = report_source(document.text, file=document.uri, context=document.context)
        return AuthoringReport(
            report.file,
            tuple(
                sorted(
                    (*report.diagnostics, *document.context_diagnostics),
                    key=lambda item: (
                        item.range.start.line,
                        item.range.start.column,
                        item.code,
                        item.message,
                    ),
                )
            ),
        )

    def lsp_diagnostics(self, document: DocumentSnapshot) -> tuple[dict[str, object], ...]:
        report = self.diagnostics(document)
        result: list[dict[str, object]] = []
        for item in report.diagnostics[:MAX_DIAGNOSTICS]:
            try:
                line = item.range.start.line - 1
                line_start, line_end = line_bounds(document.text, line)
                start_index = min(line_start + item.range.start.column - 1, line_end)
                start = index_to_position(document.text, start_index)
                if item.range.end is None:
                    end = start
                else:
                    end_line = item.range.end.line - 1
                    end_start, end_bound = line_bounds(document.text, end_line)
                    end_index = min(end_start + item.range.end.column - 1, end_bound)
                    end = index_to_position(document.text, end_index)
            except PositionError:
                start = LspPosition(0, 0)
                end = start
            diagnostic: dict[str, object] = {
                "code": item.code,
                "data": {
                    "schema_version": LANGUAGE_SERVICE_CONTRACT_VERSION,
                    "subsystem": item.subsystem,
                    "suggestion": item.suggestion,
                },
                "message": item.message,
                "range": LspRange(start, end).to_dict(),
                "severity": _SEVERITY[item.severity],
                "source": "flow",
            }
            if item.tags:
                diagnostic["tags"] = [_DIAGNOSTIC_TAG[tag] for tag in item.tags]
            result.append(diagnostic)
        return tuple(result)

    def context(self, document: DocumentSnapshot) -> ProjectEntryContext:
        context = document.context or WorkflowAnalysisContext()
        return ProjectEntryContext(
            document.project,
            document.entry,
            document.profile,
            document.entry_names,
            tuple(sorted(context.extension_namespaces)),
        )

    def completions(
        self, document: DocumentSnapshot, position: LspPosition
    ) -> tuple[CompletionItem, ...]:
        replacement = _completion_range(document, position)
        if replacement is None or not _is_code_position(document, position):
            return ()
        analysis = _analysis(document)
        context = document.context or WorkflowAnalysisContext()
        items: dict[str, CompletionItem] = {}

        def add(item: CompletionItem) -> None:
            items.setdefault(item.label, item)

        for name in _KEYWORDS:
            add(
                CompletionItem(
                    name,
                    14,
                    "Flow language keyword · stable",
                    "Stable Flow language keyword.",
                    replacement,
                    symbol_id=_symbol_id("keyword", name),
                )
            )
        for name, metadata in OPERATION_METADATA.items():
            maturity = str(_metadata_value(metadata, "maturity", "unknown"))
            if bool(_metadata_value(metadata, "internal", False)) or maturity == "simulated":
                continue
            if maturity == "preview" and not self.include_preview_completions:
                continue
            detail, documentation = _operation_detail(name, metadata)
            add(
                CompletionItem(
                    name,
                    3,
                    detail,
                    documentation,
                    replacement,
                    symbol_id=_symbol_id("operation", name),
                )
            )
        for name in sorted(SAFE_PYTHON_BUILTIN_NAMES):
            add(
                CompletionItem(
                    name,
                    3,
                    f"{name}(...) · safe builtin",
                    "Safe expression builtin; static tooling never invokes it.",
                    replacement,
                    symbol_id=_symbol_id("builtin", name),
                )
            )
        if analysis is not None:
            for definition in analysis.definitions:
                signature = f"{definition.name}({', '.join(definition.parameter_names)})"
                add(
                    CompletionItem(
                        definition.name,
                        3,
                        f"workflow {signature}",
                        f"File-local workflow defined at line {definition.line}.",
                        replacement,
                        symbol_id=_symbol_id(
                            "workflow", definition.name, f"{document.uri}:{definition.line}"
                        ),
                    )
                )
            owner = analysis.scopes.get(position.line + 1)
            scoped_definition = next(
                (item for item in analysis.definitions if item.name == owner),
                None,
            )
            if scoped_definition is not None:
                for parameter in scoped_definition.parameters:
                    add(
                        CompletionItem(
                            parameter.name,
                            6,
                            f"parameter of workflow {scoped_definition.name}",
                            replacement=replacement,
                            symbol_id=_symbol_id(
                                "parameter",
                                parameter.name,
                                f"{document.uri}:{scoped_definition.line}",
                            ),
                        )
                    )
        for namespace in sorted(context.extension_namespaces):
            add(
                CompletionItem(
                    namespace,
                    9,
                    "selected extension namespace · preview",
                    "Data-only metadata from the selected extension lock.",
                    replacement,
                    symbol_id=_symbol_id("extension-namespace", namespace),
                )
            )
        for name, extension_metadata in sorted(context.extension_operations.items()):
            maturity = str(_metadata_value(extension_metadata, "maturity", "unknown"))
            if maturity == "simulated" or (
                maturity == "preview" and not self.include_preview_completions
            ):
                continue
            detail, documentation = _operation_detail(name, extension_metadata)
            add(
                CompletionItem(
                    name,
                    3,
                    detail,
                    documentation,
                    replacement,
                    symbol_id=_symbol_id("extension-hook", name),
                )
            )
        return tuple(
            sorted(items.values(), key=lambda item: (item.label.casefold(), item.label, item.kind))
        )[:MAX_COMPLETION_ITEMS]

    def hover(self, document: DocumentSnapshot, position: LspPosition) -> HoverResult | None:
        token = _token_at(document, position)
        if token is None:
            return None
        metadata = OPERATION_METADATA.get(token.text)
        if metadata is not None and not bool(_metadata_value(metadata, "internal", False)):
            _detail, documentation = _operation_detail(token.text, metadata)
            return HoverResult(documentation, token.range(document.text))
        context = document.context or WorkflowAnalysisContext()
        extension_metadata = context.extension_operations.get(token.text)
        if extension_metadata is not None:
            _detail, documentation = _operation_detail(token.text, extension_metadata)
            return HoverResult(documentation, token.range(document.text))
        if token.text in SAFE_PYTHON_BUILTIN_NAMES:
            return HoverResult(
                f"`{token.text}(...)`\n\nSafe expression builtin.",
                token.range(document.text),
            )
        analysis = _analysis(document)
        if analysis is None:
            return None
        resolved = _resolved_symbol(document, position, analysis)
        if resolved is None:
            return None
        definition = next(
            (item for item in analysis.definitions if item.line == resolved.definition_line),
            None,
        )
        if definition is None:
            return None
        if resolved.kind == "workflow":
            signature = f"{definition.name}({', '.join(definition.parameter_names)})"
            value = (
                f"`workflow {signature}`\n\n"
                f"File-local workflow · defined at line {definition.line}."
            )
        else:
            value = (
                f"`{resolved.name}`\n\nParameter of workflow `{definition.name}` · "
                f"defined at line {definition.line}."
            )
        return HoverResult(value, token.range(document.text))

    def definitions(
        self, document: DocumentSnapshot, position: LspPosition
    ) -> tuple[Location, ...]:
        analysis = _analysis(document)
        if analysis is None:
            return ()
        resolved = _resolved_symbol(document, position, analysis)
        if resolved is None:
            return ()
        definition = next(
            (item for item in analysis.definitions if item.line == resolved.definition_line),
            None,
        )
        if definition is None:
            return ()
        if resolved.kind == "workflow":
            token = _definition_token(document, definition)
        else:
            token = next(
                (
                    item
                    for item in _parameter_tokens(document, definition)
                    if item.text == resolved.name
                ),
                None,
            )
        return () if token is None else (_location(document, token),)

    def references(
        self,
        document: DocumentSnapshot,
        position: LspPosition,
        *,
        include_declaration: bool = True,
    ) -> tuple[Location, ...]:
        analysis = _analysis(document)
        if analysis is None:
            return ()
        resolved = _resolved_symbol(document, position, analysis)
        if resolved is None:
            return ()
        locations: set[Location] = set()
        definition = next(
            (item for item in analysis.definitions if item.line == resolved.definition_line),
            None,
        )
        if definition is None:
            return ()
        if resolved.kind == "workflow":
            if include_declaration:
                token = _definition_token(document, definition)
                if token is not None:
                    locations.add(_location(document, token))
            for call in analysis.calls:
                if (
                    call.binding != "workflow"
                    or call.selected_definition_line != definition.line
                    or not _navigation_is_safe(analysis, line=call.line)
                ):
                    continue
                for token in _call_tokens(document, line=call.line, name=call.name):
                    locations.add(_location(document, token))
        else:
            parameter_tokens = _parameter_tokens(document, definition)
            declaration = next(
                (token for token in parameter_tokens if token.text == resolved.name),
                None,
            )
            if include_declaration and declaration is not None:
                locations.add(_location(document, declaration))
            for token in _tokens(document):
                if token.text != resolved.name or token == declaration:
                    continue
                if (
                    definition.line < token.line + 1 <= definition.end_line
                    and analysis.scopes.get(token.line + 1) == definition.name
                    and not _is_named_argument(document, token)
                ):
                    locations.add(_location(document, token))
            for call in analysis.calls:
                if call.selected_definition_line != definition.line:
                    continue
                if any(
                    binding.argument_name == resolved.name and binding.parameter == resolved.name
                    for binding in call.argument_bindings
                ):
                    for token in _line_tokens(document, call.line):
                        if token.text == resolved.name and _is_named_argument(document, token):
                            locations.add(_location(document, token))
        return tuple(sorted(locations))[:MAX_REFERENCE_RESULTS]

    def symbols(self, document: DocumentSnapshot) -> tuple[DocumentSymbol, ...]:
        analysis = _analysis(document)
        if analysis is None:
            return ()
        symbols: list[DocumentSymbol] = []
        for definition in analysis.definitions:
            name_token = _definition_token(document, definition)
            if name_token is None:
                continue
            line_start, _line_end = line_bounds(document.text, definition.line - 1)
            _end_start, end_index = line_bounds(document.text, definition.end_line - 1)
            children = tuple(
                DocumentSymbol(
                    parameter.name,
                    13,
                    token.range(document.text),
                    token.range(document.text),
                    detail="workflow parameter",
                )
                for parameter, token in zip(
                    definition.parameters,
                    _parameter_tokens(document, definition),
                    strict=False,
                )
            )
            symbols.append(
                DocumentSymbol(
                    definition.name,
                    12,
                    range_from_indices(document.text, line_start, end_index),
                    name_token.range(document.text),
                    children,
                    f"workflow({', '.join(definition.parameter_names)})",
                )
            )
        definition_lines = {item.line for item in analysis.definitions}
        for line_number in range(1, line_count(document.text) + 1):
            if line_number in definition_lines or line_number in analysis.scopes:
                continue
            start, end = line_bounds(document.text, line_number - 1)
            raw = document.text[start:end]
            if len(raw) != len(raw.lstrip(" \t")):
                continue
            code = strip_comment(raw)
            name: str | None = None
            assignment = DECLARATIVE_PATTERNS["assign"].match(code)
            capture = re.search(r"->\s*([A-Za-z_][A-Za-z0-9_]*)\s*$", code)
            loop = DECLARATIVE_PATTERNS["for"].match(code)
            if assignment is not None:
                name = assignment.group(1)
            elif capture is not None:
                name = capture.group(1)
            elif loop is not None:
                name = loop.group(1)
            if name is None:
                continue
            token = next(
                (item for item in _line_tokens(document, line_number) if item.text == name),
                None,
            )
            if token is not None:
                token_range = token.range(document.text)
                symbols.append(DocumentSymbol(name, 13, token_range, token_range))
        return tuple(sorted(symbols, key=lambda item: (item.range.start, item.name)))

    def formatting(self, document: DocumentSnapshot) -> tuple[TextEdit, ...]:
        try:
            text = format_source(document.text, context=document.context)
        except (FormatError, MemoryError, RecursionError, UnicodeError, ValueError):
            return ()
        if text == document.text:
            return ()
        return (
            TextEdit(
                LspRange(LspPosition(0, 0), index_to_position(document.text, len(document.text))),
                text,
            ),
        )


__all__ = [
    "LANGUAGE_SERVICE_CONTRACT_VERSION",
    "MAX_COMPLETION_ITEMS",
    "MAX_DIAGNOSTICS",
    "MAX_DOCUMENT_BYTES",
    "MAX_REFERENCE_RESULTS",
    "CompletionItem",
    "DocumentSnapshot",
    "DocumentSymbol",
    "HoverResult",
    "LanguageService",
    "Location",
    "ProjectEntryContext",
    "TextEdit",
    "resolve_document_snapshot",
]
