"""Bounded stdio-only LSP 3.17 subset for Flow."""

# The protocol dispatcher is intentionally exhaustive and centralized.
# ruff: noqa: PLR0911, PLR0912, PLR0915

from __future__ import annotations

import json
import sys
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import BinaryIO, Final, TextIO

from . import __version__
from .authoring import AUTHORING_DIAGNOSTIC_SCHEMA_VERSION
from .formatter import FORMATTER_CONTRACT_VERSION
from .language_positions import LspPosition, PositionError
from .language_service import (
    LANGUAGE_SERVICE_CONTRACT_VERSION,
    DocumentSnapshot,
    LanguageService,
    resolve_document_snapshot,
    watched_uri_identity,
)
from .telemetry import FlowTelemetry, get_global_telemetry

LSP_CAPABILITY_CONTRACT_VERSION: Final = "1.0"
MAX_MESSAGE_BYTES: Final = 4_000_000
MAX_HEADER_BYTES: Final = 8_192
MAX_HEADERS: Final = 32
MAX_OPEN_DOCUMENTS: Final = 128
MAX_CANCELLED_REQUESTS: Final = 1_024
MAX_URI_CHARACTERS: Final = 2_048
MAX_WATCHED_CHANGES: Final = 256
MAX_METHOD_CHARACTERS: Final = 128
MAX_ID_CHARACTERS: Final = 256
JSONRPC_VERSION: Final = "2.0"

_MISSING: Final = object()
_LANGUAGE_METHODS: Final = frozenset(
    {
        "textDocument/completion",
        "textDocument/definition",
        "textDocument/documentSymbol",
        "textDocument/formatting",
        "textDocument/hover",
        "textDocument/references",
    }
)
_KNOWN_METHODS: Final = _LANGUAGE_METHODS | frozenset(
    {
        "$/cancelRequest",
        "exit",
        "initialize",
        "initialized",
        "shutdown",
        "textDocument/didChange",
        "textDocument/didClose",
        "textDocument/didOpen",
        "workspace/didChangeConfiguration",
        "workspace/didChangeWatchedFiles",
    }
)


class ProtocolError(ValueError):
    """One bounded framing or JSON failure."""

    def __init__(self, category: str, *, fatal: bool = False) -> None:
        self.category = category
        self.fatal = fatal
        super().__init__(category)


class RequestError(ValueError):
    """One bounded JSON-RPC request failure."""

    def __init__(self, code: int, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(message)


def _json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ProtocolError("duplicate-json-key")
        result[key] = value
    return result


def _non_finite(_value: str) -> object:
    raise ProtocolError("non-finite-json")


def _read_message(stream: BinaryIO | None = None) -> dict[str, object] | None:
    """Read one exactly framed JSON-RPC object from a binary stream."""

    source = sys.stdin.buffer if stream is None else stream
    headers: dict[str, str] = {}
    count = 0
    while True:
        raw = source.readline(MAX_HEADER_BYTES + 1)
        if raw == b"":
            if not headers:
                return None
            raise ProtocolError("truncated-header", fatal=True)
        if len(raw) > MAX_HEADER_BYTES:
            raise ProtocolError("header-limit", fatal=True)
        if raw in {b"\r\n", b"\n"}:
            break
        count += 1
        if count > MAX_HEADERS:
            raise ProtocolError("header-count", fatal=True)
        try:
            decoded = raw.decode("ascii").rstrip("\r\n")
        except UnicodeDecodeError:
            raise ProtocolError("header-encoding", fatal=True) from None
        if ":" not in decoded:
            raise ProtocolError("invalid-header", fatal=True)
        key, value = decoded.split(":", 1)
        normalized = key.strip().casefold()
        if not normalized or normalized in headers:
            raise ProtocolError("duplicate-header", fatal=True)
        headers[normalized] = value.strip()
    if "content-length" not in headers:
        raise ProtocolError("missing-content-length")
    raw_length = headers["content-length"]
    if not raw_length or not raw_length.isascii() or not raw_length.isdecimal():
        raise ProtocolError("invalid-content-length")
    normalized_length = raw_length.lstrip("0") or "0"
    maximum_length = str(MAX_MESSAGE_BYTES)
    if len(normalized_length) > len(maximum_length) or (
        len(normalized_length) == len(maximum_length)
        and normalized_length > maximum_length
    ):
        raise ProtocolError("message-limit", fatal=True)
    length = int(normalized_length)
    payload = source.read(length)
    if len(payload) != length:
        raise ProtocolError("truncated-payload", fatal=True)
    try:
        decoded_payload = payload.decode("utf-8")
    except UnicodeDecodeError:
        raise ProtocolError("payload-encoding") from None
    try:
        value = json.loads(
            decoded_payload,
            object_pairs_hook=_json_object,
            parse_constant=_non_finite,
        )
    except ProtocolError:
        raise
    except (json.JSONDecodeError, MemoryError, RecursionError, ValueError):
        raise ProtocolError("invalid-json") from None
    if not isinstance(value, dict):
        raise ProtocolError("request-object")
    return value


def _send(value: Mapping[str, object], stream: BinaryIO | None = None) -> None:
    """Write one deterministic JSON-RPC frame and flush it."""

    destination = sys.stdout.buffer if stream is None else stream
    data = json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    destination.write(f"Content-Length: {len(data)}\r\n\r\n".encode("ascii") + data)
    destination.flush()


def _valid_id(value: object) -> bool:
    return value is None or (
        not isinstance(value, bool)
        and isinstance(value, (int, str))
        and (not isinstance(value, str) or len(value) <= MAX_ID_CHARACTERS)
    )


def _required_mapping(value: object) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise RequestError(-32602, "Invalid params")
    return value


def _required_text(value: object) -> str:
    if not isinstance(value, str) or not value:
        raise RequestError(-32602, "Invalid params")
    return value


def _required_uri(value: object) -> str:
    uri = _required_text(value)
    if len(uri) > MAX_URI_CHARACTERS or any(ord(character) < 32 for character in uri):
        raise RequestError(-32602, "Invalid params")
    return uri


def _required_version(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise RequestError(-32602, "Invalid params")
    return value


@dataclass
class LspServer:
    """One sequential, stream-injected LSP server session."""

    input_stream: BinaryIO
    output_stream: BinaryIO
    error_stream: TextIO
    service: LanguageService
    telemetry: FlowTelemetry = field(default_factory=get_global_telemetry)

    def __post_init__(self) -> None:
        self.documents: dict[str, DocumentSnapshot] = {}
        self.state = "new"
        self.cancelled_ids: set[int | str | None] = set()
        self.profile: str | None = None

    def _log(self, category: str) -> None:
        print(f"flow-lsp: {category[:80]}", file=self.error_stream, flush=True)

    def _response(self, request_id: object, result: object) -> None:
        _send(
            {"id": request_id, "jsonrpc": JSONRPC_VERSION, "result": result},
            self.output_stream,
        )

    def _error(self, request_id: object, code: int, message: str) -> None:
        self.telemetry.increment("lsp_protocol_errors_total", code=str(code))
        _send(
            {
                "error": {"code": code, "message": message[:160]},
                "id": request_id,
                "jsonrpc": JSONRPC_VERSION,
            },
            self.output_stream,
        )

    def _publish(self, document: DocumentSnapshot) -> None:
        diagnostics = list(self.service.lsp_diagnostics(document))
        self.telemetry.increment(
            "lsp_diagnostic_publications_total",
            result="diagnostics" if diagnostics else "clean",
        )
        self.telemetry.gauge("lsp_diagnostics", len(diagnostics))
        _send(
            {
                "jsonrpc": JSONRPC_VERSION,
                "method": "textDocument/publishDiagnostics",
                "params": {
                    "diagnostics": diagnostics,
                    "uri": document.uri,
                    "version": document.version,
                },
            },
            self.output_stream,
        )

    def _clear_diagnostics(self, uri: str) -> None:
        _send(
            {
                "jsonrpc": JSONRPC_VERSION,
                "method": "textDocument/publishDiagnostics",
                "params": {"diagnostics": [], "uri": uri},
            },
            self.output_stream,
        )

    def _initialize(self) -> dict[str, object]:
        return {
            "capabilities": {
                "completionProvider": {"resolveProvider": False, "triggerCharacters": ["."]},
                "definitionProvider": True,
                "documentFormattingProvider": True,
                "documentSymbolProvider": True,
                "experimental": {
                    "flowContracts": {
                        "authoringDiagnostic": AUTHORING_DIAGNOSTIC_SCHEMA_VERSION,
                        "formatter": FORMATTER_CONTRACT_VERSION,
                        "languageService": LANGUAGE_SERVICE_CONTRACT_VERSION,
                        "lsp": LSP_CAPABILITY_CONTRACT_VERSION,
                    }
                },
                "hoverProvider": True,
                "positionEncoding": "utf-16",
                "referencesProvider": True,
                "textDocumentSync": {"change": 1, "openClose": True},
            },
            "serverInfo": {"name": "flow", "version": __version__},
        }

    def _document_uri(self, params: Mapping[str, object]) -> str:
        text_document = _required_mapping(params.get("textDocument"))
        return _required_uri(text_document.get("uri"))

    def _position(self, params: Mapping[str, object]) -> LspPosition:
        raw = _required_mapping(params.get("position"))
        try:
            return LspPosition(raw.get("line"), raw.get("character"))  # type: ignore[arg-type]
        except PositionError:
            raise RequestError(-32602, "Invalid params") from None

    def _did_open(self, params: Mapping[str, object]) -> None:
        raw = _required_mapping(params.get("textDocument"))
        uri = _required_uri(raw.get("uri"))
        version = _required_version(raw.get("version"))
        text = raw.get("text")
        if not isinstance(text, str):
            raise RequestError(-32602, "Invalid params")
        if uri in self.documents:
            return
        if len(self.documents) >= MAX_OPEN_DOCUMENTS:
            self._log("document-count-limit")
            return
        try:
            document = resolve_document_snapshot(
                uri,
                version,
                text,
                profile=self.profile,
            )
        except (TypeError, UnicodeError, ValueError):
            self._log("document-limit")
            return
        self.documents[document.uri] = document
        self._publish(document)

    def _did_change(self, params: Mapping[str, object]) -> None:
        raw = _required_mapping(params.get("textDocument"))
        uri = _required_uri(raw.get("uri"))
        version = _required_version(raw.get("version"))
        current = self.documents.get(uri)
        if current is None or version <= current.version:
            return
        changes = params.get("contentChanges")
        if not isinstance(changes, list) or len(changes) != 1:
            raise RequestError(-32602, "Invalid params")
        change = _required_mapping(changes[0])
        if "range" in change or "rangeLength" in change or not isinstance(change.get("text"), str):
            raise RequestError(-32602, "Invalid params")
        try:
            document = DocumentSnapshot(
                current.uri,
                version,
                change["text"],  # type: ignore[arg-type]
                context=current.context,
                project=current.project,
                entry=current.entry,
                entry_names=current.entry_names,
                profile=current.profile,
                watch_uris=current.watch_uris,
                context_diagnostics=current.context_diagnostics,
            )
        except (TypeError, UnicodeError, ValueError):
            self._log("document-limit")
            return
        self.documents[document.uri] = document
        self._publish(document)

    def _did_close(self, params: Mapping[str, object]) -> None:
        uri = self._document_uri(params)
        if self.documents.pop(uri, None) is not None:
            self._clear_diagnostics(uri)

    def _configuration(self, params: Mapping[str, object]) -> None:
        settings = params.get("settings", {})
        if not isinstance(settings, Mapping):
            return
        flow = settings.get("flow", settings)
        if not isinstance(flow, Mapping):
            return
        preview = flow.get("previewCompletions")
        if isinstance(preview, bool):
            self.service = LanguageService(include_preview_completions=preview)
        profile = flow.get("authoringProfile")
        if profile is None or (isinstance(profile, str) and len(profile) <= 256):
            self.profile = profile or None
        self._refresh_documents()

    def _refresh_documents(self, changed_uris: frozenset[str] | None = None) -> None:
        for uri, current in tuple(self.documents.items()):
            if changed_uris is not None and not changed_uris.intersection(
                current.watch_uris
            ):
                continue
            refreshed = resolve_document_snapshot(
                current.uri,
                current.version,
                current.text,
                profile=self.profile,
                previous_context=current,
            )
            self.documents[uri] = refreshed
            self._publish(refreshed)

    def _watched_files(self, params: Mapping[str, object]) -> None:
        changes = params.get("changes")
        if not isinstance(changes, list) or len(changes) > MAX_WATCHED_CHANGES:
            raise RequestError(-32602, "Invalid params")
        changed: set[str] = set()
        for raw_change in changes:
            change = _required_mapping(raw_change)
            changed.add(watched_uri_identity(_required_uri(change.get("uri"))))
        self._refresh_documents(frozenset(changed))

    def _language_request(
        self,
        method: str,
        params: Mapping[str, object],
    ) -> object:
        uri = self._document_uri(params)
        document = self.documents.get(uri)
        if document is None:
            if method == "textDocument/hover":
                return None
            return []
        if method == "textDocument/documentSymbol":
            return [item.to_dict() for item in self.service.symbols(document)]
        if method == "textDocument/formatting":
            options = params.get("options")
            if options is not None and not isinstance(options, Mapping):
                raise RequestError(-32602, "Invalid params")
            return [item.to_dict() for item in self.service.formatting(document)]
        position = self._position(params)
        if method == "textDocument/completion":
            return {
                "isIncomplete": False,
                "items": [
                    item.to_dict() for item in self.service.completions(document, position)
                ],
            }
        if method == "textDocument/hover":
            result = self.service.hover(document, position)
            return None if result is None else result.to_dict()
        if method == "textDocument/definition":
            return [item.to_dict() for item in self.service.definitions(document, position)]
        if method == "textDocument/references":
            context = params.get("context", {})
            if not isinstance(context, Mapping):
                raise RequestError(-32602, "Invalid params")
            include = context.get("includeDeclaration", True)
            if not isinstance(include, bool):
                raise RequestError(-32602, "Invalid params")
            return [
                item.to_dict()
                for item in self.service.references(
                    document,
                    position,
                    include_declaration=include,
                )
            ]
        raise RequestError(-32601, "Method not found")

    def _handle(self, request: dict[str, object]) -> int | None:
        if request.get("jsonrpc") != JSONRPC_VERSION:
            raise RequestError(-32600, "Invalid Request")
        method = request.get("method")
        if (
            not isinstance(method, str)
            or not method
            or len(method) > MAX_METHOD_CHARACTERS
        ):
            # A server that issues no requests may safely ignore client responses.
            if "id" in request and ("result" in request or "error" in request):
                return None
            raise RequestError(-32600, "Invalid Request")
        raw_id = request.get("id", _MISSING)
        if raw_id is not _MISSING and not _valid_id(raw_id):
            raise RequestError(-32600, "Invalid Request")
        is_request = raw_id is not _MISSING
        self.telemetry.increment(
            "lsp_messages_total",
            kind="request" if is_request else "notification",
            method=method if method in _KNOWN_METHODS else "other",
        )
        params_value = request.get("params", {})
        if not isinstance(params_value, Mapping):
            raise RequestError(-32602, "Invalid params")
        params = params_value

        if method == "exit":
            return 0 if self.state == "shutdown" else 1
        if method == "$/cancelRequest":
            cancelled = params.get("id", _MISSING)
            if (
                cancelled is not _MISSING
                and _valid_id(cancelled)
                and len(self.cancelled_ids) < MAX_CANCELLED_REQUESTS
            ):
                self.cancelled_ids.add(cancelled)
                self.telemetry.increment("lsp_cancellations_total")
            return None
        if is_request and raw_id in self.cancelled_ids:
            self.cancelled_ids.discard(raw_id)
            self._error(raw_id, -32800, "Request cancelled")
            return None

        if self.state == "shutdown":
            if is_request:
                self._error(raw_id, -32600, "Invalid Request")
            return None
        if method == "initialize":
            if not is_request or self.state != "new":
                if is_request:
                    self._error(raw_id, -32600, "Invalid Request")
                return None
            self.state = "running"
            self._response(raw_id, self._initialize())
            return None
        if self.state == "new":
            if is_request:
                self._error(raw_id, -32002, "Server not initialized")
            return None
        if method == "initialized":
            return None
        if method == "shutdown":
            if not is_request:
                return None
            self.state = "shutdown"
            self._response(raw_id, None)
            return None
        if method == "textDocument/didOpen":
            self._did_open(params)
            return None
        if method == "textDocument/didChange":
            self._did_change(params)
            return None
        if method == "textDocument/didClose":
            self._did_close(params)
            return None
        if method == "workspace/didChangeConfiguration":
            self._configuration(params)
            return None
        if method == "workspace/didChangeWatchedFiles":
            self._watched_files(params)
            return None

        if method in _LANGUAGE_METHODS:
            if is_request:
                self._response(raw_id, self._language_request(method, params))
            return None
        if is_request:
            self._error(raw_id, -32601, "Method not found")
        return None

    def run(self) -> int:
        while True:
            try:
                request = _read_message(self.input_stream)
            except ProtocolError as error:
                if error.fatal:
                    self._log(f"protocol-{error.category}")
                    return 1
                self._error(None, -32700, "Parse error")
                continue
            if request is None:
                return 0 if self.state == "shutdown" else 1
            try:
                outcome = self._handle(request)
            except RequestError as error:
                if "id" in request:
                    request_id = request.get("id") if _valid_id(request.get("id")) else None
                    self._error(request_id, error.code, error.message)
                continue
            except (MemoryError, RecursionError, TypeError, UnicodeError, ValueError):
                if "id" in request:
                    request_id = request.get("id") if _valid_id(request.get("id")) else None
                    self._error(request_id, -32603, "Internal error")
                self._log("internal-error")
                continue
            if outcome is not None:
                return outcome


def serve_stdio(
    input_stream: BinaryIO | None = None,
    output_stream: BinaryIO | None = None,
    error_stream: TextIO | None = None,
    *,
    service: LanguageService | None = None,
) -> int:
    """Serve one sequential LSP session over injected streams or process stdio."""

    server = LspServer(
        sys.stdin.buffer if input_stream is None else input_stream,
        sys.stdout.buffer if output_stream is None else output_stream,
        sys.stderr if error_stream is None else error_stream,
        service or LanguageService(),
    )
    return server.run()


__all__ = [
    "JSONRPC_VERSION",
    "LSP_CAPABILITY_CONTRACT_VERSION",
    "MAX_CANCELLED_REQUESTS",
    "MAX_HEADER_BYTES",
    "MAX_MESSAGE_BYTES",
    "MAX_OPEN_DOCUMENTS",
    "MAX_URI_CHARACTERS",
    "MAX_WATCHED_CHANGES",
    "LspServer",
    "ProtocolError",
    "serve_stdio",
]
