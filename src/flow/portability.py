"""Host-independent path and text rules for public Flow artifact identities."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal

_DRIVE_PREFIX: Final = re.compile(r"^[A-Za-z]:")
_RESERVED_DEVICE: Final = re.compile(r"^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?$", re.I)
MAX_PUBLIC_COMPONENT_LENGTH: Final = 255


class PortabilityError(ValueError):
    """A bounded failure for an ambiguous public identity or unsupported text."""


PathRole = Literal["artifact", "manifest", "source-literal", "working-directory"]


def path_identity(value: str, *, role: PathRole) -> str:
    """Apply the role-aware public path contract and return a slash identity."""

    if not isinstance(value, str) or not value or "\x00" in value:
        raise PortabilityError("path must be a non-empty NUL-free string")
    if value.startswith(("/", "\\")) or _DRIVE_PREFIX.match(value):
        raise PortabilityError("absolute, rooted, UNC, and drive paths are not portable identities")
    if role in {"artifact", "source-literal"} and "\\" in value:
        raise PortabilityError(f"backslashes are ambiguous for {role} paths")
    normalized = value.replace("\\", "/")
    if role in {"source-literal", "working-directory"} and normalized == ".":
        return "."
    components = normalized.split("/")
    for component in components:
        if component in ("", ".", ".."):
            raise PortabilityError("empty and relative path components are not allowed")
        if len(component) > MAX_PUBLIC_COMPONENT_LENGTH:
            raise PortabilityError("path component exceeds the portable length limit")
        if component.endswith((".", " ")):
            raise PortabilityError("trailing dots and spaces are ambiguous on Windows")
        if _RESERVED_DEVICE.fullmatch(component):
            raise PortabilityError("Windows reserved device names are not portable")
        if unicodedata.normalize("NFC", component) != component:
            raise PortabilityError("path components must use NFC Unicode")
    return "/".join(components)


def public_path_identity(value: str) -> str:
    """Validate a manifest-declared relative path for compatibility callers."""

    return path_identity(value, role="manifest")


def validate_distinct_identities(values: Iterable[str]) -> tuple[str, ...]:
    """Reject exact, casefold, or Unicode collisions without silently merging them."""

    identities: list[str] = []
    seen: dict[str, str] = {}
    for value in values:
        identity = public_path_identity(value)
        collision_key = unicodedata.normalize("NFC", identity).casefold()
        previous = seen.get(collision_key)
        if previous is not None:
            raise PortabilityError(f"portable path identity collision: {previous!r}")
        seen[collision_key] = identity
        identities.append(identity)
    return tuple(identities)


def decode_utf8_source(data: bytes) -> str:
    """Decode UTF-8 or UTF-8 BOM and normalize supported newlines for parsing only."""

    if not isinstance(data, bytes):
        raise PortabilityError("source input must be bytes")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise PortabilityError("source input is not valid UTF-8") from None
    return text.replace("\r\n", "\n").replace("\r", "\n")


@dataclass(frozen=True)
class FlowSource:
    """Exact source bytes paired with normalized parser text."""

    original_bytes: bytes
    text: str


def read_flow_source(path: str | Path) -> FlowSource:
    """Read one Flow source without normalizing the bytes used for identity."""

    try:
        original = Path(path).read_bytes()
    except OSError:
        raise PortabilityError("Flow source could not be read") from None
    return FlowSource(original_bytes=original, text=decode_utf8_source(original))


__all__ = [
    "MAX_PUBLIC_COMPONENT_LENGTH",
    "FlowSource",
    "PathRole",
    "PortabilityError",
    "decode_utf8_source",
    "path_identity",
    "public_path_identity",
    "read_flow_source",
    "validate_distinct_identities",
]
