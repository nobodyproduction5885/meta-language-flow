from __future__ import annotations

import unicodedata
from pathlib import Path

import pytest

from flow import cli
from flow.bundle import BundleError, FileIndexEntry
from flow.policy import ExecutionPolicy, PolicyError
from flow.portability import (
    FlowSource,
    PortabilityError,
    decode_utf8_source,
    path_identity,
    public_path_identity,
    read_flow_source,
    validate_distinct_identities,
)
from flow.project_lock import FileDigest, ProjectLockError, digest_bytes
from flow.project_manifest import ProjectManifest, ProjectManifestError


@pytest.mark.parametrize(
    "value",
    [
        "/var/lib/a.flow",
        r"C:\\tmp\\a.flow",
        r"C:tmp\\a.flow",
        r"\\rooted\\a.flow",
        r"\\\\server\\share\\a.flow",
        "a//b.flow",
        "a/./b.flow",
        "a/../b.flow",
        "a/CON",
        "a/con.txt",
        "a/COM9",
        "a/lpt1.log",
        "a/trailing. ",
        "a/nul\x00.flow",
    ],
)
def test_ambiguous_and_absolute_paths_fail_closed(value: str) -> None:
    with pytest.raises(PortabilityError):
        public_path_identity(value)


def test_forward_and_backward_relative_separators_share_public_identity() -> None:
    assert public_path_identity(r"flows\main.flow") == "flows/main.flow"
    assert public_path_identity("flows/main.flow") == "flows/main.flow"


def test_casefold_and_unicode_collisions_are_rejected() -> None:
    with pytest.raises(PortabilityError, match="collision"):
        validate_distinct_identities(["Flows/Main.flow", "flows/main.flow"])
    nfc = "flows/é.flow"
    nfd = unicodedata.normalize("NFD", nfc)
    assert public_path_identity(nfc) == nfc
    with pytest.raises(PortabilityError, match="NFC"):
        public_path_identity(nfd)


def test_long_bounded_component_and_overflow() -> None:
    assert public_path_identity("a" * 255) == "a" * 255
    with pytest.raises(PortabilityError, match="length"):
        public_path_identity("a" * 256)


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (b"print 1\n", "print 1\n"),
        (b"\xef\xbb\xbfprint 1\r\n", "print 1\n"),
        (b"print 1", "print 1"),
    ],
)
def test_utf8_bom_and_newline_parsing_contract(data: bytes, expected: str) -> None:
    assert decode_utf8_source(data) == expected


def test_invalid_utf8_fails_and_locks_hash_exact_newline_bytes() -> None:
    with pytest.raises(PortabilityError, match="UTF-8"):
        decode_utf8_source(b"\xff")
    lf = digest_bytes("flows/main.flow", b"print 1\n")
    crlf = digest_bytes("flows/main.flow", b"print 1\r\n")
    assert lf.sha256 != crlf.sha256
    assert lf.size + 1 == crlf.size


def test_roles_distinguish_canonical_artifacts_from_manifest_compatibility() -> None:
    assert path_identity(r"flows\main.flow", role="manifest") == "flows/main.flow"
    assert path_identity(".", role="working-directory") == "."
    with pytest.raises(PortabilityError, match="backslashes"):
        path_identity(r"flows\main.flow", role="artifact")
    with pytest.raises(PortabilityError, match="backslashes"):
        path_identity(r"flows\main.flow", role="source-literal")


@pytest.mark.parametrize("identity", ["flows/CON.flow", "flows/main.flow. ", "flows/é.flow"])
def test_authoritative_models_reject_nonportable_artifact_paths(identity: str) -> None:
    if identity.endswith("é.flow"):
        identity = unicodedata.normalize("NFD", identity)
    manifest_data: dict[str, object] = {
        "project": {"schema_version": "1.0", "name": "demo", "default_entry": "main"},
        "entries": {"main": identity},
    }
    with pytest.raises(ProjectManifestError):
        ProjectManifest.from_dict(manifest_data)
    digest = {"path": identity, "sha256": "0" * 64, "size": 0}
    with pytest.raises(ProjectLockError):
        FileDigest.from_dict(digest)
    with pytest.raises(BundleError):
        FileIndexEntry(path=identity, sha256="0" * 64, size=0)
    with pytest.raises(PolicyError):
        ExecutionPolicy(filesystem_read_roots=(identity,))


def test_normal_cli_project_validation_cannot_bypass_reserved_path(tmp_path: Path) -> None:
    (tmp_path / "flow.toml").write_text(
        """
[project]
schema_version = "1.0"
name = "demo"
default_entry = "main"

[entries]
main = "flows/CON.flow"
""".lstrip(),
        encoding="utf-8",
    )
    with pytest.raises(SystemExit) as raised:
        cli.main(["project", "validate", "--path", str(tmp_path)])
    assert raised.value.code == 1


def test_authoritative_source_reader_preserves_bytes_and_normalizes_parser_text(
    tmp_path: Path,
) -> None:
    source_path = tmp_path / "main.flow"
    original = b'\xef\xbb\xbfprint("portable")\r\n'
    source_path.write_bytes(original)
    source = read_flow_source(source_path)
    assert source == FlowSource(original_bytes=original, text='print("portable")\n')
    assert digest_bytes("main.flow", source.original_bytes).sha256 == digest_bytes(
        "main.flow", original
    ).sha256


def test_bom_crlf_source_works_through_all_normal_cli_surfaces(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source_path = tmp_path / "main.flow"
    source_path.write_bytes(b'\xef\xbb\xbfprint("portable")\r\n')
    cli.main(["inspect", str(source_path), "--format", "json"])
    cli.main(["plan", str(source_path), "--format", "json"])
    cli.main(["run", str(source_path), "--dry-run", "--format", "json"])
    cli.main(["run", str(source_path)])
    assert "portable" in capsys.readouterr().out


@pytest.mark.parametrize(
    "arguments",
    [
        ["inspect"],
        ["plan"],
        ["run", "--dry-run"],
        ["run"],
    ],
)
def test_invalid_utf8_fails_bounded_through_normal_cli(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    arguments: list[str],
) -> None:
    source_path = tmp_path / "invalid.flow"
    source_path.write_bytes(b"\xff")
    with pytest.raises(SystemExit) as raised:
        cli.main([arguments[0], str(source_path), *arguments[1:]])
    assert raised.value.code == 1
    assert "valid UTF-8" in capsys.readouterr().err
