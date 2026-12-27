from __future__ import annotations

from pathlib import Path

import pytest

from flow.project_manifest import ProjectManifestError, load_manifest


def _symlink_or_skip(link: Path, target: Path, *, directory: bool = False) -> None:
    try:
        link.symlink_to(target, target_is_directory=directory)
    except (NotImplementedError, OSError) as exc:
        pytest.skip(f"filesystem cannot create test symlinks: {type(exc).__name__}")


@pytest.mark.parametrize("escape", ["entry", "policy", "extension-lock", "working-directory"])
def test_project_artifact_symlink_escape_fails_closed(tmp_path: Path, escape: str) -> None:
    root = tmp_path / "project"
    outside = tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    (root / "flows").mkdir()
    (root / "flows" / "main.flow").write_text('print "ok"\n', encoding="utf-8")
    (root / "flow.policy.toml").write_text(
        '[policy]\nschema_version = "1.0"\n', encoding="utf-8"
    )
    (root / "flow.extensions.lock.json").write_text(
        '{"extensions":[],"flow_version":"2.2.0a1","schema_version":"1.0",'
        '"selection":{"sources":[]}}\n',
        encoding="utf-8",
    )
    (outside / "entry.flow").write_text('print "outside"\n', encoding="utf-8")
    (outside / "policy.toml").write_text(
        '[policy]\nschema_version = "1.0"\n', encoding="utf-8"
    )
    (outside / "lock.json").write_text("{}\n", encoding="utf-8")
    entry = "flows/main.flow"
    policy = "flow.policy.toml"
    lockfile = "flow.extensions.lock.json"
    working_dir = "."
    if escape == "entry":
        (root / "flows" / "main.flow").unlink()
        _symlink_or_skip(root / "flows" / "main.flow", outside / "entry.flow")
    elif escape == "policy":
        (root / policy).unlink()
        _symlink_or_skip(root / policy, outside / "policy.toml")
    elif escape == "extension-lock":
        (root / lockfile).unlink()
        _symlink_or_skip(root / lockfile, outside / "lock.json")
    else:
        _symlink_or_skip(root / "runtime-link", outside, directory=True)
        working_dir = "runtime-link"
    manifest = (
        '[project]\nschema_version = "1.0"\nname = "demo"\ndefault_entry = "main"\n\n'
        f'[entries]\nmain = "{entry}"\n\n'
        f'[extensions]\nlockfile = "{lockfile}"\nsources = []\n\n'
        f'[policy]\npath = "{policy}"\n\n'
        f'[runtime]\nworking_dir = "{working_dir}"\n'
    )
    path = root / "flow.toml"
    path.write_text(manifest, encoding="utf-8")
    with pytest.raises(ProjectManifestError):
        load_manifest(path)
