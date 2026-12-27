from __future__ import annotations

import textwrap
from pathlib import Path


def scaffold_extension(target: Path, extension_name: str) -> None:
    """Generate a starter extension module."""

    class_name = "".join(part.capitalize() for part in extension_name.split(".")) + "Extension"
    namespace = extension_name.rsplit(".", maxsplit=1)[-1]
    template = f"""from __future__ import annotations

from typing import Any

from flow.extensions import (
    ExtensionHook,
    ExtensionManifest,
    FlowExtension,
    RuntimeRegistrar,
)
from flow.telemetry import FlowTelemetry


class {class_name}(FlowExtension):
    name: str = "{extension_name}"
    namespace: str = "{namespace}"
    description: str = "Describe the purpose of this extension"

    def manifest(self) -> ExtensionManifest:
        return ExtensionManifest(
            name=self.name,
            namespace=self.namespace,
            version="1.0.0",
            description=self.description,
            flow_compatibility=">=2.2.0rc1,<3.0",
            hooks=(
                ExtensionHook(
                    name="process_payload",
                    description="Process one payload.",
                    capability="{namespace}",
                    maturity="preview",
                    side_effects=("none",),
                    destructive=False,
                    executes_callable=False,
                ),
            ),
        )

    def register(self, registrar: RuntimeRegistrar, telemetry: FlowTelemetry) -> None:
        registrar("process_payload", self.process_payload)

    def process_payload(self, payload: Any = None) -> str:
        return str(payload)


EXTENSION = {class_name}()
"""
    target.write_text(textwrap.dedent(template), encoding="utf-8")


def scaffold_module(
    target_root: Path,
    module_name: str,
    *,
    create_tests: bool = True,
    tests_root: Path | None = None,
) -> tuple[Path, Path | None]:
    """Generate a Flow module skeleton and optional test file."""

    module_path = target_root / Path(*module_name.split("."))
    module_file = module_path.with_suffix(".py")
    module_file.parent.mkdir(parents=True, exist_ok=True)
    function_name = module_path.stem
    module_template = f"""from __future__ import annotations

from flow.telemetry import instrument_operation


def {function_name}(payload: str) -> str:
    \"\"\"Process *payload* and return a transformed string.\"\"\"

    with instrument_operation("module.{module_name}.{function_name}"):
        # TODO[P2][3h]: replace with domain logic (tracked by TK-20240516-005)
        return payload


__all__ = ["{function_name}"]
"""
    module_file.write_text(textwrap.dedent(module_template), encoding="utf-8")

    test_file: Path | None = None
    if create_tests and tests_root is not None:
        tests_root.mkdir(parents=True, exist_ok=True)
        test_file = tests_root / f"test_{module_name.replace('.', '_')}.py"
        test_template = f"""from __future__ import annotations

from flow.telemetry import get_global_telemetry

from {module_name} import {function_name}


def test_{function_name}_round_trip() -> None:
    telemetry = get_global_telemetry()
    baseline = telemetry.snapshot()["counters"].get(
        "operations_total|operation=module.{module_name}.{function_name}",
        0.0,
    )
    assert {function_name}("sample") == "sample"
    updated = telemetry.snapshot()["counters"].get(
        "operations_total|operation=module.{module_name}.{function_name}",
        0.0,
    )
    assert updated >= baseline
"""
        test_file.write_text(textwrap.dedent(test_template), encoding="utf-8")

    return module_file, test_file


__all__ = ["scaffold_extension", "scaffold_module"]
