from __future__ import annotations

from flow.contracts import registry_json_bytes
from flow.inspection import format_json as inspection_json
from flow.inspection import inspect_source
from flow.planning import format_json as plan_json
from flow.planning import plan_source


def _linear_workflows(count: int) -> str:
    definitions: list[str] = ["workflow step0(value):\n  return value\n"]
    for index in range(1, count):
        definitions.append(
            f"workflow step{index}(value):\n"
            f"  step{index - 1}(value) -> result\n"
            "  return result\n"
        )
    definitions.append(f'step{count - 1}("ok") -> result\nprint(result)\n')
    return "\n".join(definitions)


def test_large_flow_file_has_exact_repeated_inspection_and_plan_output() -> None:
    source = "\n".join(
        f'read("inputs/item-{index:04d}.txt") -> value_{index}' for index in range(2_000)
    ) + "\n"
    inspection = inspection_json(inspect_source(source, file="large.flow"))
    plan = plan_json(plan_source(source, file="large.flow"))
    assert inspection == inspection_json(inspect_source(source, file="large.flow"))
    assert plan == plan_json(plan_source(source, file="large.flow"))
    assert len(plan_source(source, file="large.flow").steps) == 2_000


def test_long_acyclic_workflow_graph_is_finite_and_deterministic() -> None:
    source = _linear_workflows(200)
    first = plan_source(source, file="linear.flow")
    second = plan_source(source, file="linear.flow")
    assert first.compile_status == "ok"
    assert plan_json(first) == plan_json(second)
    assert len(first.steps) == 400
    assert len(first.steps) < len(source.splitlines())


def test_repeated_contract_exports_are_byte_identical_and_bounded() -> None:
    outputs = {registry_json_bytes() for _ in range(100)}
    assert len(outputs) == 1
    output = outputs.pop()
    assert len(output) < 250_000
    assert output.endswith(b"\n")
