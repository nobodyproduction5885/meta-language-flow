ifeq ($(OS),Windows_NT)
PYTHON ?= python
else
PYTHON ?= python3
endif

ROOT_DIR := $(realpath $(dir $(lastword $(MAKEFILE_LIST))))

.PHONY: install lint format style typecheck core-contract example-contract project-ruleset contract-registry cli-contract portability-contract atomicity-contract private-beta-contract private-beta-wheel m11-corpus-contract authoring-diagnostic-contract formatter-contract language-service-contract lsp-contract editor-contract editor-node-contract authoring-scale-contract authoring-wheel-contract workflow-contract extension-contract sqlite-contract extension-cli-contract privacy-contract extension-wheel-contract project-manifest-contract project-lock-contract project-policy-contract project-bundle-contract policy-contract bundle-contract receipt-contract project-cli-contract project-contract project-wheel-contract test coverage security metrics policy quality-gate ci

install:
	$(PYTHON) -m pip install -e .[dev]

lint:
	ruff check src tests scripts

format:
	ruff check --fix src tests scripts

style: lint

typecheck:
	mypy src

core-contract:
	$(PYTHON) scripts/check_core_contract.py

example-contract:
	$(PYTHON) scripts/check_example_contract.py

project-ruleset:
	$(PYTHON) scripts/check_project_ruleset.py

contract-registry:
	$(PYTHON) scripts/check_contract_registry.py

cli-contract:
	$(PYTHON) -m pytest -q tests/test_contract_registry.py

portability-contract:
	$(PYTHON) -m pytest -q tests/test_portability.py tests/test_symlink_portability.py

atomicity-contract:
	$(PYTHON) -m pytest -q tests/test_atomic.py

private-beta-contract:
	$(PYTHON) -m pytest -q tests/test_contract_registry.py tests/test_portability.py tests/test_symlink_portability.py tests/test_atomic.py tests/test_private_beta_scale.py

private-beta-wheel:
	$(PYTHON) scripts/smoke_private_beta_wheel.py

m11-corpus-contract:
	$(PYTHON) -m pytest -q tests/test_m11_corpus.py

authoring-diagnostic-contract:
	$(PYTHON) -m pytest -q tests/test_authoring.py

formatter-contract:
	$(PYTHON) -m pytest -q tests/test_formatter.py

language-service-contract:
	$(PYTHON) -m pytest -q tests/test_language_positions.py tests/test_language_service.py

lsp-contract:
	$(PYTHON) -m pytest -q tests/test_lsp.py

editor-contract:
	$(PYTHON) scripts/check_editor_contract.py

editor-node-contract:
	$(PYTHON) scripts/check_editor_node.py

authoring-scale-contract:
	$(PYTHON) -m pytest -q tests/test_authoring_scale.py

authoring-wheel-contract:
	$(PYTHON) scripts/smoke_authoring_wheel.py

workflow-contract:
	$(PYTHON) -m pytest -q tests/test_workflow_contract.py

extension-contract:
	$(PYTHON) -m pytest -q tests/test_extensions.py tests/test_extension_contract.py tests/test_extensions_loader.py

sqlite-contract:
	$(PYTHON) -m pytest -q tests/test_sqlite_extension.py

extension-cli-contract:
	$(PYTHON) -m pytest -q tests/test_extension_cli.py

privacy-contract:
	$(PYTHON) -m pytest -q tests/test_extensions.py::test_staged_errors_do_not_retain_raw_invocation_markers tests/test_extensions_loader.py::test_failed_hook_registration_is_atomic_and_redacts_extension_failure tests/test_extensions_loader.py::test_failed_hook_invocation_records_only_safe_metadata tests/test_telemetry.py::test_exporter_failure_logging_redacts_repr_and_exception_text tests/test_project.py::test_project_logging_and_summary_do_not_disclose_environment_values tests/test_cli.py::test_cli_project_inspect_apply_redacts_environment_values

extension-wheel-contract:
	$(PYTHON) scripts/smoke_extension_wheel.py

project-manifest-contract:
	$(PYTHON) -m pytest -q tests/test_project_manifest.py

project-lock-contract:
	$(PYTHON) -m pytest -q tests/test_project_lock.py

project-policy-contract:
	$(PYTHON) -m pytest -q tests/test_policy.py

policy-contract: project-policy-contract

project-bundle-contract:
	$(PYTHON) -m pytest -q tests/test_bundle.py

bundle-contract: project-bundle-contract

receipt-contract:
	$(PYTHON) -m pytest -q tests/test_receipt.py

project-cli-contract:
	$(PYTHON) -m pytest -q tests/test_project_cli.py

project-contract: project-manifest-contract project-lock-contract project-policy-contract project-bundle-contract receipt-contract project-cli-contract

project-wheel-contract:
	$(PYTHON) scripts/smoke_project_wheel.py

test:
	$(PYTHON) scripts/run_tests.py

coverage: test

security:
	$(PYTHON) scripts/security_check.py

metrics:
	$(PYTHON) scripts/collect_metrics.py --json

policy:
	$(PYTHON) scripts/check_no_binaries.py

quality-gate:
	$(PYTHON) scripts/quality_gate.py

ci: quality-gate
