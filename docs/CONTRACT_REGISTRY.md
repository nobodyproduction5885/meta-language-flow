# Flow contracts

[Source of record](../src/flow/contracts.py) · [Check the registry](../scripts/check_contract_registry.py)

Run `python scripts/check_contract_registry.py` with the local language package installed. Compare each format with its own version and compatibility policy.

## Editor Integration contract

Unpublished local editor client and stdio language-server boundary.

Version `1.0` · preview · breaking-versioned

Declared by `flow.editor_contract.EDITOR_INTEGRATION_CONTRACT_VERSION`.

## Language Service contract

Immutable non-executing editor queries.

Version `1.0` · preview · breaking-versioned

Declared by `flow.language_service.LANGUAGE_SERVICE_CONTRACT_VERSION`.

## LSP capability contract

Bounded Flow language server over standard input and output.

Version `1.0` · preview · breaking-versioned

Declared by `flow.lsp.LSP_CAPABILITY_CONTRACT_VERSION`.

## Authoring Diagnostic schema

Bounded non-executing source diagnostics.

Version `1.0` · preview · breaking-versioned

Declared by `flow.authoring.AUTHORING_DIAGNOSTIC_SCHEMA_VERSION`.

## Authoring Batch schema

Deterministic project-wide static diagnostic reports.

Version `1.0` · preview · breaking-versioned

Declared by `flow.authoring.AUTHORING_BATCH_SCHEMA_VERSION`.

## Formatter contract

Semantic-preserving canonical Flow source formatting.

Version `1.0` · preview · breaking-versioned

Declared by `flow.formatter.FORMATTER_CONTRACT_VERSION`.

## Inspection report

Static source inspection evidence.

Version `1.1` · stable · breaking-versioned

Declared by `flow.inspection.INSPECTION_SCHEMA_VERSION`.

## Static execution plan

Ordered non-executing workflow plan.

Version `1.0` · stable · breaking-versioned

Declared by `flow.planning.PLAN_SCHEMA_VERSION`.

## Extension Manifest

Public extension metadata schema.

Version `2.0` · preview · breaking-versioned

Declared by `flow.extensions.contracts.MANIFEST_SCHEMA_VERSION`.

## Extension Lock

Deterministic selected-extension metadata.

Version `2.0` · preview · breaking-versioned

Declared by `flow.extensions.lock.LOCK_SCHEMA_VERSION`.

## Project Manifest

Canonical flow.toml project definition.

Version `1.0` · preview · breaking-versioned

Declared by `flow.project_manifest.MANIFEST_SCHEMA_VERSION`.

## Project Lock

Exact-byte project reproducibility evidence.

Version `1.0` · preview · breaking-versioned

Declared by `flow.project_lock.PROJECT_LOCK_SCHEMA_VERSION`.

## Execution Policy

Static execution-governance rules.

Version `1.0` · preview · breaking-versioned

Declared by `flow.policy.POLICY_SCHEMA_VERSION`.

## Policy Evaluation

Explainable policy decision evidence.

Version `1.0` · preview · breaking-versioned

Declared by `flow.policy.POLICY_EVALUATION_SCHEMA_VERSION`.

## Bundle Manifest

Canonical bounded project bundle metadata.

Version `1.0` · preview · breaking-versioned

Declared by `flow.bundle.BUNDLE_SCHEMA_VERSION`.

## Bundle File Index

Exact member identities and digests.

Version `1.0` · preview · breaking-versioned

Declared by `flow.bundle.FILE_INDEX_SCHEMA_VERSION`.

## Execution Receipt

Privacy-safe canonical run evidence.

Version `1.0` · preview · breaking-versioned

Declared by `flow.receipt.RECEIPT_SCHEMA_VERSION`.

## Capability maturity vocabulary

Stable, preview, and simulated capability classification.

Version `1.0` · stable · breaking-versioned

Declared by `flow.capabilities.CAPABILITY_CONTRACT_VERSION`.

## Concrete side-effect vocabulary

Audited concrete operation-effect classifications.

Version `1.0` · stable · breaking-versioned

Declared by `flow.capabilities.SIDE_EFFECT_CONTRACT_VERSION`.

## CLI command contract

Parser-derived commands, arguments, formats, targeting, effects, and exits.

Version `1.0` · stable · breaking-versioned

Declared by `flow.cli_contract.CLI_CONTRACT_VERSION`.
