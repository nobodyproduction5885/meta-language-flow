# Flow · Current scope

Compose checklist commands and data pipelines in a small Python-based language.

The Python language package and the editor extension have separate checks. Editor-host acceptance requires a separate isolated editor session.

## Validation boundaries

Start with the [source instructions](../README.md) and the [example or implementation](../examples/core/archive_roundtrip.flow). Compare the observed result with the expected behavior before relying on it.

Run `python scripts/check-public-source.py` with Python 3.10 or later for an offline link and inventory check. It does not install dependencies, start a service or validate application behavior.

## Test references

- [`tests/test_archives.py`](../tests/test_archives.py)
- [`tests/test_atomic.py`](../tests/test_atomic.py)
- [`tests/test_authoring_scale.py`](../tests/test_authoring_scale.py)

## Reporting results

Record the commit, operating system, tool versions, exact command and observed output. Distinguish source checks from interactive use, installation and release qualification. Mark checks that require unavailable inputs as unverified.

## Language and editor checks

Install the language package in a dedicated environment, then consult the [contract registry](CONTRACT_REGISTRY.md) and [extension host limits](EXTENSION_HOST_ACCEPTANCE_CONTRACT.md). A passing language example does not exercise an editor.
