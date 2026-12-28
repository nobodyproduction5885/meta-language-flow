# Flow

**Developer tool** · Source under review

Compose checklist commands and data pipelines in a small Python-based language.

[Current scope](docs/STATUS.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md)

## Try a small example

Start with [`examples/core/archive_roundtrip.flow`](examples/core/archive_roundtrip.flow).

Install the built wheel in a disposable environment. From an empty working directory run `python -m flow run <absolute-path-to-archive_roundtrip.flow>` with the actual example path. Expect `Wrote archive-result.txt` and the text `archive payload` in that file. The example also creates a source folder, archive and restore directory. The language and editor extension have distinct validation paths. See the [editor contract](docs/EDITOR_INTEGRATION_CONTRACT.md).

## Scope and data

The Python language package and the editor extension have separate checks. Editor-host acceptance requires a separate isolated editor session.

Use fictional inputs in a separate workspace. Keep credentials, personal data, exports and backups outside the checkout.

## Check the source

Use a dedicated Python environment that meets the [project requirements](pyproject.toml). Install the Python `build` frontend in that environment before building a wheel. Start in a clean checkout at the repository root.

```sh
python -m build --wheel
```

These checks cover selected components. See [validation boundaries](docs/STATUS.md) before using the results to assess a release.

## License

[Source-available evaluation](LICENSE) applies to the original project material. Third-party components retain their own terms.
