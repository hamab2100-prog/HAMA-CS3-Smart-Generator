# Third-party analyzer adapter template

This folder is an installable example Python distribution. It registers the
`FixtureSourceAdapter` through the `hama_cs3.analyzers` entry-point group.

Install it into the same Python environment as the analyzer:

```bash
python -m pip install -e examples/hama-cs3-analyzer-plugin-template
```

Copy this folder to create a separate adapter distribution, then:

1. Give the distribution a unique package name.
2. Register a unique entry-point key under `hama_cs3.analyzers`.
3. Implement `name`, `supports(artifact)`, and `analyze(artifact)`.
4. Set `api_version = 1`; keep the adapter evidence-first and bounded.
5. Install the distribution into the analyzer's Python environment.

The fixture intentionally supports only a synthetic metadata marker and does
not inspect or execute real applications.
