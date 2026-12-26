# Native 64 TV CS3 package — schema v1

## Purpose
This format is distinct from Cloudstream CS3. A `.cs3` file is a ZIP package consumed by the 64 TV importer and rendered through the 64 TV internal player.

## Package entries
- `manifest.json`: package identity, source APK metadata, status, domain evidence, integrity hashes and runtime policy.
- `catalog.json`: normalized categories, channels, movies, series, seasons and episodes.
- `source_adapter.json`: declarative, allow-listed source operations. No arbitrary code.
- `evidence.json`: redacted analysis findings and limitations.

## Status semantics
- `READY`: at least one real catalog record and one confirmed supported source operation.
- `PARTIAL`: catalog data or confirmed source operations exist, but not both.
- `BLOCKED`: only static/inferred findings exist; no usable catalog/source is fabricated.

## Supported connector declarations (v1)
`REST_JSON`, `GRAPHQL_JSON`, `M3U`, `STATIC_JSON`. A host implementation must independently implement and validate each connector. The generator does not execute endpoints.

## Security contract
- Never package APK-extracted executable code.
- Never embed passwords, API keys, bearer tokens, cookies, session identifiers or private headers.
- Endpoints must be clean HTTPS URLs without credentials, query strings or fragments.
- Authenticated sources use a 64 TV-managed user session; credentials remain in platform-secure storage.
- The 64 TV importer must enforce ZIP path/size limits and verify every SHA-256 hash before accepting a package.
- Playback resolution is declarative and must be performed only by supported host adapters. DRM, certificate pinning bypass and access-control circumvention are out of scope.

## Generator CLI
`python -m analyzer.cli generate-64tv-cs3 universal_analysis.json --out-dir ./out_64tv`
`python -m analyzer.cli verify-64tv-cs3 ./out_64tv/General-TV.cs3`

Static APK analysis alone normally produces `BLOCKED` or `PARTIAL`. A live content catalog requires independently collected, authorized evidence (for example, user-provided response captures) and verified schemas.
