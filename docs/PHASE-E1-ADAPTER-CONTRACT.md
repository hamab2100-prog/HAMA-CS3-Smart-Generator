# Phase E1 — Versioned analyzer adapter contract

## Purpose
Phase E1 makes third-party analyzer adapters independently installable while
keeping the universal analysis core technology-neutral.

## Extension point
Python distributions may register adapters in the
`hama_cs3.analyzers` entry-point group. Each entry point resolves to either
an adapter instance or a zero-argument factory. An adapter implements:

- `name`: unique stable identifier (letters, digits, dot, underscore, hyphen).
- `supports(artifact)`: returns a boolean for an `ArtifactDescriptor`.
- `analyze(artifact)`: yields only `CanonicalFinding` objects.
- `api_version`: optional integer; omitted means version 1.

The current contract version is **1**. An explicitly incompatible version is
rejected before analysis. Duplicate names and invalid adapters fail clearly;
they are not silently skipped.

## Trust boundary
Installed entry-point plugins are executable Python code. Install only trusted
packages. The analyzer validates the interface but does not sandbox plugin code.
Plugins must not perform network requests or execute the analyzed application.
They should bound file reads, redact secrets, preserve evidence provenance, and
never upgrade inferred observations to confirmed evidence.

## Compatibility
Existing in-tree and third-party adapters that implement the original
`name/supports/analyze` interface remain compatible because an omitted
`api_version` is treated as version 1. A future breaking contract requires a
new explicit API version and migration plan.

## Validation boundary
This phase validates registration and dispatch contracts using synthetic
fixtures. It does not claim deep support for every platform or package format,
and does not test a real target APK.
