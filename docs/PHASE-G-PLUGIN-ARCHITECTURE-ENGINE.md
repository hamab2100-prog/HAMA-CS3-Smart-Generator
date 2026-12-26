# Phase G — Generic Cloudstream plugin architecture engine

This phase formalizes the reusable structure learned from inspecting a real CS3 package without copying its provider identity, endpoints, credentials, signatures, or private protocol implementation.

## Generated architecture

- Plugin entry class extending Cloudstream `Plugin`.
- `load(Context)` lifecycle and `registerMainAPI` registration.
- Provider extending `MainAPI`.
- Hook contracts for main page, search, details, playback links and supported types.
- Typed media, category, season, episode, playback and subtitle models.
- Separate network/session and playback-resolver integration boundaries.
- DEX packaging and compatibility validation requirements.

## Release rule

A generated project can compile with generic interfaces while remaining runtime-blocked. App-specific network mappings, authentication/session behavior, response schemas and playback resolution must come from confirmed, authorized evidence. Static class names alone are not enough. Unknown behavior remains blocked; no fake endpoints or credentials are emitted.

## Scope

This is a reusable architecture engine for arbitrary APK analysis inputs. It is not a promise that every APK can be converted into a working Cloudstream provider: non-provider applications, encrypted or server-gated flows, unsupported runtimes and missing evidence can make conversion partial or impossible.
