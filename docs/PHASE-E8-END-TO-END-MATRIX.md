# Phase E8 — Synthetic end-to-end validation matrix

## Coverage
E8 exercises the complete synthetic pipeline from artifact detection and analyzer dispatch through canonical findings, evidence correlation, protocol classification, operation contracts, backend plans, generator handoff, CS3 scaffold generation, and manifest verification.

Fixtures cover web source bundles, HAR captures, JVM archives, and a separately injected custom analyzer adapter for an otherwise unknown artifact. An unsupported unknown artifact remains a hard failure.

## Assertions
- Static and HAR observations remain INFERRED and cannot authorize runtime execution.
- HAR request/response records correlate only by shared entry provenance; secrets and payloads remain absent.
- Custom analyzer plugins can extend the registry without changing the orchestrator implementation.
- Explicitly confirmed synthetic request evidence can create a declarative runtime plan, but the plan performs zero network requests.
- Backend plans remain disabled and require real-app validation.
- Generated package manifests are verified after each fixture.

## Scope exclusions
No real APK, target app, live interception, production endpoint, credentials, or playback service is used. This validates pipeline consistency and scaffold generation, not actual integration behavior.