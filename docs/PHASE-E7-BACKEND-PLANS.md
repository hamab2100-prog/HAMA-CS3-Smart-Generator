# Phase E7 — Multi-shape provider backend plans

## Architecture
E7 keeps the generated `ProviderBackend` domain interface independent from transport. Separate plans cover REST over injected HTTP transport, GraphQL over injected HTTP transport, and custom protocols through registered backend extensions. Unknown protocols remain blocked.

## Evidence gate
Only EVIDENCE_BACKED_CANDIDATE operations receive a plan marked REQUIRES_REAL_APP_VALIDATION. Inferred/unmapped operations remain BLOCKED_EVIDENCE_INSUFFICIENT. Every plan sets `execution_enabled=false`.

## No invented integration details
No base URL, credentials, auth scheme, session strategy, request body, GraphQL document, or custom message schema is fabricated. Endpoint templates and structural schema hints are copied only from the prior evidence-gated operation contract. Host transport and secure session services must be injected.

## Extensions
Custom backend adapters can be installed using the `hama_cs3.backend_adapters` entry-point group. Higher-priority explicit extensions take precedence; equal-priority ambiguity is rejected.

## Validation
Synthetic tests cover REST, GraphQL, custom extension, unknown protocol, insufficient evidence, and adapter conflicts. No network requests or real APK tests are performed.