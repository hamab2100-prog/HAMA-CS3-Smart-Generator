# Phase E6 — Adaptive operation contract synthesis

## Scope
E6 derives typed, reviewable operation candidates from canonical findings and protocol descriptors. It does not create executable mappings or assume that a capability name is correct.

## Mapping policy
- Known capability leaves can produce an INFERRED_CANDIDATE domain mapping.
- EVIDENCE_BACKED_CANDIDATE requires explicit `cs3_domain` metadata, a DECLARED protocol family, and confirmed request evidence.
- Unknown capabilities remain UNMAPPED.
- Every contract sets `execution_ready=false`.

## Schema policy
Request/response schema hints are accepted only when the corresponding evidence reference exactly matches a CONFIRMED request or response observation (or an explicitly reviewed manual evidence item). The normalizer retains structural JSON-schema fields only. It drops defaults, examples, enum values, constants, credentials, tokens, cookies, and sensitive property names. Depth, property count, and node count are bounded.

## Boundaries
No payload values, credentials, endpoints, pagination behavior, auth strategy, or playback semantics are invented. A confirmed request does not prove a successful response. A synthesized contract is a candidate for review, not a working integration.

## Validation
Synthetic tests cover inferred vs evidence-backed mapping, unknown domains, evidence-bound schema acceptance, sensitive-field removal, and schema size/depth limits.