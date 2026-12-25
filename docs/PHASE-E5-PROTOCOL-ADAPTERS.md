# Phase E5 — Evidence-led protocol adapters

## Protocol families
E5 introduces separate normalization adapters for REST, GraphQL, custom protocols, and unknown/unclassified traffic. A plugin can add a custom protocol adapter through the `hama_cs3.protocol_adapters` entry-point group without editing the analysis core.

## Conservative classification
- REST is classified as DECLARED only when an analyzer explicitly supplies `protocol_family=rest`.
- A `/graphql` path is only an INFERRED_CANDIDATE, not proof of GraphQL semantics.
- GraphQL operation type, selection schema, variables schema, REST payload schema, and custom message schema remain unknown unless observed evidence supplies them.
- HTTP/HTTPS transport alone is never treated as proof of REST.
- Custom protocols require an explicit bounded `protocol_id`.

## Output contract
Each finding receives a protocol descriptor with classification, transport, method, endpoint template, protocol identifier, observed operation name, request-shape status, and evidence references. Sensitive payloads, credentials, headers, cookies, and query values are not copied.

## Runtime boundary
This phase only normalizes evidence and prepares adapter metadata. It performs no network I/O, does not construct request bodies, and does not authorize runtime execution. Existing confirmed-evidence gates remain unchanged.

## Validation
Synthetic tests cover declared REST, inferred GraphQL candidates, declared GraphQL, custom adapter extension, unknown traffic, and invalid plugin contracts.