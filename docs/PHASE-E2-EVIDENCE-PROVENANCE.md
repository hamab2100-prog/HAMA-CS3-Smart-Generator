# Phase E2 — Evidence provenance and runtime authorization

## Evidence classification
Every normalized evidence item now carries both a confidence level and an
origin kind. Supported kinds distinguish static source, static binary,
archive strings, captured network requests/responses, authentication flows,
session flows, playback flows, manual verification, and unknown provenance.

Confidence answers **how certain the observation is**. Kind answers **what
produced the observation**. These are separate dimensions.

## Runtime authorization
A runtime operation plan requires:
- confidence `CONFIRMED`;
- a non-empty source and locator; and
- evidence kind `NETWORK_REQUEST` or `MANUAL_VERIFIED`.

Static source/binary findings and endpoint-like strings remain useful discovery
clues, but cannot authorize runtime mappings even if they are confirmed as
facts about the code or archive. This prevents a static code reference from
being mistaken for a request that actually occurs at runtime.

## Sensitive flows
`NETWORK_RESPONSE`, `AUTH_FLOW`, `SESSION_FLOW`, and `PLAYBACK_FLOW`
are represented distinctly so future analyzers can record them without
collapsing them into generic endpoint evidence. Their presence alone does not
authorize an outbound runtime request.

The bounded web/source scanner now also flags static references to common
authentication and session indicators (for example authorization headers,
token identifiers, cookies, session identifiers, and CSRF markers). It stores
only a normalized indicator name and source locator; it does not copy nearby
source values or token contents. These findings are labeled `INFERRED` and
`STATIC_SOURCE`, so they are discovery hints, not proof of a working login,
session, or authentication exchange.

## Current boundary
Built-in APK, source-tree, and archive analyzers label their evidence according
to static origin. Direct network capture and manual verification are accepted
as explicit future evidence sources, but no live capture engine or target-app
authentication/playback validation is claimed in this phase.
