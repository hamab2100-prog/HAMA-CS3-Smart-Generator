# Phase E3 — Offline network-capture evidence import

## Implemented
The analyzer recognizes HAR (`*.har`) files and imports request/response
metadata through the `network.har.import` adapter. Import is offline and
bounded to 10 MiB per file and 2,000 entries.

For each supported request it retains only:
- HTTP(S) scheme and allowed method;
- a sanitized path template;
- a local entry index as evidence locator;
- a source-kind label and an explicit `INFERRED` confidence.

For responses it retains only a validated HTTP status code and the evidence
locator. It does not retain hostnames, query strings, fragments, credentials,
headers, cookies, request bodies, response bodies, or raw URL values.
Long identifier-like, numeric, UUID-like, and email-like path segments are
replaced with `{redacted}`.

## Trust boundary
A HAR file is untrusted input and can be edited or fabricated. Therefore
imported events are never upgraded to `CONFIRMED`, even though the evidence
kind identifies a network request/response record. They cannot authorize a
runtime operation plan. Manual verification remains a separate explicit step.

## Limits
This is an offline metadata importer, not a packet sniffer, proxy, TLS
interceptor, credential collector, or live application test. It does not prove
that an endpoint is currently reachable or that authentication/playback works.
