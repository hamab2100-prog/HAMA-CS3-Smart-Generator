# Phase F2 — Android component and dependency map

## Delivered scope
- Normalize manifest component inventories for activities, services, receivers, and providers.
- Add conservative candidate roles using component names only.
- Detect broad dependency capability families from static library references.
- Keep classifications explicitly static/inferred and emit no source excerpts, endpoints, tokens, headers, or payloads.

## Safety and evidence policy
A class-name match is a candidate role, not proof of runtime use or reachability. A library reference is not proof that a dependency is active. Unknown and unclassified components remain visible without being assigned a fabricated role. The feature does not execute an APK or contact application services.

## Validation
Synthetic tests cover component-role candidates, duplicate handling, dependency families, and malformed/empty input.

## Not claimed
This phase does not infer authentication, live API contracts, playback success, or runtime call graphs. Those require separate authorized evidence and later validation.
