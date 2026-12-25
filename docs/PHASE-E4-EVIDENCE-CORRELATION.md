# Phase E4 — Evidence normalization, correlation, and review gate

## Scope
E4 adds a technology-neutral correlation layer over canonical findings. It pairs request and response observations only when they share explicit capture provenance: source, capture format, and entry index. It never infers relationships from URL similarity, timestamps, naming, or proximity.

## Exchange model
Each correlated exchange contains request observations, response observations, and explicitly keyed auth/session/playback flow observations. Current HAR imports populate request and response records. Static auth/session observations without a shared capture key remain uncorrelated.

Correlation states are MATCHED, REQUEST_ONLY, and RESPONSE_ONLY. Every exchange starts as NOT_REVIEWED and runtime_authorized=false. Imported HAR evidence remains INFERRED.

## Human review gate
An explicit ACCEPT/REJECT decision, reviewer, rationale, and review reference are required. ACCEPT creates a separate MANUAL_VERIFIED evidence item and never mutates the original observation. REJECT cannot create verification evidence.

## Safety and limitations
- No live interception, app execution, or real APK testing.
- No credentials, tokens, headers, cookies, query values, or bodies are copied.
- A matched pair does not prove authentication success, session validity, endpoint stability, or playback success.
- Correlation alone never authorizes runtime plans.
- Flow correlation is absent unless an adapter supplies the same explicit capture provenance key.

## Validation
Synthetic tests cover matching, missing provenance, distinct entries, explicit acceptance, rejection, and fail-closed review validation.