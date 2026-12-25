# Phase D — Universal Runtime and Adaptive Integration

**Status:** Synthetic implementation and CI verification complete. Real-application validation remains intentionally deferred to the final integration stage, as agreed.

## Architecture delivered

- Artifact classification is separate from analysis adapters.
- Canonical findings normalize capabilities, operations, protocol hints, paths, evidence provenance, and confidence.
- Analyzer adapters are registered independently through `hama_cs3.analyzers`.
- Runtime adapters are independently registered through `hama_cs3.runtime_adapters`.
- The universal orchestrator dispatches to all matching adapters and preserves each finding's evidence.
- The CS3 generator consumes the normalized handoff and remains conservative when evidence is incomplete.

## Built-in analyzer coverage

| Artifact family | Current built-in coverage | Evidence boundary |
|---|---|---|
| Android APK | Existing adaptive static analyzer | Uses its detailed analysis report and evidence |
| Web bundle / source tree | Bounded static request-call scanner | Findings are INFERRED |
| JVM archive | Bounded endpoint-string scanner | Findings are INFERRED |
| iOS archive | Bounded endpoint-string scanner for ZIP-based IPA | Findings are INFERRED |
| Android AAB / APKS | Bounded endpoint-string scanner for recognized ZIP archives | Findings are INFERRED |
| ZIP-based desktop packages | Bounded endpoint-string scanner | Findings are INFERRED |
| Other desktop installers / protected formats | Classification only or unsupported | Requires a dedicated adapter |

Recognizing an artifact is not equivalent to deeply understanding its implementation. Additional adapters can be installed without editing the universal orchestrator or generator.

## Runtime and Cloudstream bridge

The generated Cloudstream provider exposes:
- search;
- home and category pages;
- details;
- series episodes;
- playback links;
- subtitle links and per-resource headers.

The backend is explicitly injected and defaults to `null`. The generated project does not invent a server, endpoint, API key, login flow, or media URL. It remains inert until a verified backend is supplied.

Runtime request planning supports evidence-gated HTTP/REST/JSON/GraphQL candidates and custom protocol adapters. Request headers are explicit. Session contracts provide separate interfaces for secure session storage, authentication/refresh policy, and request authorization. The host must implement those contracts using the target application's proven behavior and platform-secure storage.

## Safety and evidence rules

- Static request strings and source call sites are not treated as confirmed live API behavior.
- Only findings with explicit CONFIRMED evidence can produce executable runtime plans.
- Unknown protocols require a registered adapter.
- Runtime planning performs no network requests.
- No target APK was executed and no real app was tested in this phase.
- Protected, encrypted, obfuscated, DRM-gated, or inaccessible artifacts may remain partially or wholly unanalyzable.

## Verification

GitHub Actions run **#105** completed successfully:
- Python analyzer and universal adapter tests;
- generator and runtime configuration tests;
- synthetic legacy Android-report generation and Cloudstream build;
- synthetic web artifact analysis, universal report handoff, CS3 generation, and Cloudstream build;
- cryptographic interoperability checks.

Run: https://github.com/hamab2100-prog/HAMA-CS3-Smart-Generator/actions/runs/51862345971

**Verified commit:** `deee102c2968fc08c1211ca49d1c02a34212b011978e71b354304ae47e5afc6b`

## Remaining final-stage work

The following cannot be honestly marked complete without a real target application and its permitted test environment:
1. Confirm the actual API operations, request/response schemas, authentication, and session lifecycle.
2. Confirm real playback URLs, headers, subtitle behavior, and any app-specific player requirements.
3. Implement or select the matching backend and runtime adapter from observed evidence.
4. Run the generated provider against the real application/service and fix integration-specific mismatches.

These checks remain deferred until the user's new app is ready for final integration testing.
