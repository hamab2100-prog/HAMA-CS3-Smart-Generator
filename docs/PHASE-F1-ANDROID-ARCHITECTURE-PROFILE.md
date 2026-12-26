# Phase F1 — Evidence-bounded Android architecture profile

## Delivered

The universal APK analysis report now includes an optional
`android_architecture_profile` generated from the existing detailed static
APK report. The profile is attached only when the selected artifact is an
Android APK and an adapter supplies a source report.

The versioned profile records:

- Structural component counts: activities, services, receivers, providers,
  and native ABI count.
- Static indicators for the presentation model, network layer, local
  persistence, and playback integration.
- The analyzer engines that contributed findings.
- Explicit limitations and a `STATIC_ONLY` boundary.

## Classification policy

Architectural labels are candidate indicators, not runtime conclusions.
Missing or ambiguous evidence stays `UNKNOWN`. A WebView and native UI signal
is reported as a hybrid/WebView candidate. Static library references do not
prove that a component is active, reachable, or used by a particular screen.

The profile contains no raw source excerpts, request URLs, credentials,
headers, cookies, request/response bodies, or executable runtime mappings.

## Integration

The profile is added to the universal report as
`android_architecture_profile`. Existing `source_report` and generator
handoff behavior remain unchanged for backward compatibility.

## Validation

A dedicated synthetic unit-test module covers:

1. Native Android UI, network, and persistence indicators.
2. Mixed WebView/native indicators.
3. Missing evidence remaining unknown and sensitive values not being emitted.

GitHub Actions runs this test module as part of the existing synthetic
validation workflow.

## Not claimed

This phase does not prove live API behavior, authentication, session handling,
playback success, or compatibility with every Android app. It does not execute
the target APK or contact its services. Real-app integration remains deferred
to the separately approved final validation stage.
