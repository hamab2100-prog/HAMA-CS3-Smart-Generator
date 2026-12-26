# HAMA CS3 Smart Generator — Phase C: Comprehensive Adaptive APK Analyzer

Isolated cloud-side **static APK analysis system** designed according to the approved Phase A and Phase B architecture.

> **Scope:** Phase C analyzes APKs statically and generates a buildable Cloudstream CS3 Kotlin/Gradle plugin scaffold. It does not execute the target APK, invent source endpoints, or claim working playback.

## Engines Integrated
1. **ZIP Analyzer** — validates archive structure and inventories non-secret assets.
2. **AAPT2** — extracts package metadata when available.
3. **Androguard** — inspects manifest, components, permissions, libraries, and DEX.
4. **Apktool** — inspects decoded manifest, resources, and targeted Smali.
5. **JADX** — targeted Java/Kotlin decompilation driven by earlier triage discoveries.

Unavailable external engines are reported honestly; they are never fabricated as passing.


## Package-agnostic application and playback evidence

JADX source prioritization uses classes discovered from the APK's own manifest-package DEX inventory. The analyzer does not prioritize a fixed vendor or sample application namespace. If structural class targets are unavailable, it falls back to the bounded decompiled source set while excluding common third-party dependency namespaces.

Playback architecture reports separate static candidates for external VIEW/URI/MIME handoff, WebView media interception with a WebResourceResponse, known embedded player libraries, and native MediaExtractor/MediaCodec/render-surface pipelines. These remain **INFERRED** candidates: they do not prove a live stream, an extractable URL, or Cloudstream compatibility. Cloudstream capability remains UNKNOWN until an authorized data-flow and runtime integration is independently verified.

## Security & Privacy
- APKs are inspected statically and are never executed.
- API keys, tokens, passwords, cookies, and presigned query strings are redacted.
- The analyzer does not bypass DRM, SSL pinning, or authentication.
- Synthetic CI fixtures are used; CI does not upload or execute real APKs.

## Generate a Cloudstream CS3 plugin project
After creating \`analysis_report.json\` with the \`analyze\` command:

\`\`\`bash
python -m analyzer.cli generate-cs3 ./out_report/analysis_report.json --out-dir ./out_cs3
\`\`\`

Optional display name:

\`\`\`bash
python -m analyzer.cli generate-cs3 ./out_report/analysis_report.json --out-dir ./out_cs3 --plugin-name "My Provider"
\`\`\`

The output includes:
- A Kotlin \`@CloudstreamPlugin\` entry point registering a \`MainAPI\` provider.
- Root Gradle files and a provider-module Gradle file following the official Cloudstream plugin pattern.
- \`cs3_blueprint.json\` with evidence states and blockers.
- Build instructions and runtime limitations.

### Build the generated provider
Requires JDK 17, Android SDK, and Gradle 8.9. In the generated output directory:

\`\`\`bash
gradle --no-daemon :GeneratedProvider:assembleRelease
\`\`\`

This produces a buildable starter plugin package. The provider deliberately uses \`https://example.invalid/\` and returns no search results until verified API endpoints, request models, authentication/session behavior, and playback mapping are implemented from authorized evidence. A successful Gradle build proves compilation and packaging only; it does not prove that content loads or streams play.

### Integration preflight (no real APK required)

Every generated project also includes `integration_preflight.json`. It validates the handoff contract's structure and reports missing app-specific mappings without inventing them.

Run the preflight manually:

```bash
python -m analyzer.cli preflight-cs3 ./out_cs3/provider_contract.json
```

Exit codes: `0` means the contract has confirmed integration mappings and is ready for real-app acceptance; `3` means the contract is structurally valid but still blocked on verified app-specific evidence; `2` means invalid input or contract structure. A blocked preflight is expected for synthetic fixtures and is not presented as a working provider.

### What is deliberately not fabricated
The generator preserves confirmed/inferred/unknown evidence separately. It does not infer executable endpoints from class names, invent authentication or session behavior, or guess content/playback URLs. The generated `provider_contract.json` is the handoff contract for app-specific integration. Its operation mappings remain null until verified. The final acceptance gate is an end-to-end test against the real authorized app and the generated Cloudstream provider; synthetic CI is limited to analyzer, contract, source-generation, and build checks.

## Evidence status
The blueprint may remain \`BLOCKED\` while the Kotlin/Gradle scaffold is generated successfully. These are separate statuses: \`plugin_scaffold_status\` reports scaffold creation, while \`generation_status\` reports unresolved app-specific evidence.

### Generated artifact integrity

The generator writes all output files atomically and creates `generation_manifest.json` containing each generated relative path, byte size, and SHA-256 digest. This detects missing, modified, or path-escaping artifacts before packaging or transfer.

Verify the generated project:

```bash
python -m analyzer.cli verify-cs3 ./out_cs3/generation_manifest.json
```

Exit code `0` means every declared artifact matched its recorded size and SHA-256 digest. Exit code `2` means the manifest or one or more files are invalid. The manifest does not prove runtime integration; it proves only the integrity of the generated scaffold files.

The generator validates nested report fields before writing output. Invalid report structures are rejected with stable error identifiers instead of being coerced into fabricated evidence.


## Universal artifact analysis and adapter extensions

The universal entry point separates artifact classification from the technology-specific analyzer:

```bash
python -m analyzer.cli analyze-artifact ./input/application.apk --out-dir ./out_universal
python -m analyzer.cli analyze-artifact ./input/web-project --out-dir ./out_universal
python -m analyzer.cli generate-cs3 ./out_universal/universal_analysis.json --out-dir ./out_cs3
```

The classifier recognizes common Android APK/AAB/APKS, iOS IPA, JVM JAR/WAR/EAR, web bundles/source trees, and desktop package types. Recognition is not equivalent to analysis support: the built-in deep static adapter currently handles APK only. Other artifact kinds require a matching adapter and otherwise return an explicit unsupported-adapter result.

Third-party analyzers can register through the Python entry-point group `hama_cs3.analyzers`. Each adapter exposes a unique `name`, `supports(artifact)`, and `analyze(artifact)`; it returns only `CanonicalFinding` records with evidence provenance. Multiple adapters may inspect one artifact. New adapters do not require changes to the universal orchestrator or generator.

The canonical finding schema carries capability, operation, protocol, method, path template, evidence confidence, and adapter attributes. The generator handoff preserves these as evidence leads and deliberately leaves executable API/authentication/session/playback mappings unset. An adapter must not label a route or behavior CONFIRMED without a traceable source locator.

The universal report is `universal_analysis.json`. For APK analysis it also embeds the legacy detailed report, preserving compatibility with the existing CS3 blueprint. For other adapter-supported artifacts, the universal handoff creates a conservative CS3 scaffold with unknown application identity and explicit blockers.

**Support boundary:** this is an extensible multi-artifact architecture, not a claim that every platform or protected application can already be deeply analyzed. Encrypted, DRM-protected, obfuscated, unavailable, or unsupported artifacts may yield partial findings or no adapter match. Static inspection never executes the target application and never proves that a generated provider can authenticate, load content, or play media.


Runtime protocol adapters are independently extensible through the `hama_cs3.runtime_adapters` Python entry-point group. The built-in HTTP adapter creates REST/JSON/GraphQL request plans only when a candidate includes confirmed evidence and a safe relative path. Custom protocols can register separate adapters without changing the analyzer registry or CS3 generator. Runtime plans are descriptive only: they perform zero network requests and do not contain credentials.


### Session, authentication, and request context boundaries

Generated runtime contracts expose `ProviderSessionStore`, `ProviderAuthenticator`, and `ProviderRequestAuthorizer` independently. The host must supply secure platform storage and the target app's proven authentication flow; no OAuth grant, cookie format, token endpoint, refresh behavior, or credential is guessed or embedded. Runtime requests accept explicit headers so a verified authorizer can attach per-request context. These interfaces are extension points, not a claim that a target app's authentication has been discovered or implemented.


Built-in analyzer coverage currently includes the existing Android APK static analyzer and a bounded web/source-tree scanner for common source extensions. The web scanner reports request call sites as **INFERRED** static observations, omits source-line excerpts to avoid copying secrets, and never treats them as proven live API mappings. AAB/APKS, IPA, JVM, and desktop formats are classified where recognized but require a separately installed analyzer adapter for deeper analysis. This is deliberate: classification is not evidence of semantic support.


A second bounded archive adapter scans recognized ZIP-based JVM, iOS, Android split/bundle, and desktop containers for endpoint-like HTTP(S) strings. These are recorded as **INFERRED** only, with raw URL values and source excerpts omitted; they do not authorize runtime calls. Non-ZIP desktop installers and protected/encrypted archives remain unsupported unless a dedicated analyzer is installed.
