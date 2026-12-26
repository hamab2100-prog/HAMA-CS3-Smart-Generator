# HAMA CS3 Smart Generator — Android

Flutter Android client with a black-and-gold interface and separate upload, analysis, and result screens.

## Implemented local engines

- APK ZIP integrity validation and archive inventory.
- Multi-DEX discovery and bounds-checked DEX identifier parsing.
- DEX string, type, class, superclass, and method-symbol extraction.
- Android binary XML manifest decoding for package/version, permissions, application label, and activity names.
- Technology-family and content-domain indicators, explicitly labelled as static-analysis leads.
- SHA-256 source fingerprint and a structured evidence report.

## Generator status

The Python analyzer and Cloudstream generator are maintained in `hama-cs3-analyzer/`. CI builds synthetic Cloudstream projects, packages `.cs3` files, and validates the manifest and DEX class hierarchy.

The Android client is not yet connected to that Python generation pipeline. Its current downloadable result is an analysis-evidence ZIP, not an installable `.cs3` plugin.

## Evidence and safety boundaries

Static strings, class names, and inheritance are not proof of live API behavior. Endpoints, request mappings, authentication/session logic, and playback resolution must be confirmed from authorized evidence before a provider runtime can be enabled. The generator must not invent service URLs, credentials, signatures, or stream addresses.

A successful Android build or synthetic CS3 build proves compilation and archive structure only; it does not prove that an app-specific provider works in Cloudstream.

## Android build acceptance boundary

The Android CI build must verify Dart analysis, Flutter tests, and debug/release APK compilation. Passing that build verifies the mobile client only. It does not connect the client to the Python analyzer, generate a real app-specific Provider, or validate a CS3 plugin inside Cloudstream.
