# Phase H — Mobile-to-engine integration decision

## Decision

Use a separately deployed, authenticated Python analysis service as the production engine boundary. Keep Flutter as the Android client and keep the existing Python analyzer/generator as the authoritative engine.

Do not attempt to embed the current Python toolchain inside the Flutter APK. The analyzer depends on Android reverse-engineering utilities (JADX, Apktool, AAPT2 and related tooling), Python packages, bounded subprocess execution, and temporary workspace management. Bundling those tools into an Android app would create a large, fragile runtime and would duplicate the environment already used by the analyzer CI.

This decision selects an architecture; it does **not** claim that a service has been deployed or that Flutter is already connected.

## Required service contract

The service must expose versioned HTTPS endpoints:

- `GET /v1/health` — service readiness and supported engine versions only.
- `POST /v1/jobs` — authenticated multipart upload of one APK, plus an optional display name. Returns a random job ID and a short-lived per-job access token.
- `GET /v1/jobs/{job_id}` — authenticated job state, stage progress, safe summary, and explicit blockers.
- `GET /v1/jobs/{job_id}/report` — validated analysis report and evidence package.
- `GET /v1/jobs/{job_id}/cs3` — available only when a generated CS3 artifact passes the real integration release gate; otherwise return a machine-readable blocked response.
- `DELETE /v1/jobs/{job_id}` — erase the job workspace and generated artifacts.

Job states are `QUEUED`, `ANALYZING`, `BUILDING`, `VALIDATING`, `SUCCEEDED`, `BLOCKED`, and `FAILED`. A blocked job is not a successful plugin generation.

## Security requirements before deployment

1. Require HTTPS and authenticated users. Never ship a shared API key or privileged backend credential in the APK.
2. Enforce upload size, request timeout, job concurrency, disk quota, and per-user rate limits at the service boundary.
3. Generate unpredictable job IDs and bind every read/delete/download operation to the authenticated owner.
4. Store uploads and intermediate workspaces outside the web root, with restrictive permissions and automatic cleanup.
5. Run all APK inspection in an isolated, unprivileged worker with no outbound network access. Never install or execute the submitted APK.
6. Treat APK contents, filenames, manifests, DEX strings, and tool output as untrusted data. Escape output and avoid rendering source strings as HTML.
7. Redact credentials, cookies, authorization headers, presigned query strings, and personal data from logs and reports.
8. Keep uploaded APKs only for a short, declared retention period; provide immediate deletion and delete on terminal failure.
9. Do not expose arbitrary filesystem paths, shell commands, tool arguments, or unrestricted artifact URLs through the API.
10. Keep the CS3 download endpoint closed unless the provider passes evidence, build, package-integrity, and Cloudstream runtime acceptance gates.

## Flutter client responsibilities

- Pick an APK locally and show its name/size before upload.
- Upload only after the user starts analysis and show the job ID.
- Poll the job endpoint with bounded backoff; render stage progress and blockers from server responses.
- Allow cancellation/deletion and handle expired job tokens.
- Download the analysis report separately from a genuine `.cs3` artifact.
- Label an evidence ZIP as evidence only. Never rename it to `.cs3` or present a scaffold as a working provider.
- Keep the existing black-and-gold, separate upload / analysis / download screens unchanged.

## CS3 release gate

The service may return a `.cs3` artifact only after all of the following are true:

- The APK was analyzed statically and a source-to-sink path is supported by traceable, authorized evidence.
- Content operations, response schemas, session behavior, and playback handoff are mapped without guessing.
- The generated Kotlin provider compiles and the nested CS3 archive passes manifest/DEX/package validation.
- The provider is installed and exercised in a compatible Cloudstream test environment using an authorized test target.
- Content listing, details, episode mapping where applicable, and media handoff pass tests.
- The result identifies unsupported or blocked flows honestly; it does not bypass DRM, certificate pinning, access controls, or authentication.

A successful Android client build or synthetic Gradle build is not a substitute for these checks.

## Implementation order

1. Implement the service contract and isolated worker with automated API/security tests.
2. Deploy it to a controlled HTTPS environment and configure its base URL outside source code.
3. Implement Flutter upload, job polling, cancellation, report download, and artifact download.
4. Run the full synthetic end-to-end matrix through the service.
5. Validate the first authorized real-app provider in Cloudstream.
6. Only then enable the CS3 download action for jobs that pass the release gate.

## Current status

- Python analyzer and synthetic generator: present in the repository.
- Flutter static APK inspection and evidence ZIP: present.
- Flutter-to-Python integration: not implemented.
- Hosted API and isolated worker: not implemented or deployed.
- Real app-specific Cloudstream provider acceptance: not yet demonstrated.
