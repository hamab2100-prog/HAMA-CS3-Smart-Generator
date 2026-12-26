# HAMA CS3 Smart Generator — Android

Flutter Android client with the approved black-and-gold interface and separate upload, analysis, and download screens.

## Current client workflow

1. The user enters the HTTPS address of a separately deployed HAMA Analyzer API and a per-user Bearer token.
2. The selected APK is uploaded to `POST /v1/jobs`.
3. The app polls `GET /v1/jobs/{id}` and displays the server's persisted job stage and progress.
4. On completion, the app downloads the analyzer report and the generated source-project preparation ZIP.
5. The client never presents the preparation ZIP as an installable `.cs3` plugin.

No server address or secret is embedded in the Android package. The service must be deployed and configured with a token allowlist before this client can analyze files. The API is not deployed by the repository CI workflow.

## Backend contract

See `hama-cs3-analyzer/service/README.md` for the FastAPI service, Docker image, restricted Docker Compose profile, authentication, and deployment requirements.

The API runs the existing Python CLI:
- `analyzer.cli analyze-artifact`
- `analyzer.cli generate-cs3`

Job progress changes only when the corresponding server-side stage completes. Upload, queue, analysis, generation, and download failures are surfaced rather than converted into a success state.

## Static analysis and generation boundary

The Python analyzer statically inspects supported artifacts; it never executes an uploaded APK. For Android APKs it uses the adaptive analyzer and any available AAPT2, Androguard, Apktool, and JADX engines. Missing engines are reported as unavailable.

The generator currently creates a Cloudstream Kotlin/Gradle source scaffold and an evidence contract. It does **not** produce an app-specific working plugin when API operations, authentication/session behavior, and playback mapping are unconfirmed. The API returns a ZIP explicitly labelled as a source scaffold, not a `.cs3` file.

## Acceptance boundary

Passing Flutter analysis/tests/build proves the Android client compiles. Passing Python tests and Docker build proves the API and analyzer packaging. Neither proves that a particular app's provider works. Real acceptance still requires:
- a real authorized target APK analyzed by the deployed service;
- verified operation and playback data-flow evidence;
- app-specific provider implementation;
- successful Kotlin/Gradle compilation and DEX packaging;
- structural validation of the resulting CS3 archive;
- installation and playback acceptance in Cloudstream.

Do not embed tokens in the repository, mobile source, build arguments, or screenshots.
