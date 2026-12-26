# HAMA Analyzer API

This service connects uploads to the existing Python analyzer CLI. It does not execute uploaded APKs. It accepts APK files only, performs bounded static analysis, and emits an evidence report plus a **source-project scaffold**.

## Authentication

Set `HAMA_API_TOKENS` on the server to a comma-separated allowlist of high-entropy per-user bearer tokens. Never put these values in the Flutter APK, Git, logs, or client defaults. The SHA-256 token owner scope is used to isolate job reads, downloads, and deletion. Rotate/revoke tokens at the hosting secret manager.

This is an API-key allowlist integration seam, not a user identity provider. Production deployment should put an OIDC/JWT gateway in front and issue distinct per-user tokens; do not share one public token among app installations.

## Run locally

```sh
cd hama-cs3-analyzer
pip install -r requirements.txt
pip install -r service/requirements.txt
HAMA_API_TOKENS="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')" \
HAMA_DATA_DIR=/tmp/hama-jobs \
uvicorn service.app:app --host 127.0.0.1 --port 8000
```

For full engine coverage, install JDK 17, Android SDK build tools, Apktool 3.0.3 and JADX 1.5.7. The Dockerfile provisions the analyzer's current external tools.

## API

- `GET /v1/health`
- `POST /v1/jobs` multipart field `file` (Bearer token required)
- `GET /v1/jobs/{id}` real persisted state: queued, running, completed, failed
- `GET /v1/jobs/{id}/report`
- `GET /v1/jobs/{id}/artifact`
- `DELETE /v1/jobs/{id}`

Progress values are advanced only after the corresponding subprocess stage completes. The process has a bounded upload size, global/per-user pending-job quotas, a job timeout, a bounded worker pool, and automatic expiry of completed/failed job data (24 hours by default). Job ownership is checked for every read or mutation. Analyzer child processes receive a restricted environment that excludes API bearer tokens.

## Output truthfulness

The ZIP is named `HAMA-CS3-PREPARATION.zip`, never `.cs3`. It contains a source scaffold and a status file that identifies whether integration preflight is blocked. A valid Cloudstream CS3 requires an app-specific implementation, successful Kotlin/Gradle packaging, structural archive validation, and acceptance in Cloudstream. This service does not claim any of those runtime outcomes.


## Restricted Docker Compose deployment

From `hama-cs3-analyzer/`, create a strong token outside Git and export it in the shell:

```sh
export HAMA_API_TOKENS="$(openssl rand -hex 32)"
docker compose up -d --build
```

The compose profile binds the API only to host loopback (127.0.0.1:8000), uses a persistent job volume, read-only root filesystem, a no-exec temporary filesystem, dropped Linux capabilities, no-new-privileges, process/memory/CPU limits, and an internal Docker network with no outbound route. Put a TLS reverse proxy on the host and forward only to 127.0.0.1:8000. Do not expose the raw service port publicly.

Issue a distinct token to each authorized user by maintaining the server-side allowlist. Never place tokens in the mobile build, repository, screenshots, or application defaults. Rotate the allowlist and restart the service to revoke a token.

This is a single-container/single-process deployment profile; do not scale replicas against the same SQLite job store. A production multi-instance deployment needs a shared transactional database and durable queue before horizontal scaling.
