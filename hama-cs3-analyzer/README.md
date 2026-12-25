# HAMA CS3 Smart Generator — Phase C: Comprehensive Adaptive APK Analyzer

Isolated cloud-side **static APK analysis system** designed strictly according to the approved Phase A and Phase B architecture.

> **Scope notice:** This package implements **Phase C only**. It includes a non-executing CS3 blueprint assessment generator; it does **not** generate a runnable Cloudstream plugin or include Phase D Android app code.

## Engines Integrated

1. **ZIP Analyzer** (`analyzer/engines/zip_engine.py`) — Pure Python stdlib; validates EOCD (`>= 22` bytes, no arbitrary `10 KB` cutoff), `PK\x03\x04` signature, Zip-Bomb ratios, DEX count, native `.so` ABIs, manifest/resources presence, signing metadata, and embedded non-secret asset inventory.
2. **AAPT2** (`analyzer/engines/aapt2_engine.py`) — `aapt2 dump badging` wrapper for package name, version, app label, SDK levels, permissions, and features.
3. **Androguard v4.1.4** (`analyzer/engines/androguard_engine.py`) — Binary `AndroidManifest.xml`, components, permissions, library fingerprints, and DEX/package inspection.
4. **Apktool v3.0.3** (`analyzer/engines/apktool_engine.py`) — Decoded `AndroidManifest.xml`, resources, and targeted Smali inspection.
5. **JADX v1.5.7** (`analyzer/engines/jadx_engine.py`) — Targeted Java/Kotlin decompilation driven by earlier triage discoveries (never runs blindly when skipped/unneeded).

All external CLI engines fail honestly with status `UNAVAILABLE` (never fabricated `PASS`) when their binary is absent from the runner environment.

## Security & Privacy Guarantees (Phase B Compliant)

- **Envelope Encryption (`analyzer/envelope.py` + `scripts/crypto_reference.mjs`):**
  - `X25519` ephemeral key agreement (`r_priv` in Runner RAM only)
  - `HKDF-SHA256` with canonical length-prefixed `salt` (`HAMA-CS3-KEK-SALT-V1`, `jobId` lowercase UUIDv4, mandatory non-empty `uploadId` printable ASCII `1..128` bytes)
  - `AES-256-GCM` with **mandatory 128-bit (16-byte) tag** for both `wrappedDek` and every chunk
  - Unique `nonce_i = noncePrefix (8B) || uint32_be(chunkIndex)` (never reused on re-encryption)
  - Authenticated canonical binary `AAD_header` + `headerSha256` inside every chunk's `AAD_i`
  - Practical policy caps: `4 MiB` default chunk (`1..8 MiB`), `250 MiB` default max APK, `1 GiB` hard policy ceiling per `DEK` (internal policy, not a NIST numeric limit), `1,024` max chunks
  - `PK\x03\x04` and ZIP integrity checks run **only after decryption**
  - Key buffer zeroing is explicitly documented as **Best Effort** (defense-in-depth relies on ephemeral per-job keys and Runner VM termination)
- **Redaction (`analyzer/redactor.py`):** Strips API keys, tokens, passwords, cookies, and presigned query strings before storing findings, caching, or rendering reports.
- **No bypasses:** Never executes the target APK, never bypasses DRM/SSL Pinning/auth, and never extracts private credentials.

## Coverage Calculation Formula

`coveragePct = round((weighted_completed_stages / total_applicable_stages) * 100, 1)`
where each engine contributes to its assigned internal stages (`A`–`E`) and unavailable/failed engines are explicitly subtracted and listed under `incompleteItems`.


## CS3 Blueprint Assessment

After producing `analysis_report.json` with the `analyze` command, create an evidence-preserving blueprint assessment:

```bash
python -m analyzer.cli generate-cs3 ./out_report/analysis_report.json --out-dir ./out_cs3
```

The output contains `cs3_blueprint.json` and a `README.md` listing unresolved blockers. The status is intentionally conservative: static symbol references do not prove API behavior, authentication/session requirements, or playable streams. This command does **not** create or claim to create an executable Cloudstream plugin.

The workflow tests use synthetic fixtures only. No real APK is uploaded or executed by CI.
