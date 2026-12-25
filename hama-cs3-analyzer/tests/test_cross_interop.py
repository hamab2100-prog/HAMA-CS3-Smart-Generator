"""Cross-language Node.js -> Python `cryptography` envelope interop verification.

Executes real encryption via `scripts/crypto_reference.mjs` (Node.js) and real
decryption via `analyzer/envelope.py` (`cryptography` library).

When Python `cryptography` is absent (e.g., restricted local sandbox), this suite
explicitly SKIPS instead of fabricating a PASS. It MUST run on GitHub Actions.
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from analyzer.envelope import (
    DEFAULT_CHUNK_SIZE,
    DEFAULT_MAX_PLAINTEXT_SIZE,
    EnvelopeError,
    EnvelopeHeader,
    HARD_POLICY_MAX_DEK_SIZE,
    MAX_TOTAL_CHUNKS,
    MIN_CHUNK_SIZE,
    decrypt_envelope_chunks,
    validate_header,
)

ROOT = Path(__file__).resolve().parent.parent
NODE_REF = ROOT / "scripts" / "crypto_reference.mjs"
HAS_CRYPTOGRAPHY = importlib.util.find_spec("cryptography") is not None
HAS_NODE = shutil.which("node") is not None


def _b64d(val: str) -> bytes:
    return base64.b64decode(val.encode("ascii"))


@unittest.skipUnless(
    HAS_CRYPTOGRAPHY and HAS_NODE,
    "Requires both Node.js and Python 'cryptography' (run on GitHub Actions runner).",
)
class CrossLanguageEnvelopeInteropTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="hama_cs3_interop_"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _emit_from_node(
        self,
        *,
        job_id: str,
        upload_id: str,
        chunk_size: int = MIN_CHUNK_SIZE,
        apk_path: Path | None = None,
    ) -> dict:
        out_json = self.tmp / f"vec_{upload_id}.json"
        cmd = [
            "node",
            str(NODE_REF),
            "--emit-vector",
            str(out_json),
            job_id,
            upload_id,
            str(chunk_size),
        ]
        if apk_path is not None:
            cmd.append(str(apk_path))
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=30)
        self.assertEqual(proc.returncode, 0, msg=f"Node emitter failed: {proc.stderr}")
        return json.loads(out_json.read_text(encoding="utf-8"))

    def _header_from_vec(self, vec: dict) -> EnvelopeHeader:
        h = vec["header"]
        return EnvelopeHeader(
            job_id=h["jobId"],
            enc_object_key=h["encObjectKey"],
            upload_id=h["uploadId"],
            nonce_prefix=_b64d(h["noncePrefixB64"]),
            chunk_size=h["chunkSize"],
            total_plaintext_size=h["totalPlaintextSize"],
            total_chunks=h["totalChunks"],
            format_version=h["formatVersion"],
        )

    def _chunks_from_vec(self, vec: dict) -> list[tuple[int, bytes, int]]:
        return [(c["index"], _b64d(c["dataB64"]), c["plaintextLen"]) for c in vec["chunks"]]

    def test_node_encrypt_python_decrypt_sha256_match(self) -> None:
        job_id = "11111111-2222-4333-8444-555555555555"
        apk = self.tmp / "fixture.apk"
        apk.write_bytes(b"PK\x03\x04" + bytes(range(256)) * 5000)  # ~1.28 MiB -> 2 chunks @ 1 MiB
        expected_sha = hashlib.sha256(apk.read_bytes()).hexdigest()

        vec = self._emit_from_node(
            job_id=job_id,
            upload_id="interop-ok-001",
            chunk_size=MIN_CHUNK_SIZE,
            apk_path=apk,
        )
        self.assertEqual(vec["apkSha256"], expected_sha)

        decrypted = decrypt_envelope_chunks(
            runner_private_key_bytes=_b64d(vec["runnerPrivateKeyB64"]),
            device_public_key_bytes=_b64d(vec["devicePublicKeyB64"]),
            header=self._header_from_vec(vec),
            n_wrap=_b64d(vec["nWrapB64"]),
            wrapped_dek_with_tag=_b64d(vec["wrappedDekWithTagB64"]),
            encrypted_chunks=self._chunks_from_vec(vec),
            expected_apk_sha256=expected_sha,
        )
        actual_sha = hashlib.sha256(decrypted).hexdigest()
        self.assertEqual(actual_sha, expected_sha)
        print(f"INTEROP_SHA256_BEFORE={expected_sha}")
        print(f"INTEROP_SHA256_AFTER={actual_sha}")

    def test_rejects_header_nonce_aad_and_truncation_tampering(self) -> None:
        job_id = "11111111-2222-4333-8444-555555555555"
        vec = self._emit_from_node(job_id=job_id, upload_id="interop-tamper-001", chunk_size=MIN_CHUNK_SIZE)
        r_priv = _b64d(vec["runnerPrivateKeyB64"])
        d_pub = _b64d(vec["devicePublicKeyB64"])
        hdr = self._header_from_vec(vec)
        n_wrap = _b64d(vec["nWrapB64"])
        wrapped = _b64d(vec["wrappedDekWithTagB64"])
        chunks = self._chunks_from_vec(vec)
        sha = vec["apkSha256"]

        # 1. Tamper header (encObjectKey)
        bad_hdr = EnvelopeHeader(**{**hdr.__dict__, "enc_object_key": "tmp/other/input.apk.enc"})
        with self.assertRaises(Exception):
            decrypt_envelope_chunks(
                runner_private_key_bytes=r_priv,
                device_public_key_bytes=d_pub,
                header=bad_hdr,
                n_wrap=n_wrap,
                wrapped_dek_with_tag=wrapped,
                encrypted_chunks=chunks,
                expected_apk_sha256=sha,
            )

        # 2. Tamper noncePrefix
        bad_prefix = bytes([hdr.nonce_prefix[0] ^ 0xFF]) + hdr.nonce_prefix[1:]
        bad_nonce_hdr = EnvelopeHeader(**{**hdr.__dict__, "nonce_prefix": bad_prefix})
        with self.assertRaises(Exception):
            decrypt_envelope_chunks(
                runner_private_key_bytes=r_priv,
                device_public_key_bytes=d_pub,
                header=bad_nonce_hdr,
                n_wrap=n_wrap,
                wrapped_dek_with_tag=wrapped,
                encrypted_chunks=chunks,
                expected_apk_sha256=sha,
            )

        # 3. Tamper n_wrap
        bad_n_wrap = bytes([n_wrap[0] ^ 0x01]) + n_wrap[1:]
        with self.assertRaises(Exception):
            decrypt_envelope_chunks(
                runner_private_key_bytes=r_priv,
                device_public_key_bytes=d_pub,
                header=hdr,
                n_wrap=bad_n_wrap,
                wrapped_dek_with_tag=wrapped,
                encrypted_chunks=chunks,
                expected_apk_sha256=sha,
            )

        # 4. Tamper chunk AAD (swap plaintextLen metadata)
        c0_idx, c0_data, c0_len = chunks[0]
        bad_aad_chunks = [(c0_idx, c0_data, c0_len - 1), chunks[1]]
        with self.assertRaises(EnvelopeError):
            decrypt_envelope_chunks(
                runner_private_key_bytes=r_priv,
                device_public_key_bytes=d_pub,
                header=hdr,
                n_wrap=n_wrap,
                wrapped_dek_with_tag=wrapped,
                encrypted_chunks=bad_aad_chunks,
                expected_apk_sha256=sha,
            )

        # 5. Truncate final chunk
        with self.assertRaises(EnvelopeError):
            decrypt_envelope_chunks(
                runner_private_key_bytes=r_priv,
                device_public_key_bytes=d_pub,
                header=hdr,
                n_wrap=n_wrap,
                wrapped_dek_with_tag=wrapped,
                encrypted_chunks=chunks[:1],
                expected_apk_sha256=sha,
            )

        # 6. Bit-flip ciphertext
        flipped = bytes([c0_data[0] ^ 0x01]) + c0_data[1:]
        with self.assertRaises(Exception):
            decrypt_envelope_chunks(
                runner_private_key_bytes=r_priv,
                device_public_key_bytes=d_pub,
                header=hdr,
                n_wrap=n_wrap,
                wrapped_dek_with_tag=wrapped,
                encrypted_chunks=[(c0_idx, flipped, c0_len), chunks[1]],
                expected_apk_sha256=sha,
            )

    def test_resume_and_reencrypt_never_reuse_nonce(self) -> None:
        job_id = "11111111-2222-4333-8444-555555555555"
        apk = self.tmp / "resume.apk"
        apk.write_bytes(b"PK\x03\x04" + b"\x42" * (MIN_CHUNK_SIZE + 1024))
        expected_sha = hashlib.sha256(apk.read_bytes()).hexdigest()

        # First upload attempt (also simulates resume resending identical pre-encrypted bytes)
        vec1 = self._emit_from_node(job_id=job_id, upload_id="upload-attempt-1", apk_path=apk)
        for _attempt in range(2):
            out = decrypt_envelope_chunks(
                runner_private_key_bytes=_b64d(vec1["runnerPrivateKeyB64"]),
                device_public_key_bytes=_b64d(vec1["devicePublicKeyB64"]),
                header=self._header_from_vec(vec1),
                n_wrap=_b64d(vec1["nWrapB64"]),
                wrapped_dek_with_tag=_b64d(vec1["wrappedDekWithTagB64"]),
                encrypted_chunks=self._chunks_from_vec(vec1),
                expected_apk_sha256=expected_sha,
            )
            self.assertEqual(hashlib.sha256(out).hexdigest(), expected_sha)

        # Re-encryption on retry MUST produce distinct noncePrefix, n_wrap, devicePublicKey, uploadId
        vec2 = self._emit_from_node(job_id=job_id, upload_id="upload-attempt-2", apk_path=apk)
        self.assertNotEqual(vec1["header"]["uploadId"], vec2["header"]["uploadId"])
        self.assertNotEqual(vec1["header"]["noncePrefixB64"], vec2["header"]["noncePrefixB64"])
        self.assertNotEqual(vec1["nWrapB64"], vec2["nWrapB64"])
        self.assertNotEqual(vec1["devicePublicKeyB64"], vec2["devicePublicKeyB64"])

    def test_cross_policy_caps(self) -> None:
        job_id = "11111111-2222-4333-8444-555555555555"
        # Default 250 MiB boundary
        hdr_250 = EnvelopeHeader(
            job_id=job_id,
            enc_object_key="tmp/x/input.apk.enc",
            upload_id="cap-250",
            nonce_prefix=b"\x01" * 8,
            chunk_size=DEFAULT_CHUNK_SIZE,
            total_plaintext_size=DEFAULT_MAX_PLAINTEXT_SIZE,
            total_chunks=(DEFAULT_MAX_PLAINTEXT_SIZE + DEFAULT_CHUNK_SIZE - 1) // DEFAULT_CHUNK_SIZE,
        )
        validate_header(hdr_250)

        hdr_over_250 = EnvelopeHeader(
            job_id=job_id,
            enc_object_key="tmp/x/input.apk.enc",
            upload_id="cap-251",
            nonce_prefix=b"\x01" * 8,
            chunk_size=DEFAULT_CHUNK_SIZE,
            total_plaintext_size=DEFAULT_MAX_PLAINTEXT_SIZE + 1,
            total_chunks=(DEFAULT_MAX_PLAINTEXT_SIZE + 1 + DEFAULT_CHUNK_SIZE - 1) // DEFAULT_CHUNK_SIZE,
        )
        with self.assertRaises(EnvelopeError):
            validate_header(hdr_over_250)

        # Hard 1 GiB / 1,024 chunk ceiling across chunk sizes
        for cs in (MIN_CHUNK_SIZE, 2 * MIN_CHUNK_SIZE, 4 * MIN_CHUNK_SIZE, 8 * MIN_CHUNK_SIZE):
            chunks_1g = HARD_POLICY_MAX_DEK_SIZE // cs
            hdr_1g = EnvelopeHeader(
                job_id=job_id,
                enc_object_key="tmp/x/input.apk.enc",
                upload_id=f"cap-1g-{cs}",
                nonce_prefix=b"\x02" * 8,
                chunk_size=cs,
                total_plaintext_size=HARD_POLICY_MAX_DEK_SIZE,
                total_chunks=chunks_1g,
            )
            validate_header(hdr_1g, max_allowed_size=HARD_POLICY_MAX_DEK_SIZE)
            self.assertLessEqual(chunks_1g, MAX_TOTAL_CHUNKS)


if __name__ == "__main__":
    unittest.main()
