"""Phase B-compliant envelope encryption/decryption & verification specification.

Implements:
- X25519 ephemeral key agreement (r_priv kept in process RAM only)
- HKDF-SHA256 with Canonical Length-Prefixed salt (HAMA-CS3-KEK-SALT-V1)
- AES-256-GCM with mandatory 128-bit (16-byte) Authentication Tag for wrappedDek and every chunk
- Mandatory non-empty unique uploadId (1..128 printable ASCII bytes: 0x21..0x7E)
- Canonical lowercase UUIDv4 jobId (36 bytes ASCII)
- Canonical binary AAD_header authenticated inside wrappedDek, and headerSha256 bound into every AAD_i
- Unique nonce_i = noncePrefix (8 bytes) || uint32_be(chunkIndex)
- Policy caps: chunkSize in [1..8 MiB] (default 4 MiB), default max 250 MiB, hard policy ceiling 1 GiB per DEK,
  max 1,024 chunks (internal operational/security policy, not a numeric NIST SP 800-38D limit)
- Minimum ZIP/APK container size: >= 22 bytes (PKWARE APPNOTE EOCD record; no arbitrary 10 KB cutoff)

NOTE: Key zeroing of mutable bytearrays is BEST EFFORT only due to Python/JVM memory allocation semantics.
Primary protection relies on ephemeral per-job keys and isolated Runner VM termination.
"""

from __future__ import annotations

import hashlib
import math
import re
import struct
from dataclasses import dataclass
from typing import Iterable, List, Tuple

HDR_DOMAIN = b"HAMA-CS3-HDR-V1"
CHUNK_DOMAIN = b"HAMA-CS3-CHUNK-V1"
SALT_DOMAIN = b"HAMA-CS3-KEK-SALT-V1"
KEK_INFO = b"hama-cs3-dek-wrap-v1"

FORMAT_VERSION = 1
TAG_LEN_BYTES = 16  # Mandatory 128-bit AES-GCM Authentication Tag
NONCE_PREFIX_LEN = 8
NONCE_LEN = 12
KEY_LEN = 32

MIN_CHUNK_SIZE = 1 * 1024 * 1024
DEFAULT_CHUNK_SIZE = 4 * 1024 * 1024
MAX_CHUNK_SIZE = 8 * 1024 * 1024
DEFAULT_MAX_PLAINTEXT_SIZE = 250 * 1024 * 1024  # Default operational cap
HARD_POLICY_MAX_DEK_SIZE = 1024 * 1024 * 1024  # Internal security/ops policy (not NIST direct limit)
MAX_TOTAL_CHUNKS = 1024
MIN_ZIP_EOCD_BYTES = 22  # PKWARE APPNOTE EOCD minimum size

_UUIDV4_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)


class EnvelopeError(ValueError):
    """Raised when any Phase B cryptographic or framing invariant fails."""


@dataclass(frozen=True)
class EnvelopeHeader:
    job_id: str
    enc_object_key: str
    upload_id: str
    nonce_prefix: bytes  # 8 bytes
    chunk_size: int
    total_plaintext_size: int
    total_chunks: int
    format_version: int = FORMAT_VERSION


def _lp16(data: bytes, label: str) -> bytes:
    if len(data) > 0xFFFF:
        raise EnvelopeError(f"{label} exceeds uint16 length prefix limit.")
    return struct.pack(">H", len(data)) + data


def validate_job_id(job_id: str) -> bytes:
    if not _UUIDV4_RE.match(job_id):
        raise EnvelopeError("jobId must be canonical lowercase UUIDv4 (36 ASCII bytes).")
    return job_id.encode("ascii")


def validate_upload_id(upload_id: str) -> bytes:
    if not upload_id:
        raise EnvelopeError("uploadId is mandatory and must be non-empty.")
    try:
        raw = upload_id.encode("ascii")
    except UnicodeEncodeError as ex:
        raise EnvelopeError("uploadId must contain printable ASCII characters only (0x21..0x7E).") from ex
    if not (1 <= len(raw) <= 128):
        raise EnvelopeError("uploadId length must be within 1..128 bytes.")
    if any(b < 0x21 or b > 0x7E for b in raw):
        raise EnvelopeError("uploadId must contain printable ASCII only (no whitespace/control bytes).")
    return raw


def _is_strict_int(val: object) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def validate_header(header: EnvelopeHeader, max_allowed_size: int = DEFAULT_MAX_PLAINTEXT_SIZE) -> None:
    if not _is_strict_int(max_allowed_size) or max_allowed_size < MIN_ZIP_EOCD_BYTES:
        raise EnvelopeError("maxAllowedSize must be an integer >= 22 bytes.")
    if not _is_strict_int(header.format_version) or header.format_version != FORMAT_VERSION:
        raise EnvelopeError(f"Unsupported formatVersion: {header.format_version}")
    validate_job_id(header.job_id)
    validate_upload_id(header.upload_id)
    if not header.enc_object_key or len(header.enc_object_key.encode("utf-8")) > 512:
        raise EnvelopeError("encObjectKey must be non-empty and <= 512 UTF-8 bytes.")
    if len(header.nonce_prefix) != NONCE_PREFIX_LEN:
        raise EnvelopeError("noncePrefix must be exactly 8 bytes.")
    if not _is_strict_int(header.chunk_size) or not (MIN_CHUNK_SIZE <= header.chunk_size <= MAX_CHUNK_SIZE):
        raise EnvelopeError("chunkSize must be within 1 MiB..8 MiB.")
    if not _is_strict_int(header.total_plaintext_size) or not _is_strict_int(header.total_chunks):
        raise EnvelopeError("totalPlaintextSize and totalChunks must be integers.")
    effective_max = min(max_allowed_size, HARD_POLICY_MAX_DEK_SIZE)
    if header.total_plaintext_size < MIN_ZIP_EOCD_BYTES:
        raise EnvelopeError(
            f"totalPlaintextSize ({header.total_plaintext_size}) is below minimum ZIP EOCD size ({MIN_ZIP_EOCD_BYTES} bytes)."
        )
    if header.total_plaintext_size > effective_max:
        raise EnvelopeError(
            f"totalPlaintextSize ({header.total_plaintext_size}) exceeds policy ceiling ({effective_max} bytes)."
        )
    expected_chunks = math.ceil(header.total_plaintext_size / header.chunk_size)
    if header.total_chunks != expected_chunks:
        raise EnvelopeError(
            f"totalChunks mismatch: got {header.total_chunks}, expected {expected_chunks}."
        )
    if header.total_chunks > MAX_TOTAL_CHUNKS:
        raise EnvelopeError(f"totalChunks ({header.total_chunks}) exceeds policy cap ({MAX_TOTAL_CHUNKS}).")


def build_hkdf_salt(job_id: str, upload_id: str) -> bytes:
    """Canonical length-prefixed HKDF-SHA256 salt (no 0x00-separator ambiguity)."""
    job_b = validate_job_id(job_id)
    upload_b = validate_upload_id(upload_id)
    return hashlib.sha256(SALT_DOMAIN + _lp16(job_b, "jobId") + _lp16(upload_b, "uploadId")).digest()


def build_aad_header(header: EnvelopeHeader) -> bytes:
    """Canonical big-endian length-prefixed AAD_header authenticated inside wrappedDek."""
    validate_header(header, max_allowed_size=HARD_POLICY_MAX_DEK_SIZE)
    job_b = header.job_id.encode("ascii")
    key_b = header.enc_object_key.encode("utf-8")
    upload_b = header.upload_id.encode("ascii")
    return (
        HDR_DOMAIN
        + struct.pack(">B", header.format_version)
        + _lp16(job_b, "jobId")
        + _lp16(key_b, "encObjectKey")
        + _lp16(upload_b, "uploadId")
        + header.nonce_prefix
        + struct.pack(">IQI", header.chunk_size, header.total_plaintext_size, header.total_chunks)
    )


def compute_header_sha256(aad_header: bytes) -> bytes:
    return hashlib.sha256(aad_header).digest()


def build_chunk_nonce(nonce_prefix: bytes, chunk_index: int) -> bytes:
    if len(nonce_prefix) != NONCE_PREFIX_LEN:
        raise EnvelopeError("noncePrefix must be 8 bytes.")
    if not (0 <= chunk_index < MAX_TOTAL_CHUNKS):
        raise EnvelopeError(f"chunkIndex out of policy range: {chunk_index}")
    return nonce_prefix + struct.pack(">I", chunk_index)


def build_chunk_aad(
    header_sha256: bytes,
    chunk_index: int,
    plaintext_chunk_len: int,
    is_final_chunk: bool,
) -> bytes:
    if len(header_sha256) != 32:
        raise EnvelopeError("headerSha256 must be 32 bytes.")
    if plaintext_chunk_len <= 0:
        raise EnvelopeError("plaintextChunkLen must be positive.")
    return (
        CHUNK_DOMAIN
        + header_sha256
        + struct.pack(">IIB", chunk_index, plaintext_chunk_len, 1 if is_final_chunk else 0)
    )


def best_effort_zero(buf: bytearray) -> None:
    """Best-effort buffer zeroing (Python/JVM GC may still retain transient copies)."""
    for i in range(len(buf)):
        buf[i] = 0


def decrypt_envelope_chunks(
    *,
    runner_private_key_bytes: bytes,
    device_public_key_bytes: bytes,
    header: EnvelopeHeader,
    n_wrap: bytes,
    wrapped_dek_with_tag: bytes,
    encrypted_chunks: Iterable[Tuple[int, bytes, int]],
    expected_apk_sha256: str,
    max_allowed_size: int = DEFAULT_MAX_PLAINTEXT_SIZE,
) -> bytes:
    """Decrypts and verifies an envelope using `cryptography` (installed on cloud runner).

    Each item in `encrypted_chunks` is `(chunk_index, ciphertext_plus_16byte_tag, plaintext_len)`.
    """
    try:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric.x25519 import (
            X25519PrivateKey,
            X25519PublicKey,
        )
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    except ImportError as ex:
        raise EnvelopeError(
            "Python 'cryptography' library is unavailable in this environment; "
            "run envelope decryption inside the isolated cloud runner or verify via Node script."
        ) from ex

    validate_header(header, max_allowed_size=max_allowed_size)
    if len(n_wrap) != NONCE_LEN:
        raise EnvelopeError("n_wrap must be exactly 12 bytes (96 bits).")
    if len(wrapped_dek_with_tag) != KEY_LEN + TAG_LEN_BYTES:
        raise EnvelopeError("wrappedDek must be 32-byte DEK + mandatory 16-byte (128-bit) GCM tag.")

    aad_header = build_aad_header(header)
    header_sha256 = compute_header_sha256(aad_header)
    salt = build_hkdf_salt(header.job_id, header.upload_id)

    r_priv = X25519PrivateKey.from_private_bytes(runner_private_key_bytes)
    d_pub = X25519PublicKey.from_public_bytes(device_public_key_bytes)
    shared_buf = bytearray(r_priv.exchange(d_pub))
    kek_buf = bytearray()
    dek_buf = bytearray()
    try:
        hkdf = HKDF(algorithm=hashes.SHA256(), length=KEY_LEN, salt=salt, info=KEK_INFO)
        kek_buf = bytearray(hkdf.derive(bytes(shared_buf)))
        dek_buf = bytearray(AESGCM(bytes(kek_buf)).decrypt(n_wrap, wrapped_dek_with_tag, aad_header))
        if len(dek_buf) != KEY_LEN:
            raise EnvelopeError("Unwrapped DEK must be 32 bytes.")

        cipher = AESGCM(bytes(dek_buf))
        output_parts: List[bytes] = []
        total_out = 0
        expected_index = 0
        for chunk_index, ct_with_tag, pt_len in encrypted_chunks:
            if chunk_index != expected_index:
                raise EnvelopeError(f"Chunk order mismatch: got {chunk_index}, expected {expected_index}.")
            if expected_index >= header.total_chunks:
                raise EnvelopeError("Unexpected trailing chunk after final chunk.")
            if len(ct_with_tag) != pt_len + TAG_LEN_BYTES:
                raise EnvelopeError(f"Chunk {chunk_index} length does not match ciphertext + 128-bit tag.")
            is_final = expected_index == header.total_chunks - 1
            if not is_final and pt_len != header.chunk_size:
                raise EnvelopeError(f"Non-final chunk {chunk_index} has invalid size {pt_len}.")
            if is_final and not (1 <= pt_len <= header.chunk_size):
                raise EnvelopeError(f"Final chunk {chunk_index} has invalid size {pt_len}.")
            nonce = build_chunk_nonce(header.nonce_prefix, chunk_index)
            aad = build_chunk_aad(header_sha256, chunk_index, pt_len, is_final)
            plain = cipher.decrypt(nonce, ct_with_tag, aad)
            if len(plain) != pt_len:
                raise EnvelopeError(f"Decrypted chunk {chunk_index} length mismatch.")
            output_parts.append(plain)
            total_out += len(plain)
            expected_index += 1

        if expected_index != header.total_chunks:
            raise EnvelopeError(f"Missing chunks: decrypted {expected_index} of {header.total_chunks}.")
        if total_out != header.total_plaintext_size:
            raise EnvelopeError(
                f"Reassembled size mismatch: got {total_out}, expected {header.total_plaintext_size}."
            )

        apk_bytes = b"".join(output_parts)
        actual_sha = hashlib.sha256(apk_bytes).hexdigest()
        if actual_sha != expected_apk_sha256.lower():
            raise EnvelopeError("Decrypted APK SHA-256 mismatch.")
        return apk_bytes
    finally:
        # Best-effort zeroing only; ephemeral Runner VM termination is primary guarantee.
        best_effort_zero(shared_buf)
        best_effort_zero(kek_buf)
        best_effort_zero(dek_buf)
