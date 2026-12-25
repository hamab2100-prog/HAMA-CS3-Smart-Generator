/**
 * Reference Node.js v22 implementation of the exact Phase B envelope format:
 *   X25519 + HKDF-SHA256 (Canonical Length-Prefixed salt) + AES-256-GCM (128-bit tag)
 *
 * Uses built-in `node:crypto` (zero external dependencies) so cryptographic invariants
 * can be executed and verified directly even when Python `cryptography` is absent.
 *
 * NOTE: Buffer zeroing (`buf.fill(0)`) is BEST EFFORT only due to V8 GC/memory semantics.
 */
import crypto from 'node:crypto';

export const HDR_DOMAIN = Buffer.from('HAMA-CS3-HDR-V1', 'ascii');
export const CHUNK_DOMAIN = Buffer.from('HAMA-CS3-CHUNK-V1', 'ascii');
export const SALT_DOMAIN = Buffer.from('HAMA-CS3-KEK-SALT-V1', 'ascii');
export const KEK_INFO = Buffer.from('hama-cs3-dek-wrap-v1', 'utf8');

export const FORMAT_VERSION = 1;
export const TAG_LEN_BYTES = 16; // Mandatory 128-bit tag
export const NONCE_PREFIX_LEN = 8;
export const NONCE_LEN = 12;
export const KEY_LEN = 32;

export const MIN_CHUNK_SIZE = 1 * 1024 * 1024;
export const DEFAULT_CHUNK_SIZE = 4 * 1024 * 1024;
export const MAX_CHUNK_SIZE = 8 * 1024 * 1024;
export const DEFAULT_MAX_PLAINTEXT_SIZE = 250 * 1024 * 1024;
export const HARD_POLICY_MAX_DEK_SIZE = 1024 * 1024 * 1024; // Internal policy, not NIST limit
export const MAX_TOTAL_CHUNKS = 1024;
export const MIN_ZIP_EOCD_BYTES = 22;

const UUIDV4_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

function lp16(buf, label) {
  if (buf.length > 0xffff) {
    throw new Error(`${label} exceeds uint16 length prefix limit.`);
  }
  const len = Buffer.alloc(2);
  len.writeUInt16BE(buf.length, 0);
  return Buffer.concat([len, buf]);
}

function u8(val) {
  const b = Buffer.alloc(1);
  b.writeUInt8(val, 0);
  return b;
}

function u32be(val) {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(val, 0);
  return b;
}

function u64be(val) {
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(BigInt(val), 0);
  return b;
}

export function validateJobId(jobId) {
  if (typeof jobId !== 'string' || !UUIDV4_RE.test(jobId)) {
    throw new Error('jobId must be canonical lowercase UUIDv4.');
  }
  return Buffer.from(jobId, 'ascii');
}

export function validateUploadId(uploadId) {
  if (typeof uploadId !== 'string' || uploadId.length === 0) {
    throw new Error('uploadId is mandatory and must be non-empty.');
  }
  const raw = Buffer.from(uploadId, 'utf8');
  if (raw.length < 1 || raw.length > 128) {
    throw new Error('uploadId length must be 1..128 bytes.');
  }
  for (const byte of raw) {
    if (byte < 0x21 || byte > 0x7e) {
      throw new Error('uploadId must be printable ASCII (0x21..0x7E) with no whitespace/control chars.');
    }
  }
  return raw;
}

export function validateHeader(header, maxAllowedSize = DEFAULT_MAX_PLAINTEXT_SIZE) {
  if (header.formatVersion !== FORMAT_VERSION) {
    throw new Error(`Unsupported formatVersion: ${header.formatVersion}`);
  }
  validateJobId(header.jobId);
  validateUploadId(header.uploadId);
  if (!header.encObjectKey || Buffer.byteLength(header.encObjectKey, 'utf8') > 512) {
    throw new Error('encObjectKey must be non-empty and <= 512 UTF-8 bytes.');
  }
  if (!Buffer.isBuffer(header.noncePrefix) || header.noncePrefix.length !== NONCE_PREFIX_LEN) {
    throw new Error('noncePrefix must be exactly 8 bytes.');
  }
  if (header.chunkSize < MIN_CHUNK_SIZE || header.chunkSize > MAX_CHUNK_SIZE) {
    throw new Error('chunkSize must be within 1 MiB..8 MiB.');
  }
  const effectiveMax = Math.min(maxAllowedSize, HARD_POLICY_MAX_DEK_SIZE);
  if (header.totalPlaintextSize < MIN_ZIP_EOCD_BYTES) {
    throw new Error(`totalPlaintextSize below minimum ZIP EOCD (${MIN_ZIP_EOCD_BYTES} bytes).`);
  }
  if (header.totalPlaintextSize > effectiveMax) {
    throw new Error(`totalPlaintextSize exceeds policy ceiling (${effectiveMax} bytes).`);
  }
  const expectedChunks = Math.ceil(header.totalPlaintextSize / header.chunkSize);
  if (header.totalChunks !== expectedChunks) {
    throw new Error(`totalChunks mismatch: got ${header.totalChunks}, expected ${expectedChunks}.`);
  }
  if (header.totalChunks > MAX_TOTAL_CHUNKS) {
    throw new Error(`totalChunks exceeds policy cap (${MAX_TOTAL_CHUNKS}).`);
  }
}

export function buildHkdfSalt(jobId, uploadId) {
  const jobB = validateJobId(jobId);
  const uploadB = validateUploadId(uploadId);
  return crypto
    .createHash('sha256')
    .update(Buffer.concat([SALT_DOMAIN, lp16(jobB, 'jobId'), lp16(uploadB, 'uploadId')]))
    .digest();
}

export function buildAadHeader(header, maxAllowedSize = HARD_POLICY_MAX_DEK_SIZE) {
  validateHeader(header, maxAllowedSize);
  return Buffer.concat([
    HDR_DOMAIN,
    u8(header.formatVersion),
    lp16(Buffer.from(header.jobId, 'ascii'), 'jobId'),
    lp16(Buffer.from(header.encObjectKey, 'utf8'), 'encObjectKey'),
    lp16(Buffer.from(header.uploadId, 'ascii'), 'uploadId'),
    header.noncePrefix,
    u32be(header.chunkSize),
    u64be(header.totalPlaintextSize),
    u32be(header.totalChunks),
  ]);
}

export function buildChunkNonce(noncePrefix, chunkIndex) {
  if (chunkIndex < 0 || chunkIndex >= MAX_TOTAL_CHUNKS) {
    throw new Error(`chunkIndex out of policy range: ${chunkIndex}`);
  }
  return Buffer.concat([noncePrefix, u32be(chunkIndex)]);
}

export function buildChunkAad(headerSha256, chunkIndex, plaintextChunkLen, isFinalChunk) {
  if (headerSha256.length !== 32) {
    throw new Error('headerSha256 must be 32 bytes.');
  }
  if (plaintextChunkLen <= 0) {
    throw new Error('plaintextChunkLen must be positive.');
  }
  return Buffer.concat([
    CHUNK_DOMAIN,
    headerSha256,
    u32be(chunkIndex),
    u32be(plaintextChunkLen),
    u8(isFinalChunk ? 1 : 0),
  ]);
}

export function generateEphemeralX25519() {
  return crypto.generateKeyPairSync('x25519');
}

function deriveKek(privateKey, peerPublicKey, jobId, uploadId) {
  const shared = crypto.diffieHellman({ privateKey, publicKey: peerPublicKey });
  const salt = buildHkdfSalt(jobId, uploadId);
  try {
    return Buffer.from(crypto.hkdfSync('sha256', shared, salt, KEK_INFO, KEY_LEN));
  } finally {
    shared.fill(0); // Best effort only
  }
}

export function encryptEnvelope({
  plaintext,
  runnerPublicKey,
  jobId,
  encObjectKey,
  uploadId,
  chunkSize = DEFAULT_CHUNK_SIZE,
  maxAllowedSize = DEFAULT_MAX_PLAINTEXT_SIZE,
}) {
  const noncePrefix = crypto.randomBytes(NONCE_PREFIX_LEN);
  const totalPlaintextSize = plaintext.length;
  const totalChunks = Math.ceil(totalPlaintextSize / chunkSize);
  const header = {
    formatVersion: FORMAT_VERSION,
    jobId,
    encObjectKey,
    uploadId,
    noncePrefix,
    chunkSize,
    totalPlaintextSize,
    totalChunks,
  };
  const aadHeader = buildAadHeader(header, maxAllowedSize);
  const headerSha256 = crypto.createHash('sha256').update(aadHeader).digest();

  const deviceKeys = generateEphemeralX25519();
  const kek = deriveKek(deviceKeys.privateKey, runnerPublicKey, jobId, uploadId);
  const dek = crypto.randomBytes(KEY_LEN);
  const nWrap = crypto.randomBytes(NONCE_LEN);

  try {
    const wrapCipher = crypto.createCipheriv('aes-256-gcm', kek, nWrap, {
      authTagLength: TAG_LEN_BYTES,
    });
    wrapCipher.setAAD(aadHeader);
    const wrappedBody = Buffer.concat([wrapCipher.update(dek), wrapCipher.final()]);
    const wrapTag = wrapCipher.getAuthTag();
    const wrappedDekWithTag = Buffer.concat([wrappedBody, wrapTag]);

    const chunks = [];
    for (let i = 0; i < totalChunks; i++) {
      const start = i * chunkSize;
      const end = Math.min(start + chunkSize, totalPlaintextSize);
      const slice = plaintext.subarray(start, end);
      const isFinal = i === totalChunks - 1;
      const nonce = buildChunkNonce(noncePrefix, i);
      const aad = buildChunkAad(headerSha256, i, slice.length, isFinal);
      const cipher = crypto.createCipheriv('aes-256-gcm', dek, nonce, {
        authTagLength: TAG_LEN_BYTES,
      });
      cipher.setAAD(aad);
      const body = Buffer.concat([cipher.update(slice), cipher.final()]);
      const tag = cipher.getAuthTag();
      chunks.push({ index: i, plaintextLen: slice.length, data: Buffer.concat([body, tag]) });
    }

    return {
      header,
      devicePublicKey: deviceKeys.publicKey,
      nWrap,
      wrappedDekWithTag,
      chunks,
      apkSha256: crypto.createHash('sha256').update(plaintext).digest('hex'),
    };
  } finally {
    kek.fill(0); // Best effort only
    dek.fill(0); // Best effort only
  }
}

export function decryptEnvelope({
  runnerPrivateKey,
  devicePublicKey,
  header,
  nWrap,
  wrappedDekWithTag,
  chunks,
  expectedApkSha256,
  maxAllowedSize = DEFAULT_MAX_PLAINTEXT_SIZE,
}) {
  const aadHeader = buildAadHeader(header, maxAllowedSize);
  const headerSha256 = crypto.createHash('sha256').update(aadHeader).digest();
  if (nWrap.length !== NONCE_LEN) {
    throw new Error('n_wrap must be exactly 12 bytes.');
  }
  if (wrappedDekWithTag.length !== KEY_LEN + TAG_LEN_BYTES) {
    throw new Error('wrappedDek must include mandatory 16-byte (128-bit) GCM tag.');
  }

  const kek = deriveKek(runnerPrivateKey, devicePublicKey, header.jobId, header.uploadId);
  let dek = Buffer.alloc(0);
  try {
    const unwrapCipher = crypto.createDecipheriv('aes-256-gcm', kek, nWrap, {
      authTagLength: TAG_LEN_BYTES,
    });
    unwrapCipher.setAAD(aadHeader);
    unwrapCipher.setAuthTag(wrappedDekWithTag.subarray(KEY_LEN));
    dek = Buffer.concat([unwrapCipher.update(wrappedDekWithTag.subarray(0, KEY_LEN)), unwrapCipher.final()]);

    const plainParts = [];
    let totalBytes = 0;
    for (let i = 0; i < chunks.length; i++) {
      const ch = chunks[i];
      if (ch.index !== i) {
        throw new Error(`Chunk order mismatch: got ${ch.index}, expected ${i}.`);
      }
      if (i >= header.totalChunks) {
        throw new Error('Unexpected trailing chunk after final chunk.');
      }
      if (ch.data.length !== ch.plaintextLen + TAG_LEN_BYTES) {
        throw new Error(`Chunk ${i} length does not match plaintext + 16-byte tag.`);
      }
      const isFinal = i === header.totalChunks - 1;
      if (!isFinal && ch.plaintextLen !== header.chunkSize) {
        throw new Error(`Non-final chunk ${i} has invalid size ${ch.plaintextLen}.`);
      }
      const nonce = buildChunkNonce(header.noncePrefix, i);
      const aad = buildChunkAad(headerSha256, i, ch.plaintextLen, isFinal);
      const body = ch.data.subarray(0, ch.plaintextLen);
      const tag = ch.data.subarray(ch.plaintextLen);
      const decipher = crypto.createDecipheriv('aes-256-gcm', dek, nonce, {
        authTagLength: TAG_LEN_BYTES,
      });
      decipher.setAAD(aad);
      decipher.setAuthTag(tag);
      const part = Buffer.concat([decipher.update(body), decipher.final()]);
      plainParts.push(part);
      totalBytes += part.length;
    }

    if (chunks.length !== header.totalChunks) {
      throw new Error(`Missing chunks: got ${chunks.length}, expected ${header.totalChunks}.`);
    }
    if (totalBytes !== header.totalPlaintextSize) {
      throw new Error(`Total size mismatch: got ${totalBytes}, expected ${header.totalPlaintextSize}.`);
    }

    const apk = Buffer.concat(plainParts);
    const actualSha = crypto.createHash('sha256').update(apk).digest('hex');
    if (actualSha !== expectedApkSha256.toLowerCase()) {
      throw new Error('Decrypted APK SHA-256 mismatch.');
    }
    return apk;
  } finally {
    kek.fill(0); // Best effort only
    dek.fill(0); // Best effort only
  }
}

export function exportRawX25519PublicKey(publicKey) {
  // RFC 8410 SPKI DER for X25519 is 44 bytes: 12-byte ASN.1 prefix + 32-byte raw public key
  const der = publicKey.export({ type: 'spki', format: 'der' });
  return der.subarray(der.length - 32);
}

export function exportRawX25519PrivateKey(privateKey) {
  // RFC 8410 PKCS8 DER for X25519 is 48 bytes: 16-byte ASN.1 prefix + 32-byte raw private scalar
  const der = privateKey.export({ type: 'pkcs8', format: 'der' });
  return der.subarray(der.length - 32);
}

// Optional CLI mode used by cross-language Node.js -> Python cryptography interop tests.
if (import.meta.url === `file://${process.argv[1]}` && process.argv[2] === '--emit-vector') {
  const fs = await import('node:fs');
  const outPath = process.argv[3];
  const jobId = process.argv[4] || '11111111-2222-4333-8444-555555555555';
  const uploadId = process.argv[5] || `upload-${crypto.randomUUID()}`;
  const chunkSize = Number(process.argv[6] || MIN_CHUNK_SIZE);
  const inputApkPath = process.argv[7];

  const plaintext = inputApkPath
    ? fs.readFileSync(inputApkPath)
    : Buffer.concat([Buffer.from('PK\x03\x04', 'binary'), crypto.randomBytes(MIN_CHUNK_SIZE + 12345)]);

  const runnerKeys = generateEphemeralX25519();
  const encObjectKey = `tmp/${jobId}/input.apk.enc`;
  const env = encryptEnvelope({
    plaintext,
    runnerPublicKey: runnerKeys.publicKey,
    jobId,
    encObjectKey,
    uploadId,
    chunkSize,
  });

  const payload = {
    runnerPrivateKeyB64: exportRawX25519PrivateKey(runnerKeys.privateKey).toString('base64'),
    runnerPublicKeyB64: exportRawX25519PublicKey(runnerKeys.publicKey).toString('base64'),
    devicePublicKeyB64: exportRawX25519PublicKey(env.devicePublicKey).toString('base64'),
    header: {
      formatVersion: env.header.formatVersion,
      jobId: env.header.jobId,
      encObjectKey: env.header.encObjectKey,
      uploadId: env.header.uploadId,
      noncePrefixB64: env.header.noncePrefix.toString('base64'),
      chunkSize: env.header.chunkSize,
      totalPlaintextSize: env.header.totalPlaintextSize,
      totalChunks: env.header.totalChunks,
    },
    nWrapB64: env.nWrap.toString('base64'),
    wrappedDekWithTagB64: env.wrappedDekWithTag.toString('base64'),
    chunks: env.chunks.map((c) => ({
      index: c.index,
      plaintextLen: c.plaintextLen,
      dataB64: c.data.toString('base64'),
    })),
    apkSha256: env.apkSha256,
  };

  fs.writeFileSync(outPath, JSON.stringify(payload), 'utf8');
}

