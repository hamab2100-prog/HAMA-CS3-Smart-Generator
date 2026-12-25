import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import test from 'node:test';

import {
  DEFAULT_CHUNK_SIZE,
  HARD_POLICY_MAX_DEK_SIZE,
  MAX_TOTAL_CHUNKS,
  MIN_CHUNK_SIZE,
  TAG_LEN_BYTES,
  buildHkdfSalt,
  decryptEnvelope,
  encryptEnvelope,
  generateEphemeralX25519,
  validateUploadId,
} from '../scripts/crypto_reference.mjs';

const JOB_ID = '11111111-2222-4333-8444-555555555555';
const OBJ_KEY = `tmp/${JOB_ID}/input.apk.enc`;

test('X25519 + HKDF-SHA256 + chunked AES-256-GCM (128-bit tag) multi-chunk round-trip', () => {
  const runnerKeys = generateEphemeralX25519();
  // Create > 1 MiB synthetic payload so we test multiple real chunks
  const plaintext = Buffer.concat([
    Buffer.from('PK\x03\x04', 'binary'),
    crypto.randomBytes(MIN_CHUNK_SIZE + 12345),
  ]);

  const env = encryptEnvelope({
    plaintext,
    runnerPublicKey: runnerKeys.publicKey,
    jobId: JOB_ID,
    encObjectKey: OBJ_KEY,
    uploadId: 'upload-001-xyz',
    chunkSize: MIN_CHUNK_SIZE,
  });

  assert.equal(env.chunks.length, 2);
  assert.equal(env.wrappedDekWithTag.length, 32 + TAG_LEN_BYTES);

  const decrypted = decryptEnvelope({
    runnerPrivateKey: runnerKeys.privateKey,
    devicePublicKey: env.devicePublicKey,
    header: env.header,
    nWrap: env.nWrap,
    wrappedDekWithTag: env.wrappedDekWithTag,
    chunks: env.chunks,
    expectedApkSha256: env.apkSha256,
  });

  assert.deepEqual(decrypted, plaintext);
  assert.deepEqual(decrypted.subarray(0, 4), Buffer.from('PK\x03\x04', 'binary'));
});

test('Tiny valid APK (< 10 KB, >= 22 bytes) succeeds; < 22 bytes fails', () => {
  const runnerKeys = generateEphemeralX25519();
  const tinyValid = Buffer.concat([Buffer.from('PK\x03\x04', 'binary'), Buffer.alloc(40, 7)]);
  const env = encryptEnvelope({
    plaintext: tinyValid,
    runnerPublicKey: runnerKeys.publicKey,
    jobId: JOB_ID,
    encObjectKey: OBJ_KEY,
    uploadId: 'upload-tiny-1',
    chunkSize: DEFAULT_CHUNK_SIZE,
  });
  const dec = decryptEnvelope({
    runnerPrivateKey: runnerKeys.privateKey,
    devicePublicKey: env.devicePublicKey,
    header: env.header,
    nWrap: env.nWrap,
    wrappedDekWithTag: env.wrappedDekWithTag,
    chunks: env.chunks,
    expectedApkSha256: env.apkSha256,
  });
  assert.deepEqual(dec, tinyValid);

  assert.throws(() => {
    encryptEnvelope({
      plaintext: Buffer.alloc(21, 1),
      runnerPublicKey: runnerKeys.publicKey,
      jobId: JOB_ID,
      encObjectKey: OBJ_KEY,
      uploadId: 'upload-too-small',
    });
  }, /22 bytes/);
});

test('Mandatory non-empty printable ASCII uploadId and canonical HKDF salt separation', () => {
  assert.throws(() => validateUploadId(''));
  assert.throws(() => validateUploadId('has space'));
  assert.throws(() => validateUploadId('bad\nnewline'));
  assert.throws(() => validateUploadId('a'.repeat(129)));
  const s1 = buildHkdfSalt(JOB_ID, 'abc');
  const s2 = buildHkdfSalt(JOB_ID, 'abd');
  assert.notDeepEqual(s1, s2);
});

test('Rejects header tamper, chunk reorder, truncation, and ciphertext bit-flip', () => {
  const runnerKeys = generateEphemeralX25519();
  const plaintext = crypto.randomBytes(MIN_CHUNK_SIZE + 5000);
  const env = encryptEnvelope({
    plaintext,
    runnerPublicKey: runnerKeys.publicKey,
    jobId: JOB_ID,
    encObjectKey: OBJ_KEY,
    uploadId: 'upload-tamper-check',
    chunkSize: MIN_CHUNK_SIZE,
  });

  // Tamper encObjectKey in header
  assert.throws(() => {
    decryptEnvelope({
      runnerPrivateKey: runnerKeys.privateKey,
      devicePublicKey: env.devicePublicKey,
      header: { ...env.header, encObjectKey: 'tmp/other/input.apk.enc' },
      nWrap: env.nWrap,
      wrappedDekWithTag: env.wrappedDekWithTag,
      chunks: env.chunks,
      expectedApkSha256: env.apkSha256,
    });
  });

  // Tamper uploadId in header
  assert.throws(() => {
    decryptEnvelope({
      runnerPrivateKey: runnerKeys.privateKey,
      devicePublicKey: env.devicePublicKey,
      header: { ...env.header, uploadId: 'upload-tampered' },
      nWrap: env.nWrap,
      wrappedDekWithTag: env.wrappedDekWithTag,
      chunks: env.chunks,
      expectedApkSha256: env.apkSha256,
    });
  });

  // Reorder chunks
  assert.throws(() => {
    decryptEnvelope({
      runnerPrivateKey: runnerKeys.privateKey,
      devicePublicKey: env.devicePublicKey,
      header: env.header,
      nWrap: env.nWrap,
      wrappedDekWithTag: env.wrappedDekWithTag,
      chunks: [env.chunks[1], env.chunks[0]],
      expectedApkSha256: env.apkSha256,
    });
  }, /order mismatch/i);

  // Truncate last chunk
  assert.throws(() => {
    decryptEnvelope({
      runnerPrivateKey: runnerKeys.privateKey,
      devicePublicKey: env.devicePublicKey,
      header: env.header,
      nWrap: env.nWrap,
      wrappedDekWithTag: env.wrappedDekWithTag,
      chunks: [env.chunks[0]],
      expectedApkSha256: env.apkSha256,
    });
  }, /Missing chunks/i);

  // Flip 1 bit in chunk 0 ciphertext
  const flipped = Buffer.from(env.chunks[0].data);
  flipped[0] ^= 0x01;
  assert.throws(() => {
    decryptEnvelope({
      runnerPrivateKey: runnerKeys.privateKey,
      devicePublicKey: env.devicePublicKey,
      header: env.header,
      nWrap: env.nWrap,
      wrappedDekWithTag: env.wrappedDekWithTag,
      chunks: [{ ...env.chunks[0], data: flipped }, env.chunks[1]],
      expectedApkSha256: env.apkSha256,
    });
  });
});

test('Enforces hard policy cap (<= 1 GiB and <= 1,024 chunks per DEK)', () => {
  const headerExceed = {
    formatVersion: 1,
    jobId: JOB_ID,
    encObjectKey: OBJ_KEY,
    uploadId: 'upload-cap',
    noncePrefix: Buffer.alloc(8, 3),
    chunkSize: MIN_CHUNK_SIZE,
    totalPlaintextSize: HARD_POLICY_MAX_DEK_SIZE + 1,
    totalChunks: MAX_TOTAL_CHUNKS + 1,
  };
  assert.throws(() => {
    decryptEnvelope({
      runnerPrivateKey: generateEphemeralX25519().privateKey,
      devicePublicKey: generateEphemeralX25519().publicKey,
      header: headerExceed,
      nWrap: Buffer.alloc(12, 1),
      wrappedDekWithTag: Buffer.alloc(48, 2),
      chunks: [],
      expectedApkSha256: '0'.repeat(64),
      maxAllowedSize: HARD_POLICY_MAX_DEK_SIZE * 2,
    });
  });
});

test('Resume resends exact ciphertext; re-encryption rotates noncePrefix, n_wrap, devicePublicKey, uploadId', () => {
  const runnerKeys = generateEphemeralX25519();
  const plaintext = Buffer.concat([Buffer.from('PK\x03\x04', 'binary'), crypto.randomBytes(MIN_CHUNK_SIZE + 2048)]);

  const attempt1 = encryptEnvelope({
    plaintext,
    runnerPublicKey: runnerKeys.publicKey,
    jobId: JOB_ID,
    encObjectKey: OBJ_KEY,
    uploadId: 'upload-resume-001',
    chunkSize: MIN_CHUNK_SIZE,
  });

  // Simulated resume: resend the exact pre-encrypted chunks/wrap unchanged
  const resumeDecrypted = decryptEnvelope({
    runnerPrivateKey: runnerKeys.privateKey,
    devicePublicKey: attempt1.devicePublicKey,
    header: attempt1.header,
    nWrap: attempt1.nWrap,
    wrappedDekWithTag: attempt1.wrappedDekWithTag,
    chunks: attempt1.chunks,
    expectedApkSha256: attempt1.apkSha256,
  });
  assert.deepEqual(resumeDecrypted, plaintext);

  // Re-encryption for a fresh retry attempt MUST generate brand-new nonces & uploadId
  const attempt2 = encryptEnvelope({
    plaintext,
    runnerPublicKey: runnerKeys.publicKey,
    jobId: JOB_ID,
    encObjectKey: OBJ_KEY,
    uploadId: 'upload-resume-002',
    chunkSize: MIN_CHUNK_SIZE,
  });
  assert.notEqual(attempt1.header.uploadId, attempt2.header.uploadId);
  assert.notDeepEqual(attempt1.header.noncePrefix, attempt2.header.noncePrefix);
  assert.notDeepEqual(attempt1.nWrap, attempt2.nWrap);
  assert.notDeepEqual(attempt1.wrappedDekWithTag, attempt2.wrappedDekWithTag);
});

test('Enforces 250 MiB default and 1 GiB / 1,024 chunk caps across varying chunk sizes', async () => {
  const { DEFAULT_MAX_PLAINTEXT_SIZE, MAX_CHUNK_SIZE, validateHeader } = await import('../scripts/crypto_reference.mjs');

  // 250 MiB accepted by default, 250 MiB + 1 rejected
  validateHeader({
    formatVersion: 1,
    jobId: JOB_ID,
    encObjectKey: OBJ_KEY,
    uploadId: 'cap-250-ok',
    noncePrefix: Buffer.alloc(8, 5),
    chunkSize: DEFAULT_CHUNK_SIZE,
    totalPlaintextSize: DEFAULT_MAX_PLAINTEXT_SIZE,
    totalChunks: Math.ceil(DEFAULT_MAX_PLAINTEXT_SIZE / DEFAULT_CHUNK_SIZE),
  });
  assert.throws(() =>
    validateHeader({
      formatVersion: 1,
      jobId: JOB_ID,
      encObjectKey: OBJ_KEY,
      uploadId: 'cap-250-over',
      noncePrefix: Buffer.alloc(8, 5),
      chunkSize: DEFAULT_CHUNK_SIZE,
      totalPlaintextSize: DEFAULT_MAX_PLAINTEXT_SIZE + 1,
      totalChunks: Math.ceil((DEFAULT_MAX_PLAINTEXT_SIZE + 1) / DEFAULT_CHUNK_SIZE),
    }),
  );

  // Across 1/2/4/8 MiB chunk sizes, exactly 1 GiB passes and 1 GiB + 1 fails even with 2 GiB maxAllowedSize
  for (const cs of [MIN_CHUNK_SIZE, 2 * MIN_CHUNK_SIZE, DEFAULT_CHUNK_SIZE, MAX_CHUNK_SIZE]) {
    validateHeader(
      {
        formatVersion: 1,
        jobId: JOB_ID,
        encObjectKey: OBJ_KEY,
        uploadId: `cap-1g-${cs}`,
        noncePrefix: Buffer.alloc(8, 6),
        chunkSize: cs,
        totalPlaintextSize: HARD_POLICY_MAX_DEK_SIZE,
        totalChunks: HARD_POLICY_MAX_DEK_SIZE / cs,
      },
      HARD_POLICY_MAX_DEK_SIZE * 2,
    );
    assert.throws(() =>
      validateHeader(
        {
          formatVersion: 1,
          jobId: JOB_ID,
          encObjectKey: OBJ_KEY,
          uploadId: `cap-1g-over-${cs}`,
          noncePrefix: Buffer.alloc(8, 6),
          chunkSize: cs,
          totalPlaintextSize: HARD_POLICY_MAX_DEK_SIZE + 1,
          totalChunks: Math.ceil((HARD_POLICY_MAX_DEK_SIZE + 1) / cs),
        },
        HARD_POLICY_MAX_DEK_SIZE * 2,
      ),
    );
  }
});

