/**
 * @brivora/crypto — Benchmarks
 *
 * Compares the developer experience overhead of @brivora/crypto
 * vs using @noble/post-quantum directly.
 *
 * Run with: pnpm bench
 */

import { bench, describe } from 'vitest';
import { crypto } from '../src/crypto.js';
import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { utf8ToBytes } from '../src/utils.js';

const message = utf8ToBytes('The quick brown fox jumps over the lazy dog');

describe('Key Generation', () => {
  bench('@brivora/crypto — createIdentity (hybrid)', async () => {
    await crypto.createIdentity();
  });

  bench('@noble raw — Ed25519 + X25519 + ML-DSA-65 + ML-KEM-768 keygen', () => {
    ed25519.keygen();
    x25519.keygen();
    ml_dsa65.keygen();
    ml_kem768.keygen();
  });

  bench('@brivora/crypto — createIdentity (PQC-only)', async () => {
    await crypto.createIdentity({ hybrid: false });
  });

  bench('@noble raw — ML-DSA-65 + ML-KEM-768 keygen only', () => {
    ml_dsa65.keygen();
    ml_kem768.keygen();
  });
});

describe('Signing', () => {
  let brivoraIdentity: Awaited<ReturnType<typeof crypto.createIdentity>>;
  let nobleEdKey: ReturnType<typeof ed25519.keygen>;
  let nobleDsaKey: ReturnType<typeof ml_dsa65.keygen>;

  bench('@brivora/crypto — sign (hybrid)', async () => {
    if (!brivoraIdentity) brivoraIdentity = await crypto.createIdentity();
    await crypto.sign(message, brivoraIdentity.privateKey);
  });

  bench('@noble raw — Ed25519 + ML-DSA-65 sign', () => {
    if (!nobleEdKey) nobleEdKey = ed25519.keygen();
    if (!nobleDsaKey) nobleDsaKey = ml_dsa65.keygen();
    ed25519.sign(message, nobleEdKey.secretKey);
    ml_dsa65.sign(message, nobleDsaKey.secretKey);
  });
});

describe('Verification', () => {
  let brivoraIdentity: Awaited<ReturnType<typeof crypto.createIdentity>>;
  let brivoraSigned: Awaited<ReturnType<typeof crypto.sign>>;
  let nobleEdKey: ReturnType<typeof ed25519.keygen>;
  let nobleDsaKey: ReturnType<typeof ml_dsa65.keygen>;
  let edSig: Uint8Array;
  let dsaSig: Uint8Array;

  bench('@brivora/crypto — verify (hybrid)', async () => {
    if (!brivoraIdentity) brivoraIdentity = await crypto.createIdentity();
    if (!brivoraSigned) brivoraSigned = await crypto.sign(message, brivoraIdentity.privateKey);
    await crypto.verify(brivoraSigned, brivoraIdentity.publicKey);
  });

  bench('@noble raw — Ed25519 + ML-DSA-65 verify', () => {
    if (!nobleEdKey) nobleEdKey = ed25519.keygen();
    if (!nobleDsaKey) nobleDsaKey = ml_dsa65.keygen();
    if (!edSig) edSig = ed25519.sign(message, nobleEdKey.secretKey);
    if (!dsaSig) dsaSig = ml_dsa65.sign(message, nobleDsaKey.secretKey);
    ed25519.verify(edSig, message, nobleEdKey.publicKey);
    ml_dsa65.verify(dsaSig, message, nobleDsaKey.publicKey);
  });
});

describe('Encryption', () => {
  let brivoraIdentity: Awaited<ReturnType<typeof crypto.createIdentity>>;

  bench('@brivora/crypto — encrypt (hybrid)', async () => {
    if (!brivoraIdentity) brivoraIdentity = await crypto.createIdentity();
    await crypto.encrypt(message, brivoraIdentity.publicKey);
  });

  // Note: raw @noble doesn't provide an encryption primitive —
  // you'd have to manually do KEM + HKDF + AES-GCM yourself.
  // That's the whole point of @brivora/crypto.
});

describe('Decryption', () => {
  let brivoraIdentity: Awaited<ReturnType<typeof crypto.createIdentity>>;
  let encrypted: Awaited<ReturnType<typeof crypto.encrypt>>;

  bench('@brivora/crypto — decrypt (hybrid)', async () => {
    if (!brivoraIdentity) brivoraIdentity = await crypto.createIdentity();
    if (!encrypted) encrypted = await crypto.encrypt(message, brivoraIdentity.publicKey);
    await crypto.decrypt(encrypted, brivoraIdentity.privateKey);
  });
});

describe('Hashing', () => {
  bench('@brivora/crypto — hash SHA-256', () => {
    crypto.hash(message);
  });

  bench('@brivora/crypto — hash SHA3-256', () => {
    crypto.hash(message, 'sha3-256');
  });
});

describe('Key Derivation', () => {
  const master = crypto.randomBytes(32);

  bench('@brivora/crypto — deriveKey', () => {
    crypto.deriveKey(master, 'benchmark-context');
  });
});
