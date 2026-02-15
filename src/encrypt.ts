/**
 * @brivora/crypto — Hybrid encryption
 *
 * Implements hybrid encryption using X25519 + ML-KEM-768 for key encapsulation
 * and AES-256-GCM for symmetric encryption. Both classical and PQC shared secrets
 * are combined via HKDF to derive the final AES key.
 *
 * In hybrid mode, an attacker must break BOTH X25519 AND ML-KEM-768 to recover plaintext.
 *
 * @module
 */

import { x25519 } from '@noble/curves/ed25519.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import type {
  EncryptedPayload,
  EncryptOptions,
  HybridPrivateKey,
  HybridPublicKey,
} from './types.js';
import { assertBytes, concatBytes, getSubtleCrypto, randomBytes, utf8ToBytes } from './utils.js';

/** HKDF info string for key derivation. */
const HKDF_INFO = utf8ToBytes('brivora-crypto-v1-encrypt');

/** HKDF salt for key derivation (fixed, public). */
const HKDF_SALT = utf8ToBytes('brivora-pqc-hybrid-v1');

/** Convert Uint8Array to ArrayBuffer (needed for Web Crypto API). */
function toArrayBuffer(data: Uint8Array): ArrayBuffer {
  return data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) as ArrayBuffer;
}

/**
 * Encrypt data for a recipient using hybrid post-quantum encryption.
 *
 * @example
 * ```ts
 * import { encrypt } from '@brivora/crypto';
 *
 * // Encrypt with hybrid mode (default)
 * const encrypted = await encrypt(data, recipientPublicKey);
 *
 * // PQC-only encryption
 * const pqcOnly = await encrypt(data, recipientPublicKey, { hybrid: false });
 * ```
 *
 * @param data - The plaintext data to encrypt (Uint8Array or string).
 * @param recipientPublicKey - The recipient's public key.
 * @param options - Encryption options.
 * @returns A self-describing EncryptedPayload.
 */
export async function encrypt(
  data: Uint8Array | string,
  recipientPublicKey: HybridPublicKey,
  options?: EncryptOptions,
): Promise<EncryptedPayload> {
  const plaintext = typeof data === 'string' ? utf8ToBytes(data) : data;
  assertBytes(plaintext, 'data');

  const hybrid = options?.hybrid !== false;

  // Step 1: ML-KEM-768 key encapsulation
  const { cipherText: pqcCiphertext, sharedSecret: pqcSharedSecret } = ml_kem768.encapsulate(
    recipientPublicKey.pqc.encryption,
  );

  let classicalEphemeralPublic: Uint8Array | undefined;
  let combinedSecret: Uint8Array;

  if (hybrid) {
    // Step 2: X25519 ephemeral key exchange
    const ephemeral = x25519.keygen();
    classicalEphemeralPublic = ephemeral.publicKey;
    const classicalSharedSecret = x25519.getSharedSecret(
      ephemeral.secretKey,
      recipientPublicKey.classical.encryption,
    );

    // Step 3: Combine both shared secrets via HKDF
    const ikm = concatBytes(classicalSharedSecret, pqcSharedSecret);
    combinedSecret = hkdf(sha256, ikm, HKDF_SALT, HKDF_INFO, 32);
  } else {
    // PQC-only: derive key from PQC shared secret only
    combinedSecret = hkdf(sha256, pqcSharedSecret, HKDF_SALT, HKDF_INFO, 32);
  }

  // Step 4: AES-256-GCM symmetric encryption
  const nonce = randomBytes(12);
  const subtle = getSubtleCrypto();
  const aesKey = await subtle.importKey(
    'raw',
    toArrayBuffer(combinedSecret),
    { name: 'AES-GCM' },
    false,
    ['encrypt'],
  );
  const encrypted = await subtle.encrypt(
    { name: 'AES-GCM', iv: toArrayBuffer(nonce) },
    aesKey,
    toArrayBuffer(plaintext),
  );

  return {
    version: 1,
    algorithm: hybrid ? 'hybrid-pqc-v1' : 'ml-kem-768',
    classical: classicalEphemeralPublic,
    pqc: pqcCiphertext,
    nonce,
    ciphertext: new Uint8Array(encrypted),
  };
}

/**
 * Decrypt data using your private key.
 *
 * @example
 * ```ts
 * import { decrypt } from '@brivora/crypto';
 *
 * const plaintext = await decrypt(encrypted, myPrivateKey);
 * ```
 *
 * @param payload - The encrypted payload to decrypt.
 * @param privateKey - Your private key.
 * @returns The decrypted plaintext as a Uint8Array.
 * @throws If decryption fails (wrong key, tampered data, etc.)
 */
export async function decrypt(
  payload: EncryptedPayload,
  privateKey: HybridPrivateKey,
): Promise<Uint8Array> {
  if (payload.version !== 1) {
    throw new Error(`Unsupported payload version: ${payload.version}`);
  }

  // Step 1: ML-KEM-768 decapsulation
  const pqcSharedSecret = ml_kem768.decapsulate(payload.pqc, privateKey.pqc.encryption);

  let combinedSecret: Uint8Array;

  if (payload.algorithm === 'hybrid-pqc-v1') {
    if (!payload.classical) {
      throw new Error('Hybrid payload missing classical component');
    }

    // Step 2: X25519 key agreement with ephemeral public key
    const classicalSharedSecret = x25519.getSharedSecret(
      privateKey.classical.encryption,
      payload.classical,
    );

    // Step 3: Combine both shared secrets via HKDF
    const ikm = concatBytes(classicalSharedSecret, pqcSharedSecret);
    combinedSecret = hkdf(sha256, ikm, HKDF_SALT, HKDF_INFO, 32);
  } else if (payload.algorithm === 'ml-kem-768') {
    // PQC-only
    combinedSecret = hkdf(sha256, pqcSharedSecret, HKDF_SALT, HKDF_INFO, 32);
  } else {
    throw new Error(`Unsupported algorithm: ${payload.algorithm}`);
  }

  // Step 4: AES-256-GCM symmetric decryption
  const subtle = getSubtleCrypto();
  const aesKey = await subtle.importKey(
    'raw',
    toArrayBuffer(combinedSecret),
    { name: 'AES-GCM' },
    false,
    ['decrypt'],
  );

  try {
    const decrypted = await subtle.decrypt(
      { name: 'AES-GCM', iv: toArrayBuffer(payload.nonce) },
      aesKey,
      toArrayBuffer(payload.ciphertext),
    );
    return new Uint8Array(decrypted);
  } catch {
    throw new Error('Decryption failed — wrong key or tampered data');
  }
}
