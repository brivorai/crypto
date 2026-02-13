/**
 * @brivora/crypto — Key migration utilities
 *
 * Provides utilities to upgrade existing Ed25519 key pairs to hybrid
 * (classical + post-quantum) identities. This enables smooth migration
 * from classical-only systems to post-quantum security.
 *
 * @module
 */

import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import type {
  Ed25519KeyPair,
  HybridPrivateKey,
  HybridPublicKey,
  Identity,
  UpgradedKey,
} from './types.js';
import { fingerprint } from './hash.js';
import { sign } from './sign.js';
import { assertBytes, concatBytes, utf8ToBytes } from './utils.js';

/**
 * Upgrade an existing Ed25519 key pair to a hybrid identity.
 *
 * This preserves the original Ed25519 key pair as the classical signing component
 * and generates new PQC key pairs (ML-DSA-65 for signing, ML-KEM-768 for encryption).
 * A new X25519 encryption key is derived from the Ed25519 secret key.
 *
 * A migration proof is produced, signed by the NEW hybrid key, binding the
 * old Ed25519 public key to the new hybrid identity.
 *
 * @example
 * ```ts
 * import { upgradeKey } from '@brivora/crypto';
 *
 * const existingKey = {
 *   publicKey: ed25519PublicKey,   // 32 bytes
 *   secretKey: ed25519SecretKey,   // 32 or 64 bytes
 * };
 * const upgraded = await upgradeKey(existingKey);
 * console.log(upgraded.identity.algorithm); // 'hybrid-pqc-v1'
 * ```
 *
 * @param existingKey - The existing Ed25519 key pair.
 * @returns The new hybrid identity, migration proof, and original public key.
 */
export async function upgradeKey(existingKey: Ed25519KeyPair): Promise<UpgradedKey> {
  assertBytes(existingKey.publicKey, 'existingKey.publicKey');
  assertBytes(existingKey.secretKey, 'existingKey.secretKey');

  // Validate the Ed25519 key pair
  let secretKey = existingKey.secretKey;
  // Handle 64-byte "expanded" secret keys (first 32 bytes are the seed)
  if (secretKey.length === 64) {
    secretKey = secretKey.slice(0, 32);
  }
  if (secretKey.length !== 32) {
    throw new RangeError('Ed25519 secret key must be 32 or 64 bytes');
  }

  // Verify the public key matches the secret key
  const derivedPub = ed25519.getPublicKey(secretKey);
  let pubMatch = true;
  if (derivedPub.length !== existingKey.publicKey.length) {
    pubMatch = false;
  } else {
    for (let i = 0; i < derivedPub.length; i++) {
      if (derivedPub[i] !== existingKey.publicKey[i]) {
        pubMatch = false;
        break;
      }
    }
  }
  if (!pubMatch) {
    throw new Error('Ed25519 public key does not match secret key');
  }

  // Generate PQC key pairs
  const dsaKeys = ml_dsa65.keygen();
  const kemKeys = ml_kem768.keygen();

  // Derive X25519 encryption key pair
  // Note: X25519 and Ed25519 use different key spaces, so we generate a new X25519 key pair
  const x25519Keys = x25519.keygen();

  const publicKey: HybridPublicKey = {
    classical: {
      signing: existingKey.publicKey,
      encryption: x25519Keys.publicKey,
    },
    pqc: {
      signing: dsaKeys.publicKey,
      encryption: kemKeys.publicKey,
    },
  };

  const privateKey: HybridPrivateKey = {
    classical: {
      signing: secretKey,
      encryption: x25519Keys.secretKey,
    },
    pqc: {
      signing: dsaKeys.secretKey,
      encryption: kemKeys.secretKey,
    },
  };

  const fp = fingerprint(
    publicKey.classical.signing,
    publicKey.classical.encryption,
    publicKey.pqc.signing,
    publicKey.pqc.encryption,
  );

  const identity: Identity = {
    publicKey,
    privateKey,
    fingerprint: fp,
    algorithm: 'hybrid-pqc-v1',
    createdAt: new Date().toISOString(),
  };

  // Create migration proof signed by the new hybrid key
  const migrationData = concatBytes(
    utf8ToBytes('brivora-key-upgrade-v1:ed25519->hybrid-pqc-v1:'),
    existingKey.publicKey,
    utf8ToBytes(':'),
    utf8ToBytes(fp),
  );

  const migration = await sign(migrationData, privateKey);

  return {
    identity,
    migration,
    originalPublicKey: existingKey.publicKey,
  };
}
