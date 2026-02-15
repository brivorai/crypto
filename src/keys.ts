/**
 * @brivora/crypto — Key management
 *
 * Provides key rotation and key derivation utilities.
 * Key rotation creates a new identity and a signed migration proof linking old → new.
 * Key derivation uses HKDF-SHA256 to produce deterministic sub-keys from a master key.
 *
 * @module
 */

import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { createIdentity } from './identity.js';
import { sign } from './sign.js';
import type { DerivedKey, Identity, KeyRotationResult } from './types.js';
import { concatBytes, utf8ToBytes } from './utils.js';

/** Domain separator for key derivation. */
const DERIVE_INFO_PREFIX = utf8ToBytes('brivora-crypto-v1-derive:');

/**
 * Rotate keys: create a new identity and produce a signed migration proof.
 *
 * The migration proof is signed by the OLD key, proving that the holder of
 * the old key authorizes the transition to the new key. This enables
 * key rotation without losing trust chains.
 *
 * @example
 * ```ts
 * import { rotateKeys } from '@brivora/crypto';
 *
 * const { newIdentity, migration } = await rotateKeys(oldIdentity);
 * // migration is a SignedPayload proving old key authorized new key
 * ```
 *
 * @param oldIdentity - The current identity being rotated away from.
 * @param newIdentity - Optional pre-created new identity. If omitted, a new one is generated.
 * @returns The new identity and a signed migration proof.
 */
export async function rotateKeys(
  oldIdentity: Identity,
  newIdentity?: Identity,
): Promise<KeyRotationResult> {
  // Generate new identity if not provided
  const nextIdentity = newIdentity ?? (await createIdentity());

  // Create migration proof: sign the new public key fingerprint with the old key
  const migrationData = concatBytes(
    utf8ToBytes('brivora-key-rotation-v1:'),
    utf8ToBytes(oldIdentity.fingerprint),
    utf8ToBytes(':'),
    utf8ToBytes(nextIdentity.fingerprint),
    utf8ToBytes(':'),
    utf8ToBytes(new Date().toISOString()),
  );

  const migration = await sign(migrationData, oldIdentity.privateKey);

  return {
    newIdentity: nextIdentity,
    migration,
  };
}

/**
 * Derive a deterministic sub-key from master key material using HKDF-SHA256.
 *
 * Different context strings produce different derived keys from the same master.
 * This is useful for generating purpose-specific keys (e.g., encryption key for a specific channel).
 *
 * @example
 * ```ts
 * import { deriveKey } from '@brivora/crypto';
 *
 * // Derive a key for a specific context
 * const channelKey = deriveKey(masterKeyBytes, 'channel:general');
 * const authKey = deriveKey(masterKeyBytes, 'auth:session-token');
 * ```
 *
 * @param masterKey - The master key material (Uint8Array).
 * @param context - A context string that uniquely identifies the derived key's purpose.
 * @param length - Length of the derived key in bytes. Defaults to 32.
 * @returns A DerivedKey containing the key, context, and algorithm.
 */
export function deriveKey(masterKey: Uint8Array, context: string, length: number = 32): DerivedKey {
  if (!(masterKey instanceof Uint8Array) || masterKey.length === 0) {
    throw new TypeError('masterKey must be a non-empty Uint8Array');
  }
  if (!context || typeof context !== 'string') {
    throw new TypeError('context must be a non-empty string');
  }
  if (length < 1 || length > 255 * 32) {
    throw new RangeError('length must be between 1 and 8160');
  }

  const info = concatBytes(DERIVE_INFO_PREFIX, utf8ToBytes(context));
  const key = hkdf(sha256, masterKey, undefined, info, length);

  return {
    key,
    context,
    algorithm: 'hkdf-sha256',
  };
}
