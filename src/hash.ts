/**
 * @brivora/crypto — Hashing utilities
 *
 * Provides a unified interface for SHA-2, SHA-3, and SHAKE hash functions.
 * All functions are synchronous and pure — no network calls, no side effects.
 *
 * @module
 */

import { sha256, sha384, sha512 } from '@noble/hashes/sha2.js';
import { sha3_256, sha3_512 } from '@noble/hashes/sha3.js';
import type { HashAlgorithm } from './types.js';
import { assertBytes, utf8ToBytes } from './utils.js';

/**
 * Hash data using the specified algorithm.
 *
 * @example
 * ```ts
 * import { hash } from '@brivora/crypto';
 *
 * // Default: SHA-256
 * const digest = hash(data);
 *
 * // Explicit algorithm
 * const sha3Digest = hash(data, 'sha3-256');
 *
 * // String input (auto-converted via UTF-8)
 * const strDigest = hash('hello world');
 * ```
 *
 * @param data - The data to hash (Uint8Array or string).
 * @param algorithm - Hash algorithm to use. Defaults to `'sha-256'`.
 * @returns The hash digest as a Uint8Array.
 */
export function hash(data: Uint8Array | string, algorithm: HashAlgorithm = 'sha-256'): Uint8Array {
  const bytes = typeof data === 'string' ? utf8ToBytes(data) : data;
  assertBytes(bytes, 'data');

  switch (algorithm) {
    case 'sha-256':
      return sha256(bytes);
    case 'sha-384':
      return sha384(bytes);
    case 'sha-512':
      return sha512(bytes);
    case 'sha3-256':
      return sha3_256(bytes);
    case 'sha3-512':
      return sha3_512(bytes);
    default:
      throw new Error(`Unsupported hash algorithm: ${algorithm as string}`);
  }
}

/**
 * Compute a SHA-256 fingerprint of one or more public key components.
 * Returns a hex-encoded string.
 *
 * @example
 * ```ts
 * const fp = fingerprint(publicKey1, publicKey2);
 * // '3a4b5c6d...'
 * ```
 *
 * @param keys - One or more public key byte arrays to fingerprint.
 * @returns Hex-encoded SHA-256 hash of the concatenated keys.
 */
export function fingerprint(...keys: Uint8Array[]): string {
  // Concatenate all key material with length-prefix framing to prevent ambiguity
  const parts: Uint8Array[] = [];
  for (const key of keys) {
    assertBytes(key, 'key');
    // Length-prefix each key component (4 bytes big-endian)
    const len = new Uint8Array(4);
    const view = new DataView(len.buffer);
    view.setUint32(0, key.length, false);
    parts.push(len, key);
  }
  // Concatenate all parts
  let totalLen = 0;
  for (const p of parts) totalLen += p.length;
  const combined = new Uint8Array(totalLen);
  let offset = 0;
  for (const p of parts) {
    combined.set(p, offset);
    offset += p.length;
  }

  const digest = sha256(combined);
  // Convert to hex
  let hex = '';
  for (let i = 0; i < digest.length; i++) {
    hex += digest[i]!.toString(16).padStart(2, '0');
  }
  return hex;
}
