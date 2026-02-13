/**
 * @brivora/crypto — Shared utilities
 *
 * Provides CSPRNG, constant-time comparison, encoding helpers, and other
 * shared utilities used across all modules.
 *
 * @module
 */

import { randomBytes as nobleRandomBytes, concatBytes, bytesToHex, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';

export { concatBytes, bytesToHex, hexToBytes, utf8ToBytes };

/**
 * Generate cryptographically secure random bytes.
 *
 * @example
 * ```ts
 * const nonce = randomBytes(12);
 * const key = randomBytes(32);
 * ```
 *
 * @param length - Number of bytes to generate.
 * @returns A Uint8Array of `length` random bytes.
 */
export function randomBytes(length: number): Uint8Array {
  if (length < 0 || !Number.isInteger(length)) {
    throw new RangeError('randomBytes: length must be a non-negative integer');
  }
  return nobleRandomBytes(length);
}

/**
 * Constant-time comparison of two byte arrays.
 * Prevents timing side-channel attacks by always comparing all bytes,
 * regardless of where the first difference occurs.
 *
 * @example
 * ```ts
 * const isEqual = constantTimeEqual(a, b);
 * ```
 *
 * @param a - First byte array.
 * @param b - Second byte array.
 * @returns `true` if arrays are identical, `false` otherwise.
 */
export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

/**
 * Encode a Uint8Array to a base64 string.
 *
 * @param data - The bytes to encode.
 * @returns A base64-encoded string.
 */
export function toBase64(data: Uint8Array): string {
  // Use Buffer in Node.js, btoa in browsers
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(data).toString('base64');
  }
  let binary = '';
  for (let i = 0; i < data.length; i++) {
    binary += String.fromCharCode(data[i]!);
  }
  return btoa(binary);
}

/**
 * Decode a base64 string to a Uint8Array.
 *
 * @param encoded - The base64-encoded string.
 * @returns The decoded bytes.
 */
export function fromBase64(encoded: string): Uint8Array {
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(encoded, 'base64'));
  }
  const binary = atob(encoded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/**
 * Assert that a value is a non-empty Uint8Array.
 *
 * @param value - The value to check.
 * @param name - Name for error messages.
 */
export function assertBytes(value: unknown, name: string): asserts value is Uint8Array {
  if (!(value instanceof Uint8Array)) {
    throw new TypeError(`${name} must be a Uint8Array`);
  }
}

/**
 * Assert that a value is a non-empty Uint8Array of a specific length.
 *
 * @param value - The value to check.
 * @param length - Expected length in bytes.
 * @param name - Name for error messages.
 */
export function assertBytesLength(value: unknown, length: number, name: string): asserts value is Uint8Array {
  assertBytes(value, name);
  if (value.length !== length) {
    throw new RangeError(`${name} must be ${length} bytes, got ${value.length}`);
  }
}

/**
 * Encode a Uint8Array to string in the specified format.
 *
 * @param data - The bytes to encode.
 * @param format - Output format: 'raw', 'base64', or 'hex'.
 * @returns Encoded string (or the original Uint8Array for 'raw').
 */
export function encodeBytes(data: Uint8Array, format: 'raw' | 'base64' | 'hex'): string | Uint8Array {
  switch (format) {
    case 'raw':
      return data;
    case 'base64':
      return toBase64(data);
    case 'hex':
      return bytesToHex(data);
    default:
      throw new Error(`Unknown format: ${format as string}`);
  }
}

/**
 * Get the Web Crypto subtle API. Works in Node.js 20+, Deno, Bun, and browsers.
 *
 * @returns The SubtleCrypto interface.
 * @throws If Web Crypto API is not available.
 */
export function getSubtleCrypto(): SubtleCrypto {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error(
      '@brivora/crypto requires Web Crypto API (globalThis.crypto.subtle). ' +
      'Available in Node.js 20+, Deno, Bun, and modern browsers.'
    );
  }
  return subtle;
}

/**
 * Encode a number as a 4-byte big-endian Uint8Array.
 *
 * @param n - The number to encode (0 to 2^32-1).
 * @returns A 4-byte Uint8Array.
 */
export function uint32ToBytes(n: number): Uint8Array {
  const buf = new Uint8Array(4);
  const view = new DataView(buf.buffer);
  view.setUint32(0, n, false);
  return buf;
}
