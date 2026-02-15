/**
 * @brivora/crypto — Identity management
 *
 * Creates hybrid (classical + post-quantum) cryptographic identities.
 * Handles key generation, import, export, and fingerprinting.
 *
 * Default: Hybrid mode (Ed25519 + ML-DSA-65 for signing, X25519 + ML-KEM-768 for encryption).
 * This provides defense-in-depth — both classical and PQC must be broken to compromise identity.
 *
 * @module
 */

import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { fingerprint } from './hash.js';
import type {
  CreateIdentityOptions,
  HybridPrivateKey,
  HybridPublicKey,
  Identity,
  KeyExportFormat,
  SerializedKey,
} from './types.js';
import { assertBytes, concatBytes, fromBase64, toBase64, uint32ToBytes } from './utils.js';

/**
 * Create a new cryptographic identity with key pairs for both signing and encryption.
 *
 * @example
 * ```ts
 * import { createIdentity } from '@brivora/crypto';
 *
 * // Hybrid identity (default — classical + PQC)
 * const identity = await createIdentity();
 * console.log(identity.fingerprint); // SHA-256 hex fingerprint
 * console.log(identity.algorithm);   // 'hybrid-pqc-v1'
 *
 * // PQC-only identity
 * const pqcOnly = await createIdentity({ hybrid: false });
 * ```
 *
 * @param options - Identity creation options.
 * @returns A complete Identity with public/private keys, fingerprint, and metadata.
 */
export async function createIdentity(options?: CreateIdentityOptions): Promise<Identity> {
  const hybrid = options?.hybrid !== false;

  // Generate PQC key pairs
  const dsaKeys = ml_dsa65.keygen();
  const kemKeys = ml_kem768.keygen();

  let classicalSigning: { publicKey: Uint8Array; secretKey: Uint8Array };
  let classicalEncryption: { publicKey: Uint8Array; secretKey: Uint8Array };

  if (hybrid) {
    // Generate classical key pairs
    classicalSigning = ed25519.keygen();
    classicalEncryption = x25519.keygen();
  } else {
    // Zero-fill classical keys in non-hybrid mode
    classicalSigning = { publicKey: new Uint8Array(32), secretKey: new Uint8Array(32) };
    classicalEncryption = { publicKey: new Uint8Array(32), secretKey: new Uint8Array(32) };
  }

  const publicKey: HybridPublicKey = {
    classical: {
      signing: classicalSigning.publicKey,
      encryption: classicalEncryption.publicKey,
    },
    pqc: {
      signing: dsaKeys.publicKey,
      encryption: kemKeys.publicKey,
    },
  };

  const privateKey: HybridPrivateKey = {
    classical: {
      signing: classicalSigning.secretKey,
      encryption: classicalEncryption.secretKey,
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

  return {
    publicKey,
    privateKey,
    fingerprint: fp,
    algorithm: 'hybrid-pqc-v1',
    createdAt: new Date().toISOString(),
  };
}

/**
 * Serialize an identity's public key, private key, or full identity for storage/transmission.
 *
 * @example
 * ```ts
 * const serialized = exportKey(identity, 'base64');
 * // Store serialized.data safely
 * ```
 *
 * @param identity - The identity to export.
 * @param format - Export format. Defaults to `'base64'`.
 * @returns A SerializedKey object.
 */
export function exportKey(identity: Identity, format: KeyExportFormat = 'base64'): SerializedKey {
  // Serialize all key components with length-prefix framing
  const components = [
    identity.publicKey.classical.signing,
    identity.publicKey.classical.encryption,
    identity.publicKey.pqc.signing,
    identity.publicKey.pqc.encryption,
    identity.privateKey.classical.signing,
    identity.privateKey.classical.encryption,
    identity.privateKey.pqc.signing,
    identity.privateKey.pqc.encryption,
  ];

  // Build length-prefixed concatenation
  const parts: Uint8Array[] = [];
  for (const component of components) {
    parts.push(uint32ToBytes(component.length));
    parts.push(component);
  }

  // Add createdAt as UTF-8 bytes
  const createdAtBytes = new TextEncoder().encode(identity.createdAt);
  parts.push(uint32ToBytes(createdAtBytes.length));
  parts.push(createdAtBytes);

  const combined = concatBytes(...parts);

  let data: string;
  if (format === 'hex') {
    let hex = '';
    for (let i = 0; i < combined.length; i++) {
      hex += combined[i]!.toString(16).padStart(2, '0');
    }
    data = hex;
  } else {
    // base64 (default) and raw both use base64 for serialization
    data = toBase64(combined);
  }

  return {
    version: 1,
    type: 'identity',
    algorithm: 'hybrid-pqc-v1',
    data,
    fingerprint: identity.fingerprint,
  };
}

/**
 * Import a serialized key back into an Identity object.
 *
 * @example
 * ```ts
 * const identity = importKey(serialized);
 * ```
 *
 * @param serialized - The serialized key data.
 * @returns The reconstructed Identity.
 */
export function importKey(serialized: SerializedKey): Identity {
  if (serialized.version !== 1) {
    throw new Error(`Unsupported key version: ${serialized.version}`);
  }
  if (serialized.algorithm !== 'hybrid-pqc-v1') {
    throw new Error(`Unsupported algorithm: ${serialized.algorithm}`);
  }

  const combined = fromBase64(serialized.data);
  const components = readLengthPrefixed(combined, 9);

  const publicKey: HybridPublicKey = {
    classical: {
      signing: components[0]!,
      encryption: components[1]!,
    },
    pqc: {
      signing: components[2]!,
      encryption: components[3]!,
    },
  };

  const privateKey: HybridPrivateKey = {
    classical: {
      signing: components[4]!,
      encryption: components[5]!,
    },
    pqc: {
      signing: components[6]!,
      encryption: components[7]!,
    },
  };

  const createdAt = new TextDecoder().decode(components[8]!);

  // Verify fingerprint
  const fp = fingerprint(
    publicKey.classical.signing,
    publicKey.classical.encryption,
    publicKey.pqc.signing,
    publicKey.pqc.encryption,
  );

  if (fp !== serialized.fingerprint) {
    throw new Error('Key fingerprint mismatch — data may be corrupted');
  }

  return {
    publicKey,
    privateKey,
    fingerprint: fp,
    algorithm: 'hybrid-pqc-v1',
    createdAt,
  };
}

/**
 * Export only the public key portion of an identity.
 *
 * @param identity - The identity whose public key to export.
 * @returns Serialized public key components as a base64 string.
 */
export function exportPublicKey(identity: Identity): string {
  const parts: Uint8Array[] = [
    uint32ToBytes(identity.publicKey.classical.signing.length),
    identity.publicKey.classical.signing,
    uint32ToBytes(identity.publicKey.classical.encryption.length),
    identity.publicKey.classical.encryption,
    uint32ToBytes(identity.publicKey.pqc.signing.length),
    identity.publicKey.pqc.signing,
    uint32ToBytes(identity.publicKey.pqc.encryption.length),
    identity.publicKey.pqc.encryption,
  ];
  return toBase64(concatBytes(...parts));
}

/**
 * Import a public key from its serialized form.
 *
 * @param encoded - Base64-encoded public key.
 * @returns The HybridPublicKey object.
 */
export function importPublicKey(encoded: string): HybridPublicKey {
  const combined = fromBase64(encoded);
  const components = readLengthPrefixed(combined, 4);
  return {
    classical: {
      signing: components[0]!,
      encryption: components[1]!,
    },
    pqc: {
      signing: components[2]!,
      encryption: components[3]!,
    },
  };
}

/**
 * Read `count` length-prefixed byte arrays from a buffer.
 * Each component is prefixed with a 4-byte big-endian length.
 */
function readLengthPrefixed(data: Uint8Array, count: number): Uint8Array[] {
  assertBytes(data, 'data');
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const result: Uint8Array[] = [];
  let offset = 0;

  for (let i = 0; i < count; i++) {
    if (offset + 4 > data.length) {
      throw new Error(`Truncated data at component ${i}`);
    }
    const len = view.getUint32(offset, false);
    offset += 4;
    if (offset + len > data.length) {
      throw new Error(
        `Truncated data at component ${i}: expected ${len} bytes, got ${data.length - offset}`,
      );
    }
    result.push(data.slice(offset, offset + len));
    offset += len;
  }

  return result;
}
