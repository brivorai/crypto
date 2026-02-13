/**
 * @brivora/crypto — Post-quantum cryptography in 3 lines of TypeScript.
 *
 * @example
 * ```ts
 * import { crypto } from '@brivora/crypto';
 * const keys = await crypto.createIdentity();
 * const signed = await crypto.sign(data, keys.privateKey);
 * ```
 *
 * @packageDocumentation
 */

// Main facade (primary API)
export { crypto } from './crypto.js';

// Individual modules (for tree-shaking)
export { createIdentity, exportKey, importKey, exportPublicKey, importPublicKey } from './identity.js';
export { encrypt, decrypt } from './encrypt.js';
export { sign, verify } from './sign.js';
export { rotateKeys, deriveKey } from './keys.js';
export { upgradeKey } from './migrate.js';
export { hash, fingerprint } from './hash.js';
export { randomBytes, constantTimeEqual } from './utils.js';

// Types
export type {
  // Algorithm identifiers
  HybridAlgorithm,
  EncryptionAlgorithm,
  SignatureAlgorithm,
  HashAlgorithm,
  KeyExportFormat,

  // Key types
  HybridPublicKey,
  HybridPrivateKey,
  PqcPublicKey,
  PqcPrivateKey,
  ClassicalPublicKey,
  ClassicalPrivateKey,

  // Identity
  Identity,
  CreateIdentityOptions,

  // Payloads
  EncryptedPayload,
  EncryptOptions,
  SignedPayload,
  SignOptions,
  VerifyResult,

  // Key management
  DerivedKey,
  KeyRotationResult,

  // Migration
  Ed25519KeyPair,
  UpgradedKey,

  // Serialization
  SerializedKey,
} from './types.js';
