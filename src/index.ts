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
export { decrypt, encrypt } from './encrypt.js';
export { fingerprint, hash } from './hash.js';
// Individual modules (for tree-shaking)
export {
  createIdentity,
  exportKey,
  exportPublicKey,
  importKey,
  importPublicKey,
} from './identity.js';
export { deriveKey, rotateKeys } from './keys.js';
export { upgradeKey } from './migrate.js';
export { sign, verify } from './sign.js';
// Types
export type {
  ClassicalPrivateKey,
  ClassicalPublicKey,
  CreateIdentityOptions,
  // Key management
  DerivedKey,
  // Migration
  Ed25519KeyPair,
  // Payloads
  EncryptedPayload,
  EncryptionAlgorithm,
  EncryptOptions,
  HashAlgorithm,
  // Algorithm identifiers
  HybridAlgorithm,
  HybridPrivateKey,
  // Key types
  HybridPublicKey,
  // Identity
  Identity,
  KeyExportFormat,
  KeyRotationResult,
  PqcPrivateKey,
  PqcPublicKey,
  // Serialization
  SerializedKey,
  SignatureAlgorithm,
  SignedPayload,
  SignOptions,
  UpgradedKey,
  VerifyResult,
} from './types.js';
export { constantTimeEqual, randomBytes } from './utils.js';
