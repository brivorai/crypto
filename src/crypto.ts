/**
 * @brivora/crypto — Main facade
 *
 * The unified API that ties all modules together. This is the primary
 * entry point for most users.
 *
 * @example
 * ```ts
 * import { crypto } from '@brivora/crypto';
 *
 * const keys = await crypto.createIdentity();
 * const signed = await crypto.sign(data, keys.privateKey);
 * const verified = await crypto.verify(signed, keys.publicKey);
 * ```
 *
 * @module
 */

import { decrypt, encrypt } from './encrypt.js';
import { fingerprint as computeFingerprint, hash } from './hash.js';
import {
  createIdentity,
  exportKey,
  exportPublicKey,
  importKey,
  importPublicKey,
} from './identity.js';
import { deriveKey, rotateKeys } from './keys.js';
import { upgradeKey } from './migrate.js';
import { sign, verify } from './sign.js';
import type {
  CreateIdentityOptions,
  DerivedKey,
  Ed25519KeyPair,
  EncryptedPayload,
  EncryptOptions,
  HashAlgorithm,
  HybridPrivateKey,
  HybridPublicKey,
  Identity,
  KeyExportFormat,
  KeyRotationResult,
  SerializedKey,
  SignedPayload,
  SignOptions,
  UpgradedKey,
  VerifyResult,
} from './types.js';
import { randomBytes } from './utils.js';

/**
 * The main @brivora/crypto facade. Provides a unified API for all
 * post-quantum cryptographic operations.
 *
 * @example
 * ```ts
 * import { crypto } from '@brivora/crypto';
 *
 * // Create an identity
 * const keys = await crypto.createIdentity();
 *
 * // Sign data
 * const signed = await crypto.sign('hello world', keys.privateKey);
 *
 * // Verify signature
 * const { valid } = await crypto.verify(signed, keys.publicKey);
 *
 * // Encrypt data
 * const encrypted = await crypto.encrypt('secret', keys.publicKey);
 *
 * // Decrypt data
 * const plaintext = await crypto.decrypt(encrypted, keys.privateKey);
 * ```
 */
export const crypto = {
  // === Identity ===

  /**
   * Create a new cryptographic identity.
   * @see {@link createIdentity}
   */
  createIdentity(options?: CreateIdentityOptions): Promise<Identity> {
    return createIdentity(options);
  },

  /**
   * Import a serialized key.
   * @see {@link importKey}
   */
  importKey(serialized: SerializedKey): Identity {
    return importKey(serialized);
  },

  /**
   * Export an identity to serialized form.
   * @see {@link exportKey}
   */
  exportKey(identity: Identity, format?: KeyExportFormat): SerializedKey {
    return exportKey(identity, format);
  },

  /**
   * Export only the public key portion of an identity.
   * @see {@link exportPublicKey}
   */
  exportPublicKey(identity: Identity): string {
    return exportPublicKey(identity);
  },

  /**
   * Import a public key from its serialized form.
   * @see {@link importPublicKey}
   */
  importPublicKey(encoded: string): HybridPublicKey {
    return importPublicKey(encoded);
  },

  // === Encryption ===

  /**
   * Encrypt data for a recipient.
   * @see {@link encrypt}
   */
  encrypt(
    data: Uint8Array | string,
    recipientPublicKey: HybridPublicKey,
    options?: EncryptOptions,
  ): Promise<EncryptedPayload> {
    return encrypt(data, recipientPublicKey, options);
  },

  /**
   * Decrypt data with your private key.
   * @see {@link decrypt}
   */
  decrypt(encrypted: EncryptedPayload, privateKey: HybridPrivateKey): Promise<Uint8Array> {
    return decrypt(encrypted, privateKey);
  },

  // === Signing ===

  /**
   * Sign data with your private key.
   * @see {@link sign}
   */
  sign(
    data: Uint8Array | string,
    privateKey: HybridPrivateKey,
    options?: SignOptions,
  ): Promise<SignedPayload> {
    return sign(data, privateKey, options);
  },

  /**
   * Verify a signed payload.
   * @see {@link verify}
   */
  verify(signed: SignedPayload, publicKey?: HybridPublicKey): Promise<VerifyResult> {
    return verify(signed, publicKey);
  },

  // === Key Management ===

  /**
   * Rotate keys: create a new identity with migration proof.
   * @see {@link rotateKeys}
   */
  rotateKeys(oldIdentity: Identity, newIdentity?: Identity): Promise<KeyRotationResult> {
    return rotateKeys(oldIdentity, newIdentity);
  },

  /**
   * Derive a sub-key from master key material.
   * @see {@link deriveKey}
   */
  deriveKey(masterKey: Uint8Array, context: string, length?: number): DerivedKey {
    return deriveKey(masterKey, context, length);
  },

  // === Migration ===

  /**
   * Upgrade an Ed25519 key pair to a hybrid identity.
   * @see {@link upgradeKey}
   */
  upgradeKey(existingKey: Ed25519KeyPair): Promise<UpgradedKey> {
    return upgradeKey(existingKey);
  },

  // === Utilities ===

  /**
   * Hash data using the specified algorithm.
   * @see {@link hash}
   */
  hash(data: Uint8Array | string, algorithm?: HashAlgorithm): Uint8Array {
    return hash(data, algorithm);
  },

  /**
   * Generate cryptographically secure random bytes.
   * @see {@link randomBytes}
   */
  randomBytes(length: number): Uint8Array {
    return randomBytes(length);
  },

  /**
   * Compute a SHA-256 fingerprint of public key components.
   * @see {@link computeFingerprint}
   */
  fingerprint(...keys: Uint8Array[]): string {
    return computeFingerprint(...keys);
  },
} as const;
