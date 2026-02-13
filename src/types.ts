/**
 * @brivora/crypto — Type definitions
 *
 * Self-describing, versioned types for all cryptographic operations.
 * All payloads are algorithm-agile and include enough metadata to decode without external context.
 *
 * @module
 */

// ─── Algorithm Identifiers ───────────────────────────────────────────────────

/** Supported hybrid algorithm identifiers. */
export type HybridAlgorithm = 'hybrid-pqc-v1';

/** Supported encryption algorithm identifiers. */
export type EncryptionAlgorithm = HybridAlgorithm | 'ml-kem-768' | 'x25519';

/** Supported signature algorithm identifiers. */
export type SignatureAlgorithm = HybridAlgorithm | 'ml-dsa-65' | 'ed25519';

/** Supported hash algorithm identifiers. */
export type HashAlgorithm = 'sha-256' | 'sha-384' | 'sha-512' | 'sha3-256' | 'sha3-512';

/** Supported key export formats. */
export type KeyExportFormat = 'raw' | 'base64' | 'hex';

// ─── Key Types ───────────────────────────────────────────────────────────────

/** A compound public key containing both classical and post-quantum components. */
export interface HybridPublicKey {
  /** Ed25519 public key (32 bytes) for signatures + X25519 public key (32 bytes) for encryption. */
  readonly classical: {
    readonly signing: Uint8Array;
    readonly encryption: Uint8Array;
  };
  /** ML-DSA-65 public key for signatures + ML-KEM-768 public key for encryption. */
  readonly pqc: {
    readonly signing: Uint8Array;
    readonly encryption: Uint8Array;
  };
}

/** A compound private key containing both classical and post-quantum components. */
export interface HybridPrivateKey {
  /** Ed25519 secret key for signatures + X25519 secret key for encryption. */
  readonly classical: {
    readonly signing: Uint8Array;
    readonly encryption: Uint8Array;
  };
  /** ML-DSA-65 secret key for signatures + ML-KEM-768 secret key for encryption. */
  readonly pqc: {
    readonly signing: Uint8Array;
    readonly encryption: Uint8Array;
  };
}

/** A PQC-only public key (no classical component). */
export interface PqcPublicKey {
  readonly signing: Uint8Array;
  readonly encryption: Uint8Array;
}

/** A PQC-only private key (no classical component). */
export interface PqcPrivateKey {
  readonly signing: Uint8Array;
  readonly encryption: Uint8Array;
}

/** A classical-only public key (Ed25519 + X25519). */
export interface ClassicalPublicKey {
  readonly signing: Uint8Array;
  readonly encryption: Uint8Array;
}

/** A classical-only private key (Ed25519 + X25519). */
export interface ClassicalPrivateKey {
  readonly signing: Uint8Array;
  readonly encryption: Uint8Array;
}

// ─── Identity ────────────────────────────────────────────────────────────────

/** A complete cryptographic identity with key pairs for both signing and encryption. */
export interface Identity {
  /** Public key components. */
  readonly publicKey: HybridPublicKey;
  /** Private key components. */
  readonly privateKey: HybridPrivateKey;
  /** SHA-256 fingerprint of the combined public keys. */
  readonly fingerprint: string;
  /** Algorithm identifier. */
  readonly algorithm: HybridAlgorithm;
  /** ISO-8601 creation timestamp. */
  readonly createdAt: string;
}

/** Options for identity creation. */
export interface CreateIdentityOptions {
  /** Use hybrid mode (classical + PQC). Defaults to `true`. */
  hybrid?: boolean;
}

// ─── Encrypted Payload ───────────────────────────────────────────────────────

/** A self-describing encrypted payload. Contains all metadata needed for decryption. */
export interface EncryptedPayload {
  /** Payload format version. */
  readonly version: 1;
  /** Algorithm used for encryption. */
  readonly algorithm: EncryptionAlgorithm;
  /** X25519 ephemeral public key (present in hybrid mode). */
  readonly classical?: Uint8Array;
  /** ML-KEM-768 ciphertext (encapsulated shared secret). */
  readonly pqc: Uint8Array;
  /** AES-256-GCM nonce (12 bytes). */
  readonly nonce: Uint8Array;
  /** AES-256-GCM encrypted data (includes authentication tag). */
  readonly ciphertext: Uint8Array;
}

/** Options for encryption operations. */
export interface EncryptOptions {
  /** Use hybrid mode (classical + PQC). Defaults to `true`. */
  hybrid?: boolean;
}

// ─── Signed Payload ──────────────────────────────────────────────────────────

/** A self-describing signed payload. Contains all metadata needed for verification. */
export interface SignedPayload {
  /** Payload format version. */
  readonly version: 1;
  /** Algorithm used for signing. */
  readonly algorithm: SignatureAlgorithm;
  /** The original signed data. */
  readonly data: Uint8Array;
  /** Ed25519 signature (present in hybrid mode). */
  readonly classical?: Uint8Array;
  /** ML-DSA-65 signature. */
  readonly pqc: Uint8Array;
  /** Signer's public key (ML-DSA-65 public key, or combined in hybrid mode). */
  readonly publicKey: Uint8Array;
}

/** Options for signing operations. */
export interface SignOptions {
  /** Use hybrid mode (classical + PQC). Defaults to `true`. */
  hybrid?: boolean;
}

// ─── Verification Result ─────────────────────────────────────────────────────

/** Result of a signature verification. */
export interface VerifyResult {
  /** Whether the signature is valid. */
  readonly valid: boolean;
  /** The original data that was signed (only present if valid). */
  readonly data: Uint8Array;
}

// ─── Key Management ──────────────────────────────────────────────────────────

/** A derived key with its derivation context. */
export interface DerivedKey {
  /** The derived key material. */
  readonly key: Uint8Array;
  /** The context string used for derivation. */
  readonly context: string;
  /** The algorithm used for derivation. */
  readonly algorithm: 'hkdf-sha256';
}

/** Result of a key rotation operation. */
export interface KeyRotationResult {
  /** The new identity. */
  readonly newIdentity: Identity;
  /** A signed migration proof linking old key to new key. */
  readonly migration: SignedPayload;
}

// ─── Migration ───────────────────────────────────────────────────────────────

/** An existing Ed25519 key pair to be upgraded to hybrid. */
export interface Ed25519KeyPair {
  /** Ed25519 public key (32 bytes). */
  readonly publicKey: Uint8Array;
  /** Ed25519 secret key (32 or 64 bytes). */
  readonly secretKey: Uint8Array;
}

/** Result of upgrading an Ed25519 key to hybrid. */
export interface UpgradedKey {
  /** The new hybrid identity. */
  readonly identity: Identity;
  /** A signed migration proof linking the old Ed25519 key to the new hybrid key. */
  readonly migration: SignedPayload;
  /** The original Ed25519 public key that was upgraded. */
  readonly originalPublicKey: Uint8Array;
}

// ─── Serialization ───────────────────────────────────────────────────────────

/** Serialized key format for import/export. */
export interface SerializedKey {
  /** Format version. */
  readonly version: 1;
  /** Key type. */
  readonly type: 'public' | 'private' | 'identity';
  /** Algorithm identifier. */
  readonly algorithm: HybridAlgorithm;
  /** Encoded key data. */
  readonly data: string;
  /** Fingerprint of the associated public key. */
  readonly fingerprint: string;
}
