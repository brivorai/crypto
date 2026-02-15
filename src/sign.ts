/**
 * @brivora/crypto — Hybrid digital signatures
 *
 * Implements hybrid signing using Ed25519 + ML-DSA-65. In hybrid mode,
 * both signatures must verify for the payload to be considered valid.
 * An attacker must break BOTH Ed25519 AND ML-DSA-65 to forge a signature.
 *
 * @module
 */

import { ed25519 } from '@noble/curves/ed25519.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import type {
  HybridPrivateKey,
  HybridPublicKey,
  SignedPayload,
  SignOptions,
  VerifyResult,
} from './types.js';
import {
  assertBytes,
  concatBytes,
  constantTimeEqual,
  uint32ToBytes,
  utf8ToBytes,
} from './utils.js';

/**
 * Sign data using hybrid post-quantum signatures.
 *
 * @example
 * ```ts
 * import { sign } from '@brivora/crypto';
 *
 * // Hybrid signing (default — Ed25519 + ML-DSA-65)
 * const signed = await sign(data, myPrivateKey);
 *
 * // PQC-only signing
 * const pqcOnly = await sign(data, myPrivateKey, { hybrid: false });
 * ```
 *
 * @param data - The data to sign (Uint8Array or string).
 * @param privateKey - The signer's private key.
 * @param options - Signing options.
 * @returns A self-describing SignedPayload.
 */
export async function sign(
  data: Uint8Array | string,
  privateKey: HybridPrivateKey,
  options?: SignOptions,
): Promise<SignedPayload> {
  const message = typeof data === 'string' ? utf8ToBytes(data) : data;
  assertBytes(message, 'data');

  const hybrid = options?.hybrid !== false;

  // ML-DSA-65 signature
  const pqcSignature = ml_dsa65.sign(message, privateKey.pqc.signing);

  let classicalSignature: Uint8Array | undefined;
  let publicKeyData: Uint8Array;

  if (hybrid) {
    // Ed25519 signature
    classicalSignature = ed25519.sign(message, privateKey.classical.signing);

    // Encode the public key for verification: Ed25519 pubkey + ML-DSA pubkey
    const classicalPub = ed25519.getPublicKey(privateKey.classical.signing);
    const pqcPub = ml_dsa65.getPublicKey(privateKey.pqc.signing);
    publicKeyData = concatBytes(
      uint32ToBytes(classicalPub.length),
      classicalPub,
      uint32ToBytes(pqcPub.length),
      pqcPub,
    );
  } else {
    // PQC-only: just ML-DSA public key
    publicKeyData = ml_dsa65.getPublicKey(privateKey.pqc.signing);
  }

  return {
    version: 1,
    algorithm: hybrid ? 'hybrid-pqc-v1' : 'ml-dsa-65',
    data: message,
    classical: classicalSignature,
    pqc: pqcSignature,
    publicKey: publicKeyData,
  };
}

/**
 * Verify a signed payload.
 *
 * @example
 * ```ts
 * import { verify } from '@brivora/crypto';
 *
 * const result = await verify(signed, signerPublicKey);
 * if (result.valid) {
 *   console.log('Signature is valid!');
 *   console.log('Data:', result.data);
 * }
 * ```
 *
 * @param payload - The signed payload to verify.
 * @param publicKey - The signer's public key. If provided, it must match the payload's embedded key.
 * @returns A VerifyResult indicating validity and the original data.
 */
export async function verify(
  payload: SignedPayload,
  publicKey?: HybridPublicKey,
): Promise<VerifyResult> {
  if (payload.version !== 1) {
    return { valid: false, data: payload.data };
  }

  try {
    if (payload.algorithm === 'hybrid-pqc-v1') {
      return verifyHybrid(payload, publicKey);
    } else if (payload.algorithm === 'ml-dsa-65') {
      return verifyPqcOnly(payload, publicKey);
    } else if (payload.algorithm === 'ed25519') {
      return verifyClassicalOnly(payload, publicKey);
    }
    return { valid: false, data: payload.data };
  } catch {
    return { valid: false, data: payload.data };
  }
}

/**
 * Verify a hybrid (Ed25519 + ML-DSA-65) signed payload.
 * Both signatures must be valid.
 */
function verifyHybrid(payload: SignedPayload, publicKey?: HybridPublicKey): VerifyResult {
  if (!payload.classical) {
    return { valid: false, data: payload.data };
  }

  // Parse embedded public key
  const { classicalPub, pqcPub } = parseHybridPublicKey(payload.publicKey);

  // If an external public key is provided, verify it matches
  if (publicKey) {
    const expectedClassical = publicKey.classical.signing;
    const expectedPqc = publicKey.pqc.signing;
    if (
      !constantTimeEqual(classicalPub, expectedClassical) ||
      !constantTimeEqual(pqcPub, expectedPqc)
    ) {
      return { valid: false, data: payload.data };
    }
  }

  // Verify Ed25519 signature
  const classicalValid = ed25519.verify(payload.classical, payload.data, classicalPub);
  if (!classicalValid) {
    return { valid: false, data: payload.data };
  }

  // Verify ML-DSA-65 signature
  const pqcValid = ml_dsa65.verify(payload.pqc, payload.data, pqcPub);
  if (!pqcValid) {
    return { valid: false, data: payload.data };
  }

  return { valid: true, data: payload.data };
}

/**
 * Verify a PQC-only (ML-DSA-65) signed payload.
 */
function verifyPqcOnly(payload: SignedPayload, publicKey?: HybridPublicKey): VerifyResult {
  const pqcPub = publicKey ? publicKey.pqc.signing : payload.publicKey;

  const valid = ml_dsa65.verify(payload.pqc, payload.data, pqcPub);
  return { valid, data: payload.data };
}

/**
 * Verify a classical-only (Ed25519) signed payload.
 */
function verifyClassicalOnly(payload: SignedPayload, publicKey?: HybridPublicKey): VerifyResult {
  if (!payload.classical) {
    return { valid: false, data: payload.data };
  }

  const classicalPub = publicKey ? publicKey.classical.signing : payload.publicKey;

  const valid = ed25519.verify(payload.classical, payload.data, classicalPub);
  return { valid, data: payload.data };
}

/**
 * Parse a hybrid public key from the length-prefixed format stored in SignedPayload.
 */
function parseHybridPublicKey(data: Uint8Array): { classicalPub: Uint8Array; pqcPub: Uint8Array } {
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  let offset = 0;

  const classicalLen = view.getUint32(offset, false);
  offset += 4;
  const classicalPub = data.slice(offset, offset + classicalLen);
  offset += classicalLen;

  const pqcLen = view.getUint32(offset, false);
  offset += 4;
  const pqcPub = data.slice(offset, offset + pqcLen);

  return { classicalPub, pqcPub };
}
