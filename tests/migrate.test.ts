import { describe, it, expect } from 'vitest';
import { ed25519 } from '@noble/curves/ed25519.js';
import { upgradeKey } from '../src/migrate.js';
import { verify } from '../src/sign.js';

describe('migrate', () => {
  describe('upgradeKey', () => {
    it('should upgrade an Ed25519 key to a hybrid identity', async () => {
      const ed25519Keys = ed25519.keygen();
      const result = await upgradeKey({
        publicKey: ed25519Keys.publicKey,
        secretKey: ed25519Keys.secretKey,
      });

      expect(result.identity.algorithm).toBe('hybrid-pqc-v1');
      expect(result.identity.fingerprint).toBeTruthy();

      // Classical signing key should be the original Ed25519 key
      expect(result.identity.publicKey.classical.signing).toEqual(ed25519Keys.publicKey);

      // PQC keys should be generated
      expect(result.identity.publicKey.pqc.signing.length).toBe(1952);
      expect(result.identity.publicKey.pqc.encryption.length).toBe(1184);

      // Classical encryption key (X25519) should be generated
      expect(result.identity.publicKey.classical.encryption.length).toBe(32);

      // Original public key should be preserved
      expect(result.originalPublicKey).toEqual(ed25519Keys.publicKey);
    });

    it('should produce a valid migration proof', async () => {
      const ed25519Keys = ed25519.keygen();
      const result = await upgradeKey({
        publicKey: ed25519Keys.publicKey,
        secretKey: ed25519Keys.secretKey,
      });

      // Migration proof should be valid (signed by new hybrid key)
      const verification = await verify(result.migration, result.identity.publicKey);
      expect(verification.valid).toBe(true);

      // Migration data should contain the original public key fingerprint binding
      const migrationText = new TextDecoder().decode(verification.data);
      expect(migrationText).toContain('brivora-key-upgrade-v1');
      expect(migrationText).toContain('ed25519->hybrid-pqc-v1');
    });

    it('should handle 64-byte expanded Ed25519 keys', async () => {
      const ed25519Keys = ed25519.keygen();
      // Create a 64-byte "expanded" key (seed + public)
      const expandedSecret = new Uint8Array(64);
      expandedSecret.set(ed25519Keys.secretKey, 0);
      expandedSecret.set(ed25519Keys.publicKey, 32);

      const result = await upgradeKey({
        publicKey: ed25519Keys.publicKey,
        secretKey: expandedSecret,
      });

      expect(result.identity.algorithm).toBe('hybrid-pqc-v1');
      expect(result.identity.publicKey.classical.signing).toEqual(ed25519Keys.publicKey);
    });

    it('should reject mismatched public/secret key pair', async () => {
      const keys1 = ed25519.keygen();
      const keys2 = ed25519.keygen();

      await expect(
        upgradeKey({
          publicKey: keys1.publicKey,
          secretKey: keys2.secretKey,
        }),
      ).rejects.toThrow('does not match');
    });

    it('should reject invalid secret key length', async () => {
      const ed25519Keys = ed25519.keygen();

      await expect(
        upgradeKey({
          publicKey: ed25519Keys.publicKey,
          secretKey: new Uint8Array(16), // too short
        }),
      ).rejects.toThrow('32 or 64 bytes');
    });

    it('should reject non-Uint8Array inputs', async () => {
      // @ts-expect-error testing invalid input
      await expect(upgradeKey({ publicKey: 'not-bytes', secretKey: new Uint8Array(32) })).rejects.toThrow(
        'must be a Uint8Array',
      );
    });
  });
});
