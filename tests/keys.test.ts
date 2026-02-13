import { describe, it, expect } from 'vitest';
import { rotateKeys, deriveKey } from '../src/keys.js';
import { createIdentity } from '../src/identity.js';
import { verify } from '../src/sign.js';
import { randomBytes } from '../src/utils.js';

describe('keys', () => {
  describe('rotateKeys', () => {
    it('should generate a new identity and migration proof', async () => {
      const oldIdentity = await createIdentity();
      const result = await rotateKeys(oldIdentity);

      // New identity should be different
      expect(result.newIdentity.fingerprint).not.toBe(oldIdentity.fingerprint);
      expect(result.newIdentity.algorithm).toBe('hybrid-pqc-v1');

      // Migration should be a signed payload
      expect(result.migration.version).toBe(1);
      expect(result.migration.algorithm).toBe('hybrid-pqc-v1');
    });

    it('should create a migration proof signed by the old key', async () => {
      const oldIdentity = await createIdentity();
      const result = await rotateKeys(oldIdentity);

      // Migration should verify with old key
      const verification = await verify(result.migration, oldIdentity.publicKey);
      expect(verification.valid).toBe(true);

      // Migration data should contain both fingerprints
      const migrationText = new TextDecoder().decode(verification.data);
      expect(migrationText).toContain(oldIdentity.fingerprint);
      expect(migrationText).toContain(result.newIdentity.fingerprint);
    });

    it('should accept a pre-created new identity', async () => {
      const oldIdentity = await createIdentity();
      const newIdentity = await createIdentity();
      const result = await rotateKeys(oldIdentity, newIdentity);

      expect(result.newIdentity.fingerprint).toBe(newIdentity.fingerprint);
    });
  });

  describe('deriveKey', () => {
    it('should derive a 32-byte key by default', () => {
      const master = randomBytes(32);
      const derived = deriveKey(master, 'test-context');

      expect(derived.key).toBeInstanceOf(Uint8Array);
      expect(derived.key.length).toBe(32);
      expect(derived.context).toBe('test-context');
      expect(derived.algorithm).toBe('hkdf-sha256');
    });

    it('should derive different keys for different contexts', () => {
      const master = randomBytes(32);
      const a = deriveKey(master, 'context-a');
      const b = deriveKey(master, 'context-b');

      expect(a.key).not.toEqual(b.key);
    });

    it('should derive the same key for the same context (deterministic)', () => {
      const master = randomBytes(32);
      const a = deriveKey(master, 'same-context');
      const b = deriveKey(master, 'same-context');

      expect(a.key).toEqual(b.key);
    });

    it('should derive different keys for different master keys', () => {
      const master1 = randomBytes(32);
      const master2 = randomBytes(32);
      const a = deriveKey(master1, 'same-context');
      const b = deriveKey(master2, 'same-context');

      expect(a.key).not.toEqual(b.key);
    });

    it('should support custom key lengths', () => {
      const master = randomBytes(32);
      const derived16 = deriveKey(master, 'ctx', 16);
      const derived64 = deriveKey(master, 'ctx', 64);

      expect(derived16.key.length).toBe(16);
      expect(derived64.key.length).toBe(64);
    });

    it('should reject empty master key', () => {
      expect(() => deriveKey(new Uint8Array(0), 'ctx')).toThrow('non-empty Uint8Array');
    });

    it('should reject empty context', () => {
      const master = randomBytes(32);
      expect(() => deriveKey(master, '')).toThrow('non-empty string');
    });

    it('should reject invalid master key type', () => {
      // @ts-expect-error testing invalid input
      expect(() => deriveKey('not-bytes', 'ctx')).toThrow();
    });

    it('should reject out-of-range key length', () => {
      const master = randomBytes(32);
      expect(() => deriveKey(master, 'ctx', 0)).toThrow('length');
      expect(() => deriveKey(master, 'ctx', 9000)).toThrow('length');
    });
  });
});
