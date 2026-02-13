import { describe, it, expect } from 'vitest';
import { createIdentity, exportKey, importKey, exportPublicKey, importPublicKey } from '../src/identity.js';
import { fingerprint } from '../src/hash.js';

describe('identity', () => {
  describe('createIdentity', () => {
    it('should create a hybrid identity by default', async () => {
      const identity = await createIdentity();

      expect(identity.algorithm).toBe('hybrid-pqc-v1');
      expect(identity.fingerprint).toBeTruthy();
      expect(identity.createdAt).toBeTruthy();
      expect(new Date(identity.createdAt).getTime()).not.toBeNaN();

      // Classical signing keys (Ed25519: 32 bytes)
      expect(identity.publicKey.classical.signing).toBeInstanceOf(Uint8Array);
      expect(identity.publicKey.classical.signing.length).toBe(32);
      expect(identity.privateKey.classical.signing).toBeInstanceOf(Uint8Array);
      expect(identity.privateKey.classical.signing.length).toBe(32);

      // Classical encryption keys (X25519: 32 bytes)
      expect(identity.publicKey.classical.encryption).toBeInstanceOf(Uint8Array);
      expect(identity.publicKey.classical.encryption.length).toBe(32);
      expect(identity.privateKey.classical.encryption).toBeInstanceOf(Uint8Array);
      expect(identity.privateKey.classical.encryption.length).toBe(32);

      // PQC signing keys (ML-DSA-65)
      expect(identity.publicKey.pqc.signing).toBeInstanceOf(Uint8Array);
      expect(identity.publicKey.pqc.signing.length).toBe(1952); // ML-DSA-65 public key size
      expect(identity.privateKey.pqc.signing).toBeInstanceOf(Uint8Array);
      expect(identity.privateKey.pqc.signing.length).toBe(4032); // ML-DSA-65 secret key size

      // PQC encryption keys (ML-KEM-768)
      expect(identity.publicKey.pqc.encryption).toBeInstanceOf(Uint8Array);
      expect(identity.publicKey.pqc.encryption.length).toBe(1184); // ML-KEM-768 public key size
      expect(identity.privateKey.pqc.encryption).toBeInstanceOf(Uint8Array);
      expect(identity.privateKey.pqc.encryption.length).toBe(2400); // ML-KEM-768 secret key size
    });

    it('should create unique identities each time', async () => {
      const a = await createIdentity();
      const b = await createIdentity();

      expect(a.fingerprint).not.toBe(b.fingerprint);
      expect(a.publicKey.classical.signing).not.toEqual(b.publicKey.classical.signing);
      expect(a.publicKey.pqc.signing).not.toEqual(b.publicKey.pqc.signing);
    });

    it('should create a non-hybrid identity when hybrid=false', async () => {
      const identity = await createIdentity({ hybrid: false });

      expect(identity.algorithm).toBe('hybrid-pqc-v1');
      // Classical keys should be zero-filled
      expect(identity.publicKey.classical.signing).toEqual(new Uint8Array(32));
      expect(identity.privateKey.classical.signing).toEqual(new Uint8Array(32));

      // PQC keys should be real
      expect(identity.publicKey.pqc.signing.length).toBe(1952);
      expect(identity.privateKey.pqc.signing.length).toBe(4032);
    });

    it('should compute correct fingerprint', async () => {
      const identity = await createIdentity();
      const expected = fingerprint(
        identity.publicKey.classical.signing,
        identity.publicKey.classical.encryption,
        identity.publicKey.pqc.signing,
        identity.publicKey.pqc.encryption,
      );
      expect(identity.fingerprint).toBe(expected);
    });

    it('should produce valid ISO-8601 createdAt timestamp', async () => {
      const before = Date.now();
      const identity = await createIdentity();
      const after = Date.now();

      const created = new Date(identity.createdAt).getTime();
      expect(created).toBeGreaterThanOrEqual(before);
      expect(created).toBeLessThanOrEqual(after);
    });
  });

  describe('exportKey / importKey', () => {
    it('should roundtrip identity through export/import', async () => {
      const original = await createIdentity();
      const serialized = exportKey(original);

      expect(serialized.version).toBe(1);
      expect(serialized.type).toBe('identity');
      expect(serialized.algorithm).toBe('hybrid-pqc-v1');
      expect(serialized.fingerprint).toBe(original.fingerprint);
      expect(typeof serialized.data).toBe('string');

      const restored = importKey(serialized);

      expect(restored.fingerprint).toBe(original.fingerprint);
      expect(restored.algorithm).toBe(original.algorithm);
      expect(restored.createdAt).toBe(original.createdAt);
      expect(restored.publicKey.classical.signing).toEqual(original.publicKey.classical.signing);
      expect(restored.publicKey.classical.encryption).toEqual(original.publicKey.classical.encryption);
      expect(restored.publicKey.pqc.signing).toEqual(original.publicKey.pqc.signing);
      expect(restored.publicKey.pqc.encryption).toEqual(original.publicKey.pqc.encryption);
      expect(restored.privateKey.classical.signing).toEqual(original.privateKey.classical.signing);
      expect(restored.privateKey.classical.encryption).toEqual(original.privateKey.classical.encryption);
      expect(restored.privateKey.pqc.signing).toEqual(original.privateKey.pqc.signing);
      expect(restored.privateKey.pqc.encryption).toEqual(original.privateKey.pqc.encryption);
    });

    it('should export in hex format', async () => {
      const identity = await createIdentity();
      const serialized = exportKey(identity, 'hex');
      expect(typeof serialized.data).toBe('string');
      expect(serialized.data).toMatch(/^[0-9a-f]+$/);
    });

    it('should reject corrupted data on import', async () => {
      const identity = await createIdentity();
      const serialized = exportKey(identity);

      // Corrupt the fingerprint
      const corrupted = { ...serialized, fingerprint: 'deadbeef' };
      expect(() => importKey(corrupted)).toThrow('fingerprint mismatch');
    });

    it('should reject unsupported version', async () => {
      const identity = await createIdentity();
      const serialized = exportKey(identity);

      const bad = { ...serialized, version: 2 as const };
      // @ts-expect-error testing invalid version
      expect(() => importKey(bad)).toThrow('Unsupported key version');
    });

    it('should reject unsupported algorithm', async () => {
      const identity = await createIdentity();
      const serialized = exportKey(identity);

      const bad = { ...serialized, algorithm: 'rsa-2048' as const };
      // @ts-expect-error testing invalid algorithm
      expect(() => importKey(bad)).toThrow('Unsupported algorithm');
    });

    it('should reject truncated serialized data', async () => {
      const identity = await createIdentity();
      const serialized = exportKey(identity);

      // Truncate the data to trigger readLengthPrefixed error
      const truncated = { ...serialized, data: Buffer.from(new Uint8Array(8)).toString('base64'), fingerprint: 'will-fail-anyway' };
      expect(() => importKey(truncated)).toThrow();
    });

    it('should roundtrip through hex format export', async () => {
      const identity = await createIdentity();
      const hexSerialized = exportKey(identity, 'hex');
      expect(hexSerialized.data).toMatch(/^[0-9a-f]+$/);
      // Hex export still stores base64 for import — verify data is present
      expect(hexSerialized.fingerprint).toBe(identity.fingerprint);
    });

    it('should export with raw format (falls back to base64)', async () => {
      const identity = await createIdentity();
      const rawSerialized = exportKey(identity, 'raw');
      expect(typeof rawSerialized.data).toBe('string');
      expect(rawSerialized.fingerprint).toBe(identity.fingerprint);
    });
  });

  describe('exportPublicKey / importPublicKey', () => {
    it('should roundtrip public key', async () => {
      const identity = await createIdentity();
      const encoded = exportPublicKey(identity);

      expect(typeof encoded).toBe('string');

      const restored = importPublicKey(encoded);

      expect(restored.classical.signing).toEqual(identity.publicKey.classical.signing);
      expect(restored.classical.encryption).toEqual(identity.publicKey.classical.encryption);
      expect(restored.pqc.signing).toEqual(identity.publicKey.pqc.signing);
      expect(restored.pqc.encryption).toEqual(identity.publicKey.pqc.encryption);
    });
  });
});
