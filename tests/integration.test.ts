import { describe, it, expect } from 'vitest';
import { ed25519 } from '@noble/curves/ed25519.js';
import { crypto } from '../src/crypto.js';
import { utf8ToBytes } from '../src/utils.js';

describe('integration', () => {
  describe('3-line quick start', () => {
    it('should work as advertised', async () => {
      const keys = await crypto.createIdentity();
      const signed = await crypto.sign('hello world', keys.privateKey);
      const { valid } = await crypto.verify(signed, keys.publicKey);
      expect(valid).toBe(true);
    });
  });

  describe('full encrypt/decrypt flow', () => {
    it('should encrypt and decrypt between two identities', async () => {
      const alice = await crypto.createIdentity();
      const bob = await crypto.createIdentity();

      // Alice encrypts a message for Bob
      const encrypted = await crypto.encrypt('secret message for bob', bob.publicKey);

      // Bob decrypts
      const decrypted = await crypto.decrypt(encrypted, bob.privateKey);
      expect(new TextDecoder().decode(decrypted)).toBe('secret message for bob');
    });
  });

  describe('full sign/verify flow', () => {
    it('should sign and verify between two identities', async () => {
      const alice = await crypto.createIdentity();

      // Alice signs
      const signed = await crypto.sign('message from alice', alice.privateKey);

      // Anyone can verify using Alice's public key
      const result = await crypto.verify(signed, alice.publicKey);
      expect(result.valid).toBe(true);
      expect(new TextDecoder().decode(result.data)).toBe('message from alice');
    });
  });

  describe('key export/import roundtrip', () => {
    it('should export and import identity, then use it', async () => {
      const original = await crypto.createIdentity();
      const serialized = crypto.exportKey(original);
      const restored = crypto.importKey(serialized);

      // Sign with restored identity
      const signed = await crypto.sign('test', restored.privateKey);
      const result = await crypto.verify(signed, restored.publicKey);
      expect(result.valid).toBe(true);

      // Verify with original public key
      const result2 = await crypto.verify(signed, original.publicKey);
      expect(result2.valid).toBe(true);
    });
  });

  describe('public key exchange', () => {
    it('should exchange public keys and communicate securely', async () => {
      const alice = await crypto.createIdentity();
      const bob = await crypto.createIdentity();

      // Exchange public keys
      const alicePubEncoded = crypto.exportPublicKey(alice);
      const bobPubEncoded = crypto.exportPublicKey(bob);

      const alicePub = crypto.importPublicKey(alicePubEncoded);
      const bobPub = crypto.importPublicKey(bobPubEncoded);

      // Alice encrypts for Bob using Bob's imported public key
      const encrypted = await crypto.encrypt('hello bob', bobPub);
      const decrypted = await crypto.decrypt(encrypted, bob.privateKey);
      expect(new TextDecoder().decode(decrypted)).toBe('hello bob');

      // Alice signs, Bob verifies with Alice's imported public key
      const signed = await crypto.sign('from alice', alice.privateKey);
      const result = await crypto.verify(signed, alicePub);
      expect(result.valid).toBe(true);
    });
  });

  describe('key rotation flow', () => {
    it('should rotate keys and verify migration proof', async () => {
      const oldIdentity = await crypto.createIdentity();
      const { newIdentity, migration } = await crypto.rotateKeys(oldIdentity);

      // Old and new should be different
      expect(oldIdentity.fingerprint).not.toBe(newIdentity.fingerprint);

      // Migration should be verifiable with old key
      const migrationResult = await crypto.verify(migration, oldIdentity.publicKey);
      expect(migrationResult.valid).toBe(true);

      // New identity should work for sign/verify
      const signed = await crypto.sign('new key', newIdentity.privateKey);
      const result = await crypto.verify(signed, newIdentity.publicKey);
      expect(result.valid).toBe(true);
    });
  });

  describe('key derivation flow', () => {
    it('should derive context-specific keys from master', () => {
      const master = crypto.randomBytes(32);
      const encKey = crypto.deriveKey(master, 'encryption');
      const authKey = crypto.deriveKey(master, 'authentication');

      expect(encKey.key).not.toEqual(authKey.key);
      expect(encKey.key.length).toBe(32);
      expect(authKey.key.length).toBe(32);

      // Same context = same key (deterministic)
      const encKey2 = crypto.deriveKey(master, 'encryption');
      expect(encKey.key).toEqual(encKey2.key);
    });
  });

  describe('hashing', () => {
    it('should hash data with default SHA-256', () => {
      const digest = crypto.hash('hello world');
      expect(digest).toBeInstanceOf(Uint8Array);
      expect(digest.length).toBe(32);
    });

    it('should compute fingerprints', () => {
      const key = crypto.randomBytes(32);
      const fp = crypto.fingerprint(key);
      expect(fp).toMatch(/^[0-9a-f]{64}$/);
    });

    it('should compute multi-key fingerprints via facade', () => {
      const key1 = crypto.randomBytes(32);
      const key2 = crypto.randomBytes(32);
      const fp = crypto.fingerprint(key1, key2);
      expect(fp).toMatch(/^[0-9a-f]{64}$/);
      // Different from individual fingerprints
      expect(fp).not.toBe(crypto.fingerprint(key1));
    });
  });

  describe('PQC-only mode', () => {
    it('should work end-to-end in PQC-only mode', async () => {
      const alice = await crypto.createIdentity();
      const bob = await crypto.createIdentity();

      // PQC-only encryption
      const encrypted = await crypto.encrypt('pqc secret', bob.publicKey, { hybrid: false });
      expect(encrypted.algorithm).toBe('ml-kem-768');
      const decrypted = await crypto.decrypt(encrypted, bob.privateKey);
      expect(new TextDecoder().decode(decrypted)).toBe('pqc secret');

      // PQC-only signing
      const signed = await crypto.sign('pqc signed', alice.privateKey, { hybrid: false });
      expect(signed.algorithm).toBe('ml-dsa-65');
      const result = await crypto.verify(signed, alice.publicKey);
      expect(result.valid).toBe(true);
    });
  });

  describe('binary data handling', () => {
    it('should handle all byte values correctly', async () => {
      const identity = await crypto.createIdentity();

      // Create data with all 256 possible byte values
      const data = new Uint8Array(256);
      for (let i = 0; i < 256; i++) {
        data[i] = i;
      }

      // Encrypt/decrypt roundtrip
      const encrypted = await crypto.encrypt(data, identity.publicKey);
      const decrypted = await crypto.decrypt(encrypted, identity.privateKey);
      expect(decrypted).toEqual(data);

      // Sign/verify roundtrip
      const signed = await crypto.sign(data, identity.privateKey);
      const result = await crypto.verify(signed, identity.publicKey);
      expect(result.valid).toBe(true);
      expect(result.data).toEqual(data);
    });
  });

  describe('error handling', () => {
    it('should give clear error when decrypting with wrong key', async () => {
      const alice = await crypto.createIdentity();
      const bob = await crypto.createIdentity();

      const encrypted = await crypto.encrypt('secret', alice.publicKey);
      await expect(crypto.decrypt(encrypted, bob.privateKey)).rejects.toThrow();
    });

    it('should give clear error for tampered data', async () => {
      const identity = await crypto.createIdentity();
      const encrypted = await crypto.encrypt('hello', identity.publicKey);

      const tampered = {
        ...encrypted,
        ciphertext: new Uint8Array(encrypted.ciphertext.length).fill(0),
      };
      await expect(crypto.decrypt(tampered, identity.privateKey)).rejects.toThrow('Decryption failed');
    });
  });

  describe('key upgrade via facade', () => {
    it('should upgrade Ed25519 keys through the crypto facade', async () => {
      const ed25519Keys = ed25519.keygen();
      const upgraded = await crypto.upgradeKey({
        publicKey: ed25519Keys.publicKey,
        secretKey: ed25519Keys.secretKey,
      });

      expect(upgraded.identity.algorithm).toBe('hybrid-pqc-v1');
      expect(upgraded.identity.publicKey.classical.signing).toEqual(ed25519Keys.publicKey);

      // Verify the upgraded key can sign and verify
      const signed = await crypto.sign('upgraded', upgraded.identity.privateKey);
      const result = await crypto.verify(signed, upgraded.identity.publicKey);
      expect(result.valid).toBe(true);
    });
  });
});
