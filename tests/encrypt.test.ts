import { describe, it, expect } from 'vitest';
import { encrypt, decrypt } from '../src/encrypt.js';
import { createIdentity } from '../src/identity.js';
import { utf8ToBytes } from '../src/utils.js';

describe('encrypt / decrypt', () => {
  describe('hybrid mode (default)', () => {
    it('should encrypt and decrypt string data', async () => {
      const alice = await createIdentity();
      const plaintext = 'hello post-quantum world';

      const encrypted = await encrypt(plaintext, alice.publicKey);
      expect(encrypted.version).toBe(1);
      expect(encrypted.algorithm).toBe('hybrid-pqc-v1');
      expect(encrypted.classical).toBeInstanceOf(Uint8Array);
      expect(encrypted.classical!.length).toBe(32); // X25519 public key
      expect(encrypted.pqc).toBeInstanceOf(Uint8Array);
      expect(encrypted.nonce).toBeInstanceOf(Uint8Array);
      expect(encrypted.nonce.length).toBe(12);
      expect(encrypted.ciphertext).toBeInstanceOf(Uint8Array);

      const decrypted = await decrypt(encrypted, alice.privateKey);
      const result = new TextDecoder().decode(decrypted);
      expect(result).toBe(plaintext);
    });

    it('should encrypt and decrypt binary data', async () => {
      const alice = await createIdentity();
      const plaintext = new Uint8Array([1, 2, 3, 4, 5, 0, 255, 128]);

      const encrypted = await encrypt(plaintext, alice.publicKey);
      const decrypted = await decrypt(encrypted, alice.privateKey);
      expect(decrypted).toEqual(plaintext);
    });

    it('should encrypt and decrypt empty data', async () => {
      const alice = await createIdentity();
      const plaintext = new Uint8Array(0);

      const encrypted = await encrypt(plaintext, alice.publicKey);
      const decrypted = await decrypt(encrypted, alice.privateKey);
      expect(decrypted).toEqual(plaintext);
    });

    it('should encrypt and decrypt large data', async () => {
      const alice = await createIdentity();
      const plaintext = new Uint8Array(100_000);
      for (let i = 0; i < plaintext.length; i++) {
        plaintext[i] = i % 256;
      }

      const encrypted = await encrypt(plaintext, alice.publicKey);
      const decrypted = await decrypt(encrypted, alice.privateKey);
      expect(decrypted).toEqual(plaintext);
    });

    it('should produce different ciphertexts for same plaintext (non-deterministic)', async () => {
      const alice = await createIdentity();
      const plaintext = 'same data twice';

      const enc1 = await encrypt(plaintext, alice.publicKey);
      const enc2 = await encrypt(plaintext, alice.publicKey);

      // Different nonces and ephemeral keys
      expect(enc1.nonce).not.toEqual(enc2.nonce);
      expect(enc1.classical).not.toEqual(enc2.classical);
      expect(enc1.ciphertext).not.toEqual(enc2.ciphertext);

      // But both decrypt to the same plaintext
      const dec1 = await decrypt(enc1, alice.privateKey);
      const dec2 = await decrypt(enc2, alice.privateKey);
      expect(dec1).toEqual(dec2);
    });

    it('should fail to decrypt with wrong key', async () => {
      const alice = await createIdentity();
      const bob = await createIdentity();
      const plaintext = 'secret message';

      const encrypted = await encrypt(plaintext, alice.publicKey);
      await expect(decrypt(encrypted, bob.privateKey)).rejects.toThrow();
    });

    it('should fail to decrypt tampered ciphertext', async () => {
      const alice = await createIdentity();
      const encrypted = await encrypt('hello', alice.publicKey);

      // Tamper with ciphertext
      const tampered = { ...encrypted, ciphertext: new Uint8Array(encrypted.ciphertext.length) };
      tampered.ciphertext.set(encrypted.ciphertext);
      tampered.ciphertext[0] ^= 0xff;

      await expect(decrypt(tampered, alice.privateKey)).rejects.toThrow('Decryption failed');
    });

    it('should fail to decrypt tampered nonce', async () => {
      const alice = await createIdentity();
      const encrypted = await encrypt('hello', alice.publicKey);

      const tampered = { ...encrypted, nonce: new Uint8Array(encrypted.nonce.length) };
      tampered.nonce.set(encrypted.nonce);
      tampered.nonce[0] ^= 0xff;

      await expect(decrypt(tampered, alice.privateKey)).rejects.toThrow('Decryption failed');
    });
  });

  describe('PQC-only mode', () => {
    it('should encrypt and decrypt without classical component', async () => {
      const alice = await createIdentity();
      const plaintext = 'pqc-only message';

      const encrypted = await encrypt(plaintext, alice.publicKey, { hybrid: false });
      expect(encrypted.algorithm).toBe('ml-kem-768');
      expect(encrypted.classical).toBeUndefined();

      const decrypted = await decrypt(encrypted, alice.privateKey);
      expect(new TextDecoder().decode(decrypted)).toBe(plaintext);
    });
  });

  describe('cross-identity encryption', () => {
    it('should encrypt from alice to bob', async () => {
      const alice = await createIdentity();
      const bob = await createIdentity();
      const plaintext = 'message for bob';

      // Alice encrypts for Bob
      const encrypted = await encrypt(plaintext, bob.publicKey);

      // Bob decrypts
      const decrypted = await decrypt(encrypted, bob.privateKey);
      expect(new TextDecoder().decode(decrypted)).toBe(plaintext);

      // Alice cannot decrypt (she doesn't have Bob's private key)
      await expect(decrypt(encrypted, alice.privateKey)).rejects.toThrow();
    });
  });

  describe('payload validation', () => {
    it('should reject unsupported payload version', async () => {
      const alice = await createIdentity();
      const encrypted = await encrypt('hello', alice.publicKey);
      const bad = { ...encrypted, version: 2 as const };
      // @ts-expect-error testing invalid version
      await expect(decrypt(bad, alice.privateKey)).rejects.toThrow('Unsupported payload version');
    });

    it('should reject unsupported algorithm', async () => {
      const alice = await createIdentity();
      const encrypted = await encrypt('hello', alice.publicKey);
      const bad = { ...encrypted, algorithm: 'unknown' as const };
      // @ts-expect-error testing invalid algorithm
      await expect(decrypt(bad, alice.privateKey)).rejects.toThrow('Unsupported algorithm');
    });

    it('should reject hybrid payload with missing classical component', async () => {
      const alice = await createIdentity();
      const encrypted = await encrypt('hello', alice.publicKey);
      const bad = { ...encrypted, classical: undefined };
      await expect(decrypt(bad, alice.privateKey)).rejects.toThrow('missing classical component');
    });
  });
});
