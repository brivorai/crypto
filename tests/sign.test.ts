import { describe, it, expect } from 'vitest';
import { ed25519 } from '@noble/curves/ed25519.js';
import { sign, verify } from '../src/sign.js';
import { createIdentity } from '../src/identity.js';
import { utf8ToBytes } from '../src/utils.js';
import type { SignedPayload } from '../src/types.js';

describe('sign / verify', () => {
  describe('hybrid mode (default)', () => {
    it('should sign and verify string data', async () => {
      const identity = await createIdentity();
      const data = 'hello post-quantum world';

      const signed = await sign(data, identity.privateKey);
      expect(signed.version).toBe(1);
      expect(signed.algorithm).toBe('hybrid-pqc-v1');
      expect(signed.data).toEqual(utf8ToBytes(data));
      expect(signed.classical).toBeInstanceOf(Uint8Array);
      expect(signed.classical!.length).toBe(64); // Ed25519 signature
      expect(signed.pqc).toBeInstanceOf(Uint8Array);
      expect(signed.publicKey).toBeInstanceOf(Uint8Array);

      const result = await verify(signed, identity.publicKey);
      expect(result.valid).toBe(true);
      expect(result.data).toEqual(utf8ToBytes(data));
    });

    it('should sign and verify binary data', async () => {
      const identity = await createIdentity();
      const data = new Uint8Array([1, 2, 3, 4, 5, 0, 255, 128]);

      const signed = await sign(data, identity.privateKey);
      const result = await verify(signed, identity.publicKey);
      expect(result.valid).toBe(true);
      expect(result.data).toEqual(data);
    });

    it('should sign and verify empty data', async () => {
      const identity = await createIdentity();
      const data = new Uint8Array(0);

      const signed = await sign(data, identity.privateKey);
      const result = await verify(signed, identity.publicKey);
      expect(result.valid).toBe(true);
    });

    it('should produce deterministic signatures for same data and key', async () => {
      const identity = await createIdentity();
      const data = 'deterministic test';

      const sig1 = await sign(data, identity.privateKey);
      const sig2 = await sign(data, identity.privateKey);

      // Ed25519 signatures are deterministic
      expect(sig1.classical).toEqual(sig2.classical);
    });

    it('should verify without providing public key (uses embedded)', async () => {
      const identity = await createIdentity();
      const signed = await sign('hello', identity.privateKey);

      // Verify without passing the public key
      const result = await verify(signed);
      expect(result.valid).toBe(true);
    });

    it('should fail verification with wrong public key', async () => {
      const alice = await createIdentity();
      const bob = await createIdentity();
      const data = 'alice signed this';

      const signed = await sign(data, alice.privateKey);
      const result = await verify(signed, bob.publicKey);
      expect(result.valid).toBe(false);
    });

    it('should fail verification with tampered data', async () => {
      const identity = await createIdentity();
      const signed = await sign('original', identity.privateKey);

      // Tamper with data
      const tampered = { ...signed, data: utf8ToBytes('tampered') };
      const result = await verify(tampered, identity.publicKey);
      expect(result.valid).toBe(false);
    });

    it('should fail verification with tampered classical signature', async () => {
      const identity = await createIdentity();
      const signed = await sign('hello', identity.privateKey);

      const tamperedSig = new Uint8Array(signed.classical!.length);
      tamperedSig.set(signed.classical!);
      tamperedSig[0] ^= 0xff;

      const tampered = { ...signed, classical: tamperedSig };
      const result = await verify(tampered, identity.publicKey);
      expect(result.valid).toBe(false);
    });

    it('should fail verification with tampered PQC signature', async () => {
      const identity = await createIdentity();
      const signed = await sign('hello', identity.privateKey);

      const tamperedSig = new Uint8Array(signed.pqc.length);
      tamperedSig.set(signed.pqc);
      tamperedSig[0] ^= 0xff;

      const tampered = { ...signed, pqc: tamperedSig };
      const result = await verify(tampered, identity.publicKey);
      expect(result.valid).toBe(false);
    });
  });

  describe('PQC-only mode', () => {
    it('should sign and verify without classical component', async () => {
      const identity = await createIdentity();
      const data = 'pqc-only message';

      const signed = await sign(data, identity.privateKey, { hybrid: false });
      expect(signed.algorithm).toBe('ml-dsa-65');
      expect(signed.classical).toBeUndefined();

      const result = await verify(signed, identity.publicKey);
      expect(result.valid).toBe(true);
      expect(new TextDecoder().decode(result.data)).toBe(data);
    });

    it('should verify PQC-only signature without public key', async () => {
      const identity = await createIdentity();
      const signed = await sign('hello', identity.privateKey, { hybrid: false });

      const result = await verify(signed);
      expect(result.valid).toBe(true);
    });
  });

  describe('payload validation', () => {
    it('should return invalid for unsupported version', async () => {
      const identity = await createIdentity();
      const signed = await sign('hello', identity.privateKey);
      const bad = { ...signed, version: 2 as const };
      // @ts-expect-error testing invalid version
      const result = await verify(bad, identity.publicKey);
      expect(result.valid).toBe(false);
    });

    it('should return invalid for missing classical in hybrid payload', async () => {
      const identity = await createIdentity();
      const signed = await sign('hello', identity.privateKey);
      const bad = { ...signed, classical: undefined };
      const result = await verify(bad, identity.publicKey);
      expect(result.valid).toBe(false);
    });
  });

  describe('ed25519-only mode', () => {
    it('should verify a classical-only Ed25519 signed payload', async () => {
      const keys = ed25519.keygen();
      const data = utf8ToBytes('classical only');
      const sig = ed25519.sign(data, keys.secretKey);

      // Construct an ed25519-only payload manually
      const payload: SignedPayload = {
        version: 1,
        algorithm: 'ed25519',
        data,
        classical: sig,
        pqc: new Uint8Array(0),
        publicKey: keys.publicKey,
      };

      const identity = await createIdentity();
      // Override the classical signing key to match
      const mockPub = {
        ...identity.publicKey,
        classical: { ...identity.publicKey.classical, signing: keys.publicKey },
      };

      const result = await verify(payload, mockPub);
      expect(result.valid).toBe(true);
    });

    it('should return invalid for ed25519 payload with missing classical signature', async () => {
      const payload: SignedPayload = {
        version: 1,
        algorithm: 'ed25519',
        data: utf8ToBytes('test'),
        classical: undefined,
        pqc: new Uint8Array(0),
        publicKey: new Uint8Array(32),
      };

      const result = await verify(payload);
      expect(result.valid).toBe(false);
    });

    it('should verify ed25519 payload using embedded public key', async () => {
      const keys = ed25519.keygen();
      const data = utf8ToBytes('embedded key');
      const sig = ed25519.sign(data, keys.secretKey);

      const payload: SignedPayload = {
        version: 1,
        algorithm: 'ed25519',
        data,
        classical: sig,
        pqc: new Uint8Array(0),
        publicKey: keys.publicKey,
      };

      // Verify without providing public key — uses embedded
      const result = await verify(payload);
      expect(result.valid).toBe(true);
    });
  });

  describe('unknown algorithm', () => {
    it('should return invalid for unknown algorithm', async () => {
      const payload: SignedPayload = {
        version: 1,
        algorithm: 'unknown-algo' as 'ed25519',
        data: utf8ToBytes('test'),
        pqc: new Uint8Array(0),
        publicKey: new Uint8Array(32),
      };

      const result = await verify(payload);
      expect(result.valid).toBe(false);
    });
  });

  describe('cross-identity signing', () => {
    it('should verify signature from alice using alice public key', async () => {
      const alice = await createIdentity();
      const bob = await createIdentity();

      const signed = await sign('from alice', alice.privateKey);

      // Verify with alice's key: should pass
      const validResult = await verify(signed, alice.publicKey);
      expect(validResult.valid).toBe(true);

      // Verify with bob's key: should fail
      const invalidResult = await verify(signed, bob.publicKey);
      expect(invalidResult.valid).toBe(false);
    });
  });
});
