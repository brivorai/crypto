import { describe, it, expect } from 'vitest';
import { hash, fingerprint } from '../src/hash.js';
import { randomBytes, utf8ToBytes } from '../src/utils.js';

describe('hash', () => {
  describe('hash()', () => {
    it('should hash with SHA-256 by default', () => {
      const result = hash('hello');
      expect(result).toBeInstanceOf(Uint8Array);
      expect(result.length).toBe(32); // SHA-256 output
    });

    it('should accept string input', () => {
      const a = hash('hello');
      const b = hash(utf8ToBytes('hello'));
      expect(a).toEqual(b);
    });

    it('should accept Uint8Array input', () => {
      const data = new Uint8Array([1, 2, 3, 4, 5]);
      const result = hash(data);
      expect(result).toBeInstanceOf(Uint8Array);
      expect(result.length).toBe(32);
    });

    it('should produce deterministic output', () => {
      const a = hash('test');
      const b = hash('test');
      expect(a).toEqual(b);
    });

    it('should produce different output for different input', () => {
      const a = hash('hello');
      const b = hash('world');
      expect(a).not.toEqual(b);
    });

    it('should support SHA-384', () => {
      const result = hash('hello', 'sha-384');
      expect(result.length).toBe(48);
    });

    it('should support SHA-512', () => {
      const result = hash('hello', 'sha-512');
      expect(result.length).toBe(64);
    });

    it('should support SHA3-256', () => {
      const result = hash('hello', 'sha3-256');
      expect(result.length).toBe(32);
    });

    it('should support SHA3-512', () => {
      const result = hash('hello', 'sha3-512');
      expect(result.length).toBe(64);
    });

    it('should produce different hashes for different algorithms', () => {
      const sha256 = hash('hello', 'sha-256');
      const sha3 = hash('hello', 'sha3-256');
      expect(sha256).not.toEqual(sha3);
    });

    it('should reject unsupported algorithm', () => {
      // @ts-expect-error testing invalid algorithm
      expect(() => hash('hello', 'md5')).toThrow('Unsupported hash algorithm');
    });

    it('should reject non-Uint8Array, non-string input', () => {
      // @ts-expect-error testing invalid input
      expect(() => hash(42)).toThrow();
    });

    it('should handle empty string', () => {
      const result = hash('');
      expect(result).toBeInstanceOf(Uint8Array);
      expect(result.length).toBe(32);
    });

    it('should handle empty Uint8Array', () => {
      const result = hash(new Uint8Array(0));
      expect(result).toBeInstanceOf(Uint8Array);
      expect(result.length).toBe(32);
    });
  });

  describe('fingerprint()', () => {
    it('should compute hex fingerprint from key bytes', () => {
      const key = randomBytes(32);
      const fp = fingerprint(key);

      expect(typeof fp).toBe('string');
      expect(fp.length).toBe(64); // SHA-256 hex = 64 chars
      expect(fp).toMatch(/^[0-9a-f]{64}$/);
    });

    it('should be deterministic', () => {
      const key = randomBytes(32);
      const a = fingerprint(key);
      const b = fingerprint(key);
      expect(a).toBe(b);
    });

    it('should produce different fingerprints for different keys', () => {
      const key1 = randomBytes(32);
      const key2 = randomBytes(32);
      expect(fingerprint(key1)).not.toBe(fingerprint(key2));
    });

    it('should accept multiple key components', () => {
      const key1 = randomBytes(32);
      const key2 = randomBytes(32);
      const combined = fingerprint(key1, key2);

      // Combined fingerprint should differ from individual fingerprints
      expect(combined).not.toBe(fingerprint(key1));
      expect(combined).not.toBe(fingerprint(key2));
    });

    it('should be order-dependent', () => {
      const key1 = randomBytes(32);
      const key2 = randomBytes(32);
      const ab = fingerprint(key1, key2);
      const ba = fingerprint(key2, key1);
      expect(ab).not.toBe(ba);
    });

    it('should use length-prefix framing (no ambiguity)', () => {
      // Fingerprint([a, b]) should differ from fingerprint([ab])
      const part1 = new Uint8Array([1, 2, 3]);
      const part2 = new Uint8Array([4, 5, 6]);
      const combined = new Uint8Array([1, 2, 3, 4, 5, 6]);

      const twoKeys = fingerprint(part1, part2);
      const oneKey = fingerprint(combined);
      expect(twoKeys).not.toBe(oneKey);
    });
  });
});
