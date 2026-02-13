import { describe, it, expect } from 'vitest';
import {
  randomBytes,
  constantTimeEqual,
  toBase64,
  fromBase64,
  assertBytes,
  assertBytesLength,
  encodeBytes,
  uint32ToBytes,
} from '../src/utils.js';

describe('utils', () => {
  describe('randomBytes', () => {
    it('should return correct number of bytes', () => {
      const bytes = randomBytes(32);
      expect(bytes).toBeInstanceOf(Uint8Array);
      expect(bytes.length).toBe(32);
    });

    it('should return different bytes each time', () => {
      const a = randomBytes(32);
      const b = randomBytes(32);
      expect(a).not.toEqual(b);
    });

    it('should return empty array for length 0', () => {
      const bytes = randomBytes(0);
      expect(bytes.length).toBe(0);
    });

    it('should reject negative length', () => {
      expect(() => randomBytes(-1)).toThrow();
    });

    it('should reject non-integer length', () => {
      expect(() => randomBytes(3.5)).toThrow();
    });
  });

  describe('constantTimeEqual', () => {
    it('should return true for identical arrays', () => {
      const a = new Uint8Array([1, 2, 3, 4, 5]);
      const b = new Uint8Array([1, 2, 3, 4, 5]);
      expect(constantTimeEqual(a, b)).toBe(true);
    });

    it('should return false for different arrays', () => {
      const a = new Uint8Array([1, 2, 3, 4, 5]);
      const b = new Uint8Array([1, 2, 3, 4, 6]);
      expect(constantTimeEqual(a, b)).toBe(false);
    });

    it('should return false for different lengths', () => {
      const a = new Uint8Array([1, 2, 3]);
      const b = new Uint8Array([1, 2, 3, 4]);
      expect(constantTimeEqual(a, b)).toBe(false);
    });

    it('should return true for empty arrays', () => {
      expect(constantTimeEqual(new Uint8Array(0), new Uint8Array(0))).toBe(true);
    });

    it('should detect single bit differences', () => {
      const a = new Uint8Array([0b10101010]);
      const b = new Uint8Array([0b10101011]);
      expect(constantTimeEqual(a, b)).toBe(false);
    });
  });

  describe('toBase64 / fromBase64', () => {
    it('should roundtrip binary data', () => {
      const data = new Uint8Array([0, 1, 2, 255, 128, 64]);
      const encoded = toBase64(data);
      const decoded = fromBase64(encoded);
      expect(decoded).toEqual(data);
    });

    it('should roundtrip empty data', () => {
      const data = new Uint8Array(0);
      const encoded = toBase64(data);
      const decoded = fromBase64(encoded);
      expect(decoded).toEqual(data);
    });

    it('should roundtrip large data', () => {
      const data = randomBytes(10000);
      const encoded = toBase64(data);
      const decoded = fromBase64(encoded);
      expect(decoded).toEqual(data);
    });
  });

  describe('assertBytes', () => {
    it('should pass for Uint8Array', () => {
      expect(() => assertBytes(new Uint8Array(5), 'test')).not.toThrow();
    });

    it('should throw for non-Uint8Array', () => {
      expect(() => assertBytes('string', 'test')).toThrow('must be a Uint8Array');
      expect(() => assertBytes(42, 'test')).toThrow('must be a Uint8Array');
      expect(() => assertBytes(null, 'test')).toThrow('must be a Uint8Array');
      expect(() => assertBytes(undefined, 'test')).toThrow('must be a Uint8Array');
    });
  });

  describe('assertBytesLength', () => {
    it('should pass for correct length', () => {
      expect(() => assertBytesLength(new Uint8Array(32), 32, 'test')).not.toThrow();
    });

    it('should throw for wrong length', () => {
      expect(() => assertBytesLength(new Uint8Array(16), 32, 'test')).toThrow('must be 32 bytes');
    });

    it('should throw for non-Uint8Array', () => {
      expect(() => assertBytesLength('string', 32, 'test')).toThrow('must be a Uint8Array');
    });
  });

  describe('encodeBytes', () => {
    it('should encode as base64', () => {
      const data = new Uint8Array([72, 101, 108, 108, 111]);
      const result = encodeBytes(data, 'base64');
      expect(typeof result).toBe('string');
    });

    it('should encode as hex', () => {
      const data = new Uint8Array([0xca, 0xfe]);
      const result = encodeBytes(data, 'hex');
      expect(result).toBe('cafe');
    });

    it('should return raw bytes', () => {
      const data = new Uint8Array([1, 2, 3]);
      const result = encodeBytes(data, 'raw');
      expect(result).toEqual(data);
    });

    it('should reject unknown format', () => {
      const data = new Uint8Array([1, 2, 3]);
      // @ts-expect-error testing invalid format
      expect(() => encodeBytes(data, 'unknown')).toThrow('Unknown format');
    });
  });

  describe('uint32ToBytes', () => {
    it('should encode 0', () => {
      const result = uint32ToBytes(0);
      expect(result).toEqual(new Uint8Array([0, 0, 0, 0]));
    });

    it('should encode 1', () => {
      const result = uint32ToBytes(1);
      expect(result).toEqual(new Uint8Array([0, 0, 0, 1]));
    });

    it('should encode 256', () => {
      const result = uint32ToBytes(256);
      expect(result).toEqual(new Uint8Array([0, 0, 1, 0]));
    });

    it('should encode max uint32', () => {
      const result = uint32ToBytes(0xFFFFFFFF);
      expect(result).toEqual(new Uint8Array([255, 255, 255, 255]));
    });
  });
});
