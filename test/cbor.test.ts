import { describe, expect, it } from 'vitest';
import { CborError, decode, decodeFirst, encode, type CborValue } from '../src/cbor.js';

const hex = (s: string) => Uint8Array.from(s.match(/../g)!.map((b) => parseInt(b, 16)));
const toHex = (b: Uint8Array) => Buffer.from(b).toString('hex');

describe('cbor', () => {
  // A few rows from RFC 8949 Appendix A.
  const table: [CborValue, string][] = [
    [0, '00'],
    [23, '17'],
    [24, '1818'],
    [1000, '1903e8'],
    [1000000, '1a000f4240'],
    [-1, '20'],
    [-1000, '3903e7'],
    ['IETF', '6449455446'],
    [new Uint8Array([1, 2, 3, 4]), '4401020304'],
    [[1, [2, 3], [4, 5]], '8301820203820405'],
    [false, 'f4'],
    [true, 'f5'],
    [null, 'f6'],
  ];
  for (const [value, h] of table) {
    it(`round-trips ${h}`, () => {
      expect(toHex(encode(value))).toBe(h);
      expect(decode(hex(h))).toEqual(value);
    });
  }

  it('sorts map keys by encoded bytes (deterministic encoding)', () => {
    const m = new Map<CborValue, CborValue>([
      [-1, 1],
      [3, 2],
      [1, 3],
      ['a', 4],
    ]);
    // 0x01 < 0x03 < 0x20 < 0x61
    expect(toHex(encode(m))).toBe('a40103030220016161' + '04');
  });

  it('rejects malformed or unsupported input', () => {
    expect(() => decode(hex('1817'))).toThrow(CborError); // non-canonical
    expect(() => decode(hex('5f'))).toThrow(CborError); // indefinite length
    expect(() => decode(hex('f93c00'))).toThrow(CborError); // float
    expect(() => decode(hex('c100'))).toThrow(CborError); // tag
    expect(() => decode(hex('a2010101'))).toThrow(CborError); // truncated
    expect(() => decode(hex('a201010102'))).toThrow(CborError); // duplicate key
    expect(() => decode(hex('0000'))).toThrow(CborError); // trailing bytes
    expect(() => decode(hex('62c328'))).toThrow(CborError); // bad utf-8
    expect(() => decode(hex('5a7fffffff'))).toThrow(CborError); // length past end
    expect(() => decode(hex('81'.repeat(40) + '00'))).toThrow(CborError); // too deep
  });

  it('decodeFirst reports consumed length', () => {
    expect(decodeFirst(hex('1903e8ff'))).toEqual({ value: 1000, length: 3 });
  });
});
