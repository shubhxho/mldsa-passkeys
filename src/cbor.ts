/**
 * Minimal CBOR (RFC 8949) for the parts of WebAuthn we touch: attestation objects,
 * COSE keys and extension maps.
 *
 * Supported: unsigned/negative integers (up to 2^53 - 1), byte strings, text strings,
 * arrays, maps, false/true/null. No floats, tags, or indefinite lengths; those never
 * appear in the structures we parse and rejecting them keeps the decoder small.
 *
 * The encoder always produces deterministic encoding (RFC 8949 §4.2.1): shortest-form
 * lengths and map keys sorted by their encoded bytes. COSE key thumbprints depend on it.
 */

import { concat, fromUtf8, utf8 } from './bytes.js';

export type CborValue =
  number | Uint8Array | string | boolean | null | CborValue[] | Map<CborValue, CborValue>;

export class CborError extends Error {
  override name = 'CborError';
}

function head(major: number, n: number): Uint8Array {
  if (!Number.isSafeInteger(n) || n < 0) throw new CborError(`cannot encode length/value ${n}`);
  const m = major << 5;
  if (n < 24) return Uint8Array.of(m | n);
  if (n < 0x100) return Uint8Array.of(m | 24, n);
  if (n < 0x10000) return Uint8Array.of(m | 25, n >> 8, n & 0xff);
  if (n < 0x100000000) {
    return Uint8Array.of(m | 26, (n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff);
  }
  const out = new Uint8Array(9);
  out[0] = m | 27;
  new DataView(out.buffer).setBigUint64(1, BigInt(n));
  return out;
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) if (a[i] !== b[i]) return a[i]! - b[i]!;
  return a.length - b.length;
}

export function encode(value: CborValue): Uint8Array {
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) throw new CborError('only safe integers are supported');
    return value >= 0 ? head(0, value) : head(1, -1 - value);
  }
  if (value instanceof Uint8Array) return concat(head(2, value.length), value);
  if (typeof value === 'string') {
    const b = utf8(value);
    return concat(head(3, b.length), b);
  }
  if (Array.isArray(value)) return concat(head(4, value.length), ...value.map(encode));
  if (value instanceof Map) {
    const entries = [...value.entries()].map(([k, v]) => [encode(k), encode(v)] as const);
    entries.sort((x, y) => compareBytes(x[0], y[0]));
    for (let i = 1; i < entries.length; i++) {
      if (compareBytes(entries[i - 1]![0], entries[i]![0]) === 0) {
        throw new CborError('duplicate map key');
      }
    }
    return concat(head(5, entries.length), ...entries.flat());
  }
  if (value === false) return Uint8Array.of(0xf4);
  if (value === true) return Uint8Array.of(0xf5);
  if (value === null) return Uint8Array.of(0xf6);
  throw new CborError(`unsupported value: ${String(value)}`);
}

const MAX_DEPTH = 16;

class Reader {
  pos = 0;
  constructor(readonly buf: Uint8Array) {}

  byte(): number {
    if (this.pos >= this.buf.length) throw new CborError('unexpected end of input');
    return this.buf[this.pos++]!;
  }

  take(n: number): Uint8Array {
    if (n > this.buf.length - this.pos) throw new CborError('unexpected end of input');
    const out = this.buf.subarray(this.pos, this.pos + n);
    this.pos += n;
    return out;
  }

  arg(info: number): number {
    if (info < 24) return info;
    let n: number;
    if (info === 24) {
      n = this.byte();
      if (n < 24) throw new CborError('non-canonical integer encoding');
      return n;
    }
    if (info === 25) {
      const b = this.take(2);
      n = (b[0]! << 8) | b[1]!;
      if (n < 0x100) throw new CborError('non-canonical integer encoding');
      return n;
    }
    if (info === 26) {
      const b = this.take(4);
      n = ((b[0]! << 24) >>> 0) + (b[1]! << 16) + (b[2]! << 8) + b[3]!;
      if (n < 0x10000) throw new CborError('non-canonical integer encoding');
      return n;
    }
    if (info === 27) {
      const b = this.take(8);
      const big = new DataView(b.buffer, b.byteOffset, 8).getBigUint64(0);
      if (big > BigInt(Number.MAX_SAFE_INTEGER)) throw new CborError('integer too large');
      n = Number(big);
      if (n < 0x100000000) throw new CborError('non-canonical integer encoding');
      return n;
    }
    throw new CborError(`unsupported additional info ${info}`);
  }

  value(depth: number): CborValue {
    if (depth > MAX_DEPTH) throw new CborError('nesting too deep');
    const ib = this.byte();
    const major = ib >> 5;
    const info = ib & 0x1f;
    switch (major) {
      case 0:
        return this.arg(info);
      case 1:
        return -1 - this.arg(info);
      case 2:
        return this.take(this.arg(info)).slice();
      case 3:
        try {
          return fromUtf8(this.take(this.arg(info)));
        } catch (e) {
          if (e instanceof CborError) throw e;
          throw new CborError('invalid UTF-8 in text string');
        }
      case 4: {
        const n = this.arg(info);
        const out: CborValue[] = [];
        for (let i = 0; i < n; i++) out.push(this.value(depth + 1));
        return out;
      }
      case 5: {
        const n = this.arg(info);
        const out = new Map<CborValue, CborValue>();
        for (let i = 0; i < n; i++) {
          const k = this.value(depth + 1);
          if (typeof k !== 'number' && typeof k !== 'string') {
            throw new CborError('only integer and text map keys are supported');
          }
          if (out.has(k)) throw new CborError('duplicate map key');
          out.set(k, this.value(depth + 1));
        }
        return out;
      }
      case 7:
        if (info === 20) return false;
        if (info === 21) return true;
        if (info === 22) return null;
        throw new CborError(`unsupported simple/float value ${info}`);
      default:
        throw new CborError(`unsupported major type ${major}`);
    }
  }
}

/** Decode one item and return it with the number of bytes consumed. */
export function decodeFirst(buf: Uint8Array): { value: CborValue; length: number } {
  const r = new Reader(buf);
  const value = r.value(0);
  return { value, length: r.pos };
}

/** Decode exactly one item; trailing bytes are an error. */
export function decode(buf: Uint8Array): CborValue {
  const { value, length } = decodeFirst(buf);
  if (length !== buf.length) throw new CborError('trailing bytes after CBOR item');
  return value;
}
