// Minimal CBOR (RFC 8949) codec for the WebAuthn structures this package reads:
// the attestation object, its attestation statement and COSE keys.
//
// Decoding accepts exactly what those structures need: unsigned and negative
// integers that fit a safe JavaScript number, byte strings, text strings,
// definite-length arrays (so an attestation statement carrying `x5c` can be
// recognised and refused as unsupported rather than reported as corrupt), and
// definite-length maps with integer or text keys. Everything else (tags,
// floats, simple values, indefinite lengths, duplicate keys, 64-bit values,
// trailing bytes) is rejected with MALFORMED_CBOR. The encoder exists for the
// test authenticator and the test vectors; it writes CTAP2 canonical CBOR.

import { utf8Decode, utf8Encode } from '../../util/bytes.js';
import { VerificationError } from '../types.js';

export type CborKey = number | string;
export type CborValue = number | string | Uint8Array | CborValue[] | CborMap;
export type CborMap = Map<CborKey, CborValue>;

const MAJOR_UINT = 0;
const MAJOR_NEGINT = 1;
const MAJOR_BYTES = 2;
const MAJOR_TEXT = 3;
const MAJOR_ARRAY = 4;
const MAJOR_MAP = 5;

/** Nesting depth bound: WebAuthn structures are at most three levels deep. */
const MAX_DEPTH = 8;

function malformed(message: string): VerificationError {
  return new VerificationError('MALFORMED_CBOR', message);
}

/** Decodes one complete CBOR item; the whole input must be consumed. */
export function decodeCbor(bytes: Uint8Array): CborValue {
  const { value, end } = decodeCborPrefix(bytes, 0);
  if (end !== bytes.length) throw malformed('trailing bytes after CBOR item');
  return value;
}

/** Decodes one CBOR item starting at `offset` and reports where it ended. */
export function decodeCborPrefix(bytes: Uint8Array, offset: number): { value: CborValue; end: number } {
  const reader = new Reader(bytes, offset);
  const value = reader.item(0);
  return { value, end: reader.offset };
}

class Reader {
  offset: number;
  constructor(
    private readonly bytes: Uint8Array,
    offset: number,
  ) {
    this.offset = offset;
  }

  private byte(): number {
    const b = this.bytes[this.offset];
    if (b === undefined) throw malformed('unexpected end of CBOR input');
    this.offset += 1;
    return b;
  }

  private take(length: number): Uint8Array {
    if (this.offset + length > this.bytes.length) throw malformed('unexpected end of CBOR input');
    const out = this.bytes.slice(this.offset, this.offset + length);
    this.offset += length;
    return out;
  }

  /** Reads the argument of a head byte (additional information 0..27). */
  private argument(info: number): number {
    if (info < 24) return info;
    switch (info) {
      case 24:
        return this.byte();
      case 25:
        return (this.byte() << 8) | this.byte();
      case 26:
        return ((this.byte() << 24) >>> 0) + (this.byte() << 16) + (this.byte() << 8) + this.byte();
      case 27: {
        const high = ((this.byte() << 24) >>> 0) + (this.byte() << 16) + (this.byte() << 8) + this.byte();
        const low = ((this.byte() << 24) >>> 0) + (this.byte() << 16) + (this.byte() << 8) + this.byte();
        if (high > 0x1fffff) throw malformed('integer exceeds the safe range');
        return high * 0x100000000 + low;
      }
      default:
        // 28-30 are reserved; 31 is indefinite length, which CTAP2 forbids.
        throw malformed('unsupported CBOR additional information');
    }
  }

  item(depth: number): CborValue {
    if (depth > MAX_DEPTH) throw malformed('CBOR nesting too deep');
    const head = this.byte();
    const major = head >> 5;
    const info = head & 0x1f;
    switch (major) {
      case MAJOR_UINT:
        return this.argument(info);
      case MAJOR_NEGINT: {
        const n = this.argument(info);
        if (n > Number.MAX_SAFE_INTEGER - 1) throw malformed('integer exceeds the safe range');
        return -1 - n;
      }
      case MAJOR_BYTES:
        return this.take(this.argument(info));
      case MAJOR_TEXT: {
        try {
          return utf8Decode(this.take(this.argument(info)));
        } catch (error) {
          if (error instanceof VerificationError) throw error;
          throw malformed('text string is not valid UTF-8');
        }
      }
      case MAJOR_ARRAY: {
        const length = this.argument(info);
        if (length > 64) throw malformed('array too long');
        const out: CborValue[] = [];
        for (let i = 0; i < length; i++) out.push(this.item(depth + 1));
        return out;
      }
      case MAJOR_MAP: {
        const length = this.argument(info);
        if (length > 64) throw malformed('map too long');
        const out: CborMap = new Map();
        for (let i = 0; i < length; i++) {
          const key = this.item(depth + 1);
          if (typeof key !== 'number' && typeof key !== 'string') throw malformed('map keys must be integers or text');
          if (out.has(key)) throw malformed('duplicate map key');
          out.set(key, this.item(depth + 1));
        }
        return out;
      }
      default:
        // 6 = tags, 7 = floats and simple values (true/false/null/undefined).
        throw malformed('unsupported CBOR major type');
    }
  }
}

// ---- encoding (canonical, CTAP2 §6: shortest form, sorted map keys) ---------

export function encodeCbor(value: CborValue): Uint8Array {
  const parts: number[] = [];
  encodeInto(parts, value);
  return Uint8Array.from(parts);
}

function head(parts: number[], major: number, argument: number): void {
  const m = major << 5;
  if (argument < 24) parts.push(m | argument);
  else if (argument < 0x100) parts.push(m | 24, argument);
  else if (argument < 0x10000) parts.push(m | 25, argument >> 8, argument & 255);
  else if (argument < 0x100000000) parts.push(m | 26, (argument >>> 24) & 255, (argument >> 16) & 255, (argument >> 8) & 255, argument & 255);
  else {
    const high = Math.floor(argument / 0x100000000);
    const low = argument >>> 0;
    parts.push(m | 27, (high >>> 24) & 255, (high >> 16) & 255, (high >> 8) & 255, high & 255, (low >>> 24) & 255, (low >> 16) & 255, (low >> 8) & 255, low & 255);
  }
}

function encodeInto(parts: number[], value: CborValue): void {
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) throw new Error('CBOR encoder: only safe integers are supported');
    if (value >= 0) head(parts, MAJOR_UINT, value);
    else head(parts, MAJOR_NEGINT, -1 - value);
  } else if (typeof value === 'string') {
    const bytes = utf8Encode(value);
    head(parts, MAJOR_TEXT, bytes.length);
    for (const b of bytes) parts.push(b);
  } else if (value instanceof Uint8Array) {
    head(parts, MAJOR_BYTES, value.length);
    for (const b of value) parts.push(b);
  } else if (Array.isArray(value)) {
    head(parts, MAJOR_ARRAY, value.length);
    for (const item of value) encodeInto(parts, item);
  } else {
    const entries = [...value.entries()].map(([k, v]) => ({ key: encodeCbor(k), value: v }));
    entries.sort((a, b) => compareBytes(a.key, b.key));
    head(parts, MAJOR_MAP, entries.length);
    for (const e of entries) {
      for (const b of e.key) parts.push(b);
      encodeInto(parts, e.value);
    }
  }
}

/** Canonical key order: shorter encodings first, then bytewise. */
function compareBytes(a: Uint8Array, b: Uint8Array): number {
  if (a.length !== b.length) return a.length - b.length;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return a[i]! - b[i]!;
  }
  return 0;
}

// ---- typed accessors ---------------------------------------------------------

export function expectMap(value: CborValue | undefined, what: string): CborMap {
  if (!(value instanceof Map)) throw malformed(`${what} must be a CBOR map`);
  return value;
}

export function expectBytes(value: CborValue | undefined, what: string): Uint8Array {
  if (!(value instanceof Uint8Array)) throw malformed(`${what} must be a CBOR byte string`);
  return value;
}

export function expectText(value: CborValue | undefined, what: string): string {
  if (typeof value !== 'string') throw malformed(`${what} must be a CBOR text string`);
  return value;
}

export function expectInt(value: CborValue | undefined, what: string): number {
  if (typeof value !== 'number') throw malformed(`${what} must be a CBOR integer`);
  return value;
}
