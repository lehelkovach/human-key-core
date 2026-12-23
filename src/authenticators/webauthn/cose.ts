// COSE_Key (RFC 9052 §7, RFC 9053) handling for the two credential key types
// this package accepts, and signature verification for each over node:crypto:
//
//   ES256  kty 2 (EC2), alg -7, crv 1 (P-256), x, y        -> ECDSA/SHA-256, DER signature
//   EdDSA  kty 1 (OKP), alg -8, crv 6 (Ed25519), x          -> Ed25519, 64-byte signature
//
// The public key is kept in its raw form: 32 bytes for Ed25519, the 65-byte
// uncompressed SEC1 point (0x04 || x || y) for P-256.

import { createPublicKey, verify, type KeyObject } from 'node:crypto';
import { base64urlEncode } from '../../util/base64url.js';
import { concatBytes } from '../../util/bytes.js';
import { COSE_ALG_EDDSA, COSE_ALG_ES256, VerificationError } from '../types.js';
import { decodeCborPrefix, encodeCbor, expectBytes, expectInt, type CborMap, type CborValue } from './cbor.js';

const COSE_KTY = 1;
const COSE_ALG = 3;
const COSE_CRV = -1;
const COSE_X = -2;
const COSE_Y = -3;

const KTY_OKP = 1;
const KTY_EC2 = 2;
const CRV_P256 = 1;
const CRV_ED25519 = 6;

export type CoseAlgorithm = typeof COSE_ALG_ES256 | typeof COSE_ALG_EDDSA;

export interface CoseKey {
  algorithm: CoseAlgorithm;
  /** Raw public key: 32 bytes (Ed25519) or 65 bytes uncompressed point (P-256). */
  publicKey: Uint8Array;
}

export function isSupportedAlgorithm(alg: number): alg is CoseAlgorithm {
  return alg === COSE_ALG_ES256 || alg === COSE_ALG_EDDSA;
}

export function parseCoseKey(value: CborValue): CoseKey {
  try {
    return parseCoseKeyMap(value);
  } catch (error) {
    if (error instanceof VerificationError && error.code === 'MALFORMED_CBOR') throw new VerificationError('MALFORMED_AUTHENTICATOR_DATA', error.message);
    throw error;
  }
}

function parseCoseKeyMap(value: CborValue): CoseKey {
  if (!(value instanceof Map)) throw new VerificationError('MALFORMED_AUTHENTICATOR_DATA', 'COSE key must be a CBOR map');
  const kty = expectInt(value.get(COSE_KTY), 'COSE kty');
  const alg = expectInt(value.get(COSE_ALG), 'COSE alg');
  const unsupported = new VerificationError('UNSUPPORTED_ALGORITHM', 'only COSE ES256 (EC2/P-256, alg -7) and EdDSA (OKP/Ed25519, alg -8) keys are supported');
  if (!((kty === KTY_OKP && alg === COSE_ALG_EDDSA) || (kty === KTY_EC2 && alg === COSE_ALG_ES256))) throw unsupported;
  const crv = value.get(COSE_CRV);
  if (kty === KTY_OKP) {
    if (crv !== CRV_ED25519) throw unsupported;
    rejectExtraMembers(value, [COSE_KTY, COSE_ALG, COSE_CRV, COSE_X]);
    const x = expectBytes(value.get(COSE_X), 'COSE x');
    if (x.length !== 32) throw new VerificationError('MALFORMED_AUTHENTICATOR_DATA', 'Ed25519 public key must be 32 bytes');
    return { algorithm: COSE_ALG_EDDSA, publicKey: x };
  }
  {
    if (crv !== CRV_P256) throw unsupported;
    rejectExtraMembers(value, [COSE_KTY, COSE_ALG, COSE_CRV, COSE_X, COSE_Y]);
    const x = expectBytes(value.get(COSE_X), 'COSE x');
    const y = expectBytes(value.get(COSE_Y), 'COSE y');
    if (x.length !== 32 || y.length !== 32) throw new VerificationError('MALFORMED_AUTHENTICATOR_DATA', 'P-256 coordinates must be 32 bytes each');
    const publicKey = concatBytes(new Uint8Array([0x04]), x, y);
    // Reject points that are not on the curve: node refuses to import them.
    publicKeyObject({ algorithm: COSE_ALG_ES256, publicKey });
    return { algorithm: COSE_ALG_ES256, publicKey };
  }
}

function rejectExtraMembers(map: CborMap, allowed: number[]): void {
  for (const key of map.keys()) {
    // key_ops (4) and base IV (5) are optional members of any COSE key; anything else is unexpected here.
    if (typeof key !== 'number' || !allowed.includes(key)) {
      throw new VerificationError('MALFORMED_AUTHENTICATOR_DATA', 'unexpected COSE key member');
    }
  }
}

/** Parses a COSE key embedded in a longer byte string (attested credential data). */
export function parseCoseKeyPrefix(bytes: Uint8Array, offset: number): { key: CoseKey; end: number } {
  const { value, end } = decodeCborPrefix(bytes, offset);
  return { key: parseCoseKey(value), end };
}

export function encodeCoseKey(key: CoseKey): Uint8Array {
  const map: CborMap = new Map();
  if (key.algorithm === COSE_ALG_EDDSA) {
    if (key.publicKey.length !== 32) throw new Error('Ed25519 public key must be 32 bytes');
    map.set(COSE_KTY, KTY_OKP);
    map.set(COSE_ALG, COSE_ALG_EDDSA);
    map.set(COSE_CRV, CRV_ED25519);
    map.set(COSE_X, key.publicKey);
  } else {
    if (key.publicKey.length !== 65 || key.publicKey[0] !== 0x04) throw new Error('P-256 public key must be a 65-byte uncompressed point');
    map.set(COSE_KTY, KTY_EC2);
    map.set(COSE_ALG, COSE_ALG_ES256);
    map.set(COSE_CRV, CRV_P256);
    map.set(COSE_X, key.publicKey.slice(1, 33));
    map.set(COSE_Y, key.publicKey.slice(33, 65));
  }
  return encodeCbor(map);
}

/** Builds a node KeyObject for the raw key; throws UNSUPPORTED_ALGORITHM for anything else. */
export function publicKeyObject(key: { algorithm: number; publicKey: Uint8Array }): KeyObject {
  try {
    if (key.algorithm === COSE_ALG_EDDSA) {
      if (key.publicKey.length !== 32) throw new Error('bad length');
      return createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: base64urlEncode(key.publicKey) }, format: 'jwk' });
    }
    if (key.algorithm === COSE_ALG_ES256) {
      if (key.publicKey.length !== 65 || key.publicKey[0] !== 0x04) throw new Error('bad point');
      return createPublicKey({
        key: { kty: 'EC', crv: 'P-256', x: base64urlEncode(key.publicKey.slice(1, 33)), y: base64urlEncode(key.publicKey.slice(33, 65)) },
        format: 'jwk',
      });
    }
  } catch (error) {
    if (error instanceof VerificationError) throw error;
    throw new VerificationError('MALFORMED_AUTHENTICATOR_DATA', 'public key is not a valid key for its algorithm');
  }
  throw new VerificationError('UNSUPPORTED_ALGORITHM', 'unsupported COSE algorithm');
}

/**
 * Verifies a WebAuthn signature with the credential's key. ES256 signatures
 * arrive DER-encoded (WebAuthn §6.5.6); they are parsed strictly and verified
 * in IEEE P1363 form so that no DER laxity reaches the verifier. Returns false
 * for any signature that does not verify or is not well-formed.
 */
export function verifyWebAuthnSignature(key: { algorithm: number; publicKey: Uint8Array }, data: Uint8Array, signature: Uint8Array): boolean {
  const keyObject = publicKeyObject(key);
  try {
    if (key.algorithm === COSE_ALG_EDDSA) {
      if (signature.length !== 64) return false;
      return verify(null, data, keyObject, signature);
    }
    const p1363 = ecdsaDerToP1363(signature, 32);
    if (!p1363) return false;
    return verify('sha256', data, { key: keyObject, dsaEncoding: 'ieee-p1363' }, p1363);
  } catch {
    return false;
  }
}

/**
 * Strict DER ECDSA-Sig-Value (SEQUENCE { INTEGER r, INTEGER s }) to r || s with
 * fixed-width components. Returns null on any encoding fault: long-form
 * lengths beyond what P-256 needs, non-minimal integers, negative integers,
 * values wider than the field, trailing bytes.
 */
export function ecdsaDerToP1363(der: Uint8Array, width: number): Uint8Array | null {
  if (der.length < 8 || der[0] !== 0x30) return null;
  const seqLen = der[1]!;
  if (seqLen >= 0x80 || seqLen !== der.length - 2) return null;
  let offset = 2;
  const out = new Uint8Array(width * 2);
  for (let part = 0; part < 2; part++) {
    if (der[offset] !== 0x02) return null;
    const len = der[offset + 1]!;
    if (len === undefined || len === 0 || len >= 0x80) return null;
    const start = offset + 2;
    const end = start + len;
    if (end > der.length) return null;
    const first = der[start]!;
    if (first & 0x80) return null; // negative
    if (len > 1 && first === 0x00 && (der[start + 1]! & 0x80) === 0) return null; // non-minimal
    const significant = first === 0x00 ? len - 1 : len;
    if (significant > width) return null;
    out.set(der.slice(end - significant, end), part * width + (width - significant));
    offset = end;
  }
  return offset === der.length ? out : null;
}

/** r || s (fixed width) to strict DER, for the test authenticator and vectors. */
export function ecdsaP1363ToDer(p1363: Uint8Array): Uint8Array {
  if (p1363.length % 2 !== 0) throw new Error('P1363 signature must have even length');
  const width = p1363.length / 2;
  const integer = (bytes: Uint8Array): Uint8Array => {
    let i = 0;
    while (i < bytes.length - 1 && bytes[i] === 0) i++;
    let body: Uint8Array = bytes.slice(i);
    if (body[0]! & 0x80) body = concatBytes(new Uint8Array([0]), body);
    return concatBytes(new Uint8Array([0x02, body.length]), body);
  };
  const r = integer(p1363.slice(0, width));
  const s = integer(p1363.slice(width));
  return concatBytes(new Uint8Array([0x30, r.length + s.length]), r, s);
}
