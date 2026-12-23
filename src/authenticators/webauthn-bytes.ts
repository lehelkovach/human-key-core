// Byte-level helpers for the WebAuthn structures this package produces and
// parses: clientDataJSON, authenticatorData and the embedded COSE key.

import { base64urlDecode, base64urlEncode } from '../util/base64url.js';
import { concatBytes, readU32be, sha256, u32be, utf8Decode, utf8Encode } from '../util/bytes.js';
import { COSE_ALG_EDDSA, VerificationError } from './types.js';
import { decodeCborPrefix } from './webauthn/cbor.js';
import { encodeCoseKey, parseCoseKey, parseCoseKeyPrefix, type CoseKey } from './webauthn/cose.js';

export const FLAG_UP = 0x01;
export const FLAG_UV = 0x04;
export const FLAG_BE = 0x08;
export const FLAG_BS = 0x10;
export const FLAG_AT = 0x40;
export const FLAG_ED = 0x80;

export type ClientDataType = 'webauthn.create' | 'webauthn.get';

export interface ClientData {
  type: ClientDataType;
  challenge: string; // base64url
  origin: string;
  crossOrigin: boolean;
}

export function encodeClientData(data: ClientData): Uint8Array {
  return utf8Encode(JSON.stringify({ type: data.type, challenge: data.challenge, origin: data.origin, crossOrigin: data.crossOrigin }));
}

export function parseClientData(bytes: Uint8Array): ClientData {
  let parsed: unknown;
  try {
    parsed = JSON.parse(utf8Decode(bytes));
  } catch {
    throw new VerificationError('MALFORMED_CLIENT_DATA', 'clientDataJSON is not valid JSON');
  }
  if (typeof parsed !== 'object' || parsed === null) {
    throw new VerificationError('MALFORMED_CLIENT_DATA', 'clientDataJSON is not an object');
  }
  const record = parsed as Record<string, unknown>;
  const type = record['type'];
  const challenge = record['challenge'];
  const origin = record['origin'];
  if ((type !== 'webauthn.create' && type !== 'webauthn.get') || typeof challenge !== 'string' || typeof origin !== 'string') {
    throw new VerificationError('MALFORMED_CLIENT_DATA', 'clientDataJSON is missing required members');
  }
  const crossOrigin = record['crossOrigin'];
  if (crossOrigin !== undefined && typeof crossOrigin !== 'boolean') {
    throw new VerificationError('MALFORMED_CLIENT_DATA', 'clientDataJSON crossOrigin must be a boolean');
  }
  return { type, challenge, origin, crossOrigin: crossOrigin === true };
}

export interface AttestedCredentialData {
  aaguid: Uint8Array;
  credentialId: Uint8Array;
  publicKey: Uint8Array;
  algorithm: number;
}

export interface AuthenticatorDataFields {
  rpIdHash: Uint8Array;
  flags: number;
  signCount: number;
  attestedCredential: AttestedCredentialData | null;
}

export function encodeAuthenticatorData(input: {
  rpId: string;
  flags: number;
  signCount: number;
  attestedCredential?: { credentialId: Uint8Array; publicKey: Uint8Array; algorithm?: number; aaguid?: Uint8Array };
}): Uint8Array {
  const parts = [sha256(utf8Encode(input.rpId)), new Uint8Array([input.flags]), u32be(input.signCount)];
  if (input.attestedCredential) {
    const { credentialId, publicKey } = input.attestedCredential;
    const algorithm = input.attestedCredential.algorithm ?? COSE_ALG_EDDSA;
    const aaguid = input.attestedCredential.aaguid ?? new Uint8Array(16);
    if (aaguid.length !== 16) throw new Error('AAGUID must be 16 bytes');
    if (credentialId.length > 1023) throw new Error('credential id too long');
    const length = new Uint8Array([(credentialId.length >> 8) & 255, credentialId.length & 255]);
    parts.push(aaguid, length, credentialId, encodeCoseKey({ algorithm, publicKey } as CoseKey));
  }
  return concatBytes(...parts);
}

/**
 * WebAuthn §6.1 authenticator data: rpIdHash (32), flags (1), signCount (4),
 * attested credential data when AT is set (aaguid 16, L 2, credentialId L,
 * COSE key) and, when ED is set, an extensions map that this profile parses
 * for framing but never interprets. Anything left over is rejected.
 */
export function parseAuthenticatorData(bytes: Uint8Array): AuthenticatorDataFields {
  if (bytes.length < 37) throw new VerificationError('MALFORMED_AUTHENTICATOR_DATA', 'authenticatorData too short');
  const rpIdHash = bytes.slice(0, 32);
  const flags = bytes[32]!;
  const signCount = readU32be(bytes, 33);
  let attestedCredential: AttestedCredentialData | null = null;
  let offset = 37;
  if (flags & FLAG_AT) {
    if (bytes.length < offset + 18) throw new VerificationError('MALFORMED_AUTHENTICATOR_DATA', 'attested credential data too short');
    const aaguid = bytes.slice(offset, offset + 16);
    offset += 16;
    const idLength = (bytes[offset]! << 8) | bytes[offset + 1]!;
    offset += 2;
    if (idLength === 0 || idLength > 1023) throw new VerificationError('MALFORMED_AUTHENTICATOR_DATA', 'credential id length out of range');
    if (bytes.length < offset + idLength) throw new VerificationError('MALFORMED_AUTHENTICATOR_DATA', 'credential id truncated');
    const credentialId = bytes.slice(offset, offset + idLength);
    offset += idLength;
    const { key, end } = wrapCbor(() => parseCoseKeyPrefix(bytes, offset));
    offset = end;
    attestedCredential = { aaguid, credentialId, publicKey: key.publicKey, algorithm: key.algorithm };
  }
  if (flags & FLAG_ED) {
    const { value, end } = wrapCbor(() => decodeCborPrefix(bytes, offset));
    if (!(value instanceof Map)) throw new VerificationError('MALFORMED_AUTHENTICATOR_DATA', 'extensions must be a CBOR map');
    offset = end;
  }
  if (offset !== bytes.length) {
    throw new VerificationError('MALFORMED_AUTHENTICATOR_DATA', 'unexpected trailing bytes');
  }
  return { rpIdHash, flags, signCount, attestedCredential };
}

/** CBOR faults inside authenticator data are reported as malformed authenticator data. */
function wrapCbor<T>(fn: () => T): T {
  try {
    return fn();
  } catch (error) {
    if (error instanceof VerificationError && error.code === 'MALFORMED_CBOR') {
      throw new VerificationError('MALFORMED_AUTHENTICATOR_DATA', `attested credential data: ${error.message}`);
    }
    throw error;
  }
}

export function encodeCoseEd25519Key(publicKey: Uint8Array): Uint8Array {
  return encodeCoseKey({ algorithm: COSE_ALG_EDDSA, publicKey });
}

export function parseCoseEd25519Key(bytes: Uint8Array): { publicKey: Uint8Array; consumed: number } {
  const { value, end } = wrapCbor(() => decodeCborPrefix(bytes, 0));
  const key = parseCoseKey(value);
  if (key.algorithm !== COSE_ALG_EDDSA) throw new VerificationError('UNSUPPORTED_ALGORITHM', 'only COSE Ed25519 (alg -8) keys are supported here');
  return { publicKey: key.publicKey, consumed: end };
}

/** Data an authenticator signs: authenticatorData || SHA-256(clientDataJSON). */
export function signedData(authenticatorData: Uint8Array, clientDataJSON: Uint8Array): Uint8Array {
  return concatBytes(authenticatorData, sha256(clientDataJSON));
}

export function challengeToBase64url(challenge: Uint8Array): string {
  return base64urlEncode(challenge);
}

export function challengeFromBase64url(text: string): Uint8Array | null {
  try {
    return base64urlDecode(text);
  } catch {
    return null;
  }
}

/**
 * WebAuthn §5.1.3 step 7 simplified: the RP ID must equal the origin's host or
 * be a registrable domain suffix of it. Used by the test user agent to refuse
 * requests a browser would refuse. Servers additionally check an explicit
 * origin allowlist.
 */
export function rpIdMatchesOrigin(rpId: string, origin: string): boolean {
  let host: string;
  try {
    host = new URL(origin).hostname;
  } catch {
    return false;
  }
  if (!host || !rpId) return false;
  return host === rpId || host.endsWith('.' + rpId);
}
