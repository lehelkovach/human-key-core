// Byte-level helpers for the WebAuthn structures this package produces and
// parses: clientDataJSON, authenticatorData and a COSE_Key for Ed25519.

import { base64urlDecode, base64urlEncode } from '../util/base64url.js';
import { concatBytes, readU32be, sha256, u32be, utf8Decode, utf8Encode } from '../util/bytes.js';
import { COSE_ALG_EDDSA, VerificationError } from './types.js';

export const FLAG_UP = 0x01;
export const FLAG_UV = 0x04;
export const FLAG_BE = 0x08;
export const FLAG_BS = 0x10;
export const FLAG_AT = 0x40;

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
  return { type, challenge, origin, crossOrigin: record['crossOrigin'] === true };
}

export interface AuthenticatorDataFields {
  rpIdHash: Uint8Array;
  flags: number;
  signCount: number;
  attestedCredential: { aaguid: Uint8Array; credentialId: Uint8Array; publicKey: Uint8Array; algorithm: number } | null;
}

export function encodeAuthenticatorData(input: {
  rpId: string;
  flags: number;
  signCount: number;
  attestedCredential?: { credentialId: Uint8Array; publicKey: Uint8Array };
}): Uint8Array {
  const parts = [sha256(utf8Encode(input.rpId)), new Uint8Array([input.flags]), u32be(input.signCount)];
  if (input.attestedCredential) {
    const { credentialId, publicKey } = input.attestedCredential;
    const length = new Uint8Array([(credentialId.length >> 8) & 255, credentialId.length & 255]);
    parts.push(new Uint8Array(16), length, credentialId, encodeCoseEd25519Key(publicKey));
  }
  return concatBytes(...parts);
}

export function parseAuthenticatorData(bytes: Uint8Array): AuthenticatorDataFields {
  if (bytes.length < 37) throw new VerificationError('MALFORMED_AUTHENTICATOR_DATA', 'authenticatorData too short');
  const rpIdHash = bytes.slice(0, 32);
  const flags = bytes[32]!;
  const signCount = readU32be(bytes, 33);
  let attestedCredential: AuthenticatorDataFields['attestedCredential'] = null;
  let offset = 37;
  if (flags & FLAG_AT) {
    if (bytes.length < offset + 18) throw new VerificationError('MALFORMED_AUTHENTICATOR_DATA', 'attested credential data too short');
    const aaguid = bytes.slice(offset, offset + 16);
    offset += 16;
    const idLength = (bytes[offset]! << 8) | bytes[offset + 1]!;
    offset += 2;
    if (bytes.length < offset + idLength) throw new VerificationError('MALFORMED_AUTHENTICATOR_DATA', 'credential id truncated');
    const credentialId = bytes.slice(offset, offset + idLength);
    offset += idLength;
    const key = parseCoseEd25519Key(bytes.slice(offset));
    offset += key.consumed;
    attestedCredential = { aaguid, credentialId, publicKey: key.publicKey, algorithm: COSE_ALG_EDDSA };
  }
  if (offset !== bytes.length) {
    // Extensions (ED flag) are not produced or accepted in this profile.
    throw new VerificationError('MALFORMED_AUTHENTICATOR_DATA', 'unexpected trailing bytes');
  }
  return { rpIdHash, flags, signCount, attestedCredential };
}

// COSE_Key for Ed25519 (RFC 9053 §7.1): {1: 1 (OKP), 3: -8 (EdDSA), -1: 6 (Ed25519), -2: x}
// as canonical CBOR: a4 01 01 03 27 20 06 21 58 20 <32 bytes>.
const COSE_ED25519_PREFIX = new Uint8Array([0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20]);

export function encodeCoseEd25519Key(publicKey: Uint8Array): Uint8Array {
  if (publicKey.length !== 32) throw new Error('Ed25519 public key must be 32 bytes');
  return concatBytes(COSE_ED25519_PREFIX, publicKey);
}

export function parseCoseEd25519Key(bytes: Uint8Array): { publicKey: Uint8Array; consumed: number } {
  const total = COSE_ED25519_PREFIX.length + 32;
  if (bytes.length < total) throw new VerificationError('MALFORMED_AUTHENTICATOR_DATA', 'COSE key truncated');
  for (let i = 0; i < COSE_ED25519_PREFIX.length; i++) {
    if (bytes[i] !== COSE_ED25519_PREFIX[i]) {
      throw new VerificationError('UNSUPPORTED_ALGORITHM', 'only COSE Ed25519 (alg -8) keys are supported');
    }
  }
  return { publicKey: bytes.slice(COSE_ED25519_PREFIX.length, total), consumed: total };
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
