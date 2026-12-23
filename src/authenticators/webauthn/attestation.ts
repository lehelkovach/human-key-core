// Attestation object (WebAuthn §6.5): CBOR map { fmt, attStmt, authData }.
//
// This package verifies two formats and nothing else:
//   "none"   — attStmt must be the empty map. This is what browsers return when
//              the relying party asks for attestation "none", as HumanKey does.
//   "packed" — self-attestation only (WebAuthn §8.2 step 4): attStmt has `alg`
//              and `sig`, no `x5c`, and the signature over
//              authData || SHA-256(clientDataJSON) verifies with the credential
//              key itself, under that key's algorithm.
// Any other format, and packed attestation with a certificate chain, is
// refused with UNSUPPORTED_ATTESTATION_FORMAT. HumanKey does not pretend to
// validate attestation chains or metadata; its evidence rests on the
// assertion, not on the authenticator's make.

import { concatBytes, sha256 } from '../../util/bytes.js';
import { VerificationError } from '../types.js';
import { decodeCbor, expectBytes, expectInt, expectMap, expectText, type CborMap } from './cbor.js';
import { verifyWebAuthnSignature, type CoseKey } from './cose.js';

export type AttestationFormat = 'none' | 'packed';

export interface AttestationObject {
  fmt: string;
  attStmt: CborMap;
  authData: Uint8Array;
}

export function parseAttestationObject(bytes: Uint8Array): AttestationObject {
  let decoded;
  try {
    decoded = decodeCbor(bytes);
  } catch (error) {
    if (error instanceof VerificationError) throw new VerificationError('MALFORMED_ATTESTATION', `attestationObject: ${error.message}`);
    throw error;
  }
  try {
    const map = expectMap(decoded, 'attestationObject');
    for (const key of map.keys()) {
      if (key !== 'fmt' && key !== 'attStmt' && key !== 'authData') throw new VerificationError('MALFORMED_ATTESTATION', 'unexpected attestationObject member');
    }
    const fmt = expectText(map.get('fmt'), 'fmt');
    const attStmt = expectMap(map.get('attStmt'), 'attStmt');
    const authData = expectBytes(map.get('authData'), 'authData');
    return { fmt, attStmt, authData };
  } catch (error) {
    if (error instanceof VerificationError && error.code === 'MALFORMED_CBOR') throw new VerificationError('MALFORMED_ATTESTATION', `attestationObject: ${error.message}`);
    throw error;
  }
}

/**
 * Checks the attestation statement against the attested credential key and
 * returns the format that was verified.
 */
export function verifyAttestationStatement(attestation: AttestationObject, clientDataJSON: Uint8Array, credentialKey: CoseKey): AttestationFormat {
  switch (attestation.fmt) {
    case 'none': {
      if (attestation.attStmt.size !== 0) throw new VerificationError('MALFORMED_ATTESTATION', '"none" attestation must carry an empty statement');
      return 'none';
    }
    case 'packed': {
      const stmt = attestation.attStmt;
      if (stmt.has('x5c') || stmt.has('ecdaaKeyId')) {
        throw new VerificationError('UNSUPPORTED_ATTESTATION_FORMAT', 'packed attestation with a certificate chain is not verified by this service');
      }
      for (const key of stmt.keys()) {
        if (key !== 'alg' && key !== 'sig') throw new VerificationError('MALFORMED_ATTESTATION', 'unexpected packed attStmt member');
      }
      let alg: number;
      let sig: Uint8Array;
      try {
        alg = expectInt(stmt.get('alg'), 'attStmt alg');
        sig = expectBytes(stmt.get('sig'), 'attStmt sig');
      } catch (error) {
        if (error instanceof VerificationError) throw new VerificationError('MALFORMED_ATTESTATION', error.message);
        throw error;
      }
      if (alg !== credentialKey.algorithm) {
        throw new VerificationError('INVALID_ATTESTATION_SIGNATURE', 'self-attestation algorithm does not match the credential key');
      }
      const signed = concatBytes(attestation.authData, sha256(clientDataJSON));
      if (!verifyWebAuthnSignature(credentialKey, signed, sig)) {
        throw new VerificationError('INVALID_ATTESTATION_SIGNATURE', 'self-attestation signature does not verify');
      }
      return 'packed';
    }
    default:
      throw new VerificationError('UNSUPPORTED_ATTESTATION_FORMAT', `attestation format "${attestation.fmt.slice(0, 32)}" is not supported`);
  }
}
