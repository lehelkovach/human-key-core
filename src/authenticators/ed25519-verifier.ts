// Server-side verification of WebAuthn registration and authentication
// responses for the Ed25519 subset, over node:crypto, working from
// authenticatorData alone (no attestation object).
//
// This is the original, deliberately small verifier. It remains for callers
// that only ever see EdDSA credentials without attestation objects (the test
// authenticator's native shape). Production deployments use
// StandardWebAuthnVerifier in ./webauthn/, which also handles ES256 and the
// attestation object a browser returns.

import { createPrivateKey, createPublicKey, verify, type KeyObject } from 'node:crypto';
import { base64urlDecode, base64urlEncode } from '../util/base64url.js';
import { bytesEqual, concatBytes, sha256, utf8Encode } from '../util/bytes.js';
import {
  COSE_ALG_EDDSA,
  VerificationError,
  type VerifiedAuthentication,
  type VerifiedRegistration,
  type VerifyAuthenticationInput,
  type VerifyRegistrationInput,
  type WebAuthnVerifier,
} from './types.js';
import { FLAG_BE, FLAG_BS, FLAG_UP, FLAG_UV, challengeFromBase64url, parseAuthenticatorData, parseClientData, signedData, type ClientDataType } from './webauthn-bytes.js';

// SubjectPublicKeyInfo prefix for an Ed25519 key (RFC 8410).
const SPKI_ED25519_PREFIX = new Uint8Array([0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00]);

// PKCS#8 PrivateKeyInfo prefix for an Ed25519 seed (RFC 8410).
const PKCS8_ED25519_PREFIX = new Uint8Array([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20]);

/** Builds an Ed25519 private KeyObject from a 32-byte seed. For fixtures and the test authenticator. */
export function ed25519PrivateKeyFromSeed(seed: Uint8Array): KeyObject {
  if (seed.length !== 32) throw new Error('Ed25519 seed must be 32 bytes');
  return createPrivateKey({ key: concatBytes(PKCS8_ED25519_PREFIX, seed), format: 'der', type: 'pkcs8' });
}

export function ed25519PublicKeyObject(rawPublicKey: Uint8Array): KeyObject {
  if (rawPublicKey.length !== 32) throw new VerificationError('UNSUPPORTED_ALGORITHM', 'Ed25519 public key must be 32 bytes');
  return createPublicKey({ key: concatBytes(SPKI_ED25519_PREFIX, rawPublicKey), format: 'der', type: 'spki' });
}

export function ed25519Verify(rawPublicKey: Uint8Array, data: Uint8Array, signature: Uint8Array): boolean {
  if (signature.length !== 64) return false;
  try {
    return verify(null, data, ed25519PublicKeyObject(rawPublicKey), signature);
  } catch {
    return false;
  }
}

export class Ed25519WebAuthnVerifier implements WebAuthnVerifier {
  async verifyRegistration(input: VerifyRegistrationInput): Promise<VerifiedRegistration> {
    const { response } = input;
    checkClientData(response.clientDataJSON, 'webauthn.create', input.expectedChallenge, input.expectedOrigins);
    if (!response.authenticatorData) throw new VerificationError('MALFORMED_AUTHENTICATOR_DATA', 'this verifier requires authenticatorData');
    const authData = parseAuthenticatorData(response.authenticatorData);
    checkRpIdHash(authData.rpIdHash, input.expectedRpId);
    const userVerified = checkFlags(authData.flags, input.requireUserVerification);
    if (!authData.attestedCredential) {
      throw new VerificationError('MALFORMED_AUTHENTICATOR_DATA', 'registration lacks attested credential data');
    }
    if (authData.attestedCredential.algorithm !== COSE_ALG_EDDSA) {
      throw new VerificationError('UNSUPPORTED_ALGORITHM', 'only EdDSA credentials are accepted');
    }
    const credentialId = base64urlEncode(authData.attestedCredential.credentialId);
    if (credentialId !== response.credentialId) {
      throw new VerificationError('CREDENTIAL_MISMATCH', 'credential id does not match attested credential');
    }
    return {
      credentialId,
      publicKey: authData.attestedCredential.publicKey,
      algorithm: COSE_ALG_EDDSA,
      aaguid: Array.from(authData.attestedCredential.aaguid, (b) => b.toString(16).padStart(2, '0')).join(''),
      attestationFormat: 'none',
      signCount: authData.signCount,
      userVerified,
      backupEligible: (authData.flags & FLAG_BE) !== 0,
      backupState: (authData.flags & FLAG_BS) !== 0,
    };
  }

  async verifyAuthentication(input: VerifyAuthenticationInput): Promise<VerifiedAuthentication> {
    const { response, credential } = input;
    if (response.credentialId !== credential.credentialId) {
      throw new VerificationError('CREDENTIAL_MISMATCH', 'assertion is for another credential');
    }
    if (credential.algorithm !== COSE_ALG_EDDSA) {
      throw new VerificationError('UNSUPPORTED_ALGORITHM', 'only EdDSA credentials are accepted');
    }
    checkClientData(response.clientDataJSON, 'webauthn.get', input.expectedChallenge, input.expectedOrigins);
    const authData = parseAuthenticatorData(response.authenticatorData);
    checkRpIdHash(authData.rpIdHash, input.expectedRpId);
    const userVerified = checkFlags(authData.flags, input.requireUserVerification);
    if (authData.attestedCredential) {
      throw new VerificationError('MALFORMED_AUTHENTICATOR_DATA', 'assertion must not carry attested credential data');
    }
    if (!ed25519Verify(credential.publicKey, signedData(response.authenticatorData, response.clientDataJSON), response.signature)) {
      throw new VerificationError('INVALID_SIGNATURE', 'assertion signature does not verify');
    }
    // WebAuthn §7.2 step 21: when either counter is nonzero the new value must
    // increase. Authenticators that never count (both zero) are accepted; the
    // relying policy may treat them differently.
    if ((credential.signCount !== 0 || authData.signCount !== 0) && authData.signCount <= credential.signCount) {
      throw new VerificationError('COUNTER_ANOMALY', 'signature counter did not increase');
    }
    return { newSignCount: authData.signCount, userVerified, backupState: (authData.flags & FLAG_BS) !== 0 };
  }
}

function checkClientData(clientDataJSON: Uint8Array, expectedType: ClientDataType, expectedChallenge: Uint8Array, expectedOrigins: readonly string[]): void {
  const clientData = parseClientData(clientDataJSON);
  if (clientData.type !== expectedType) throw new VerificationError('WRONG_CEREMONY_TYPE', 'clientData type does not match ceremony');
  const challenge = challengeFromBase64url(clientData.challenge);
  if (!challenge || !bytesEqual(challenge, expectedChallenge)) {
    throw new VerificationError('CHALLENGE_MISMATCH', 'challenge does not match');
  }
  if (!expectedOrigins.includes(clientData.origin)) throw new VerificationError('ORIGIN_NOT_ALLOWED', 'origin is not in the allowlist');
  if (clientData.crossOrigin) throw new VerificationError('ORIGIN_NOT_ALLOWED', 'cross-origin ceremonies are not accepted');
}

function checkRpIdHash(rpIdHash: Uint8Array, expectedRpId: string): void {
  if (!bytesEqual(rpIdHash, sha256(utf8Encode(expectedRpId)))) {
    throw new VerificationError('RP_ID_MISMATCH', 'RP ID hash does not match');
  }
}

function checkFlags(flags: number, requireUserVerification: boolean): boolean {
  if ((flags & FLAG_UP) === 0) throw new VerificationError('USER_NOT_PRESENT', 'user presence flag not set');
  const userVerified = (flags & FLAG_UV) !== 0;
  if (requireUserVerification && !userVerified) {
    throw new VerificationError('USER_VERIFICATION_REQUIRED', 'user verification flag not set');
  }
  return userVerified;
}

export { base64urlDecode as decodeCredentialId };
