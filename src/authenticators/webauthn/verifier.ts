// The production WebAuthn verifier, over node:crypto only.
//
// Registration (WebAuthn §7.1): clientDataJSON type/challenge/origin/crossOrigin,
// attestationObject -> fmt/attStmt/authData, rpIdHash, UP and UV flags,
// attested credential data (AAGUID, credential id, COSE key for ES256 or
// EdDSA), credential id agreement, attestation "none" or packed
// self-attestation.
// Authentication (WebAuthn §7.2): the same client data checks for
// "webauthn.get", rpIdHash, flags, no attested credential data, signature over
// authenticatorData || SHA-256(clientDataJSON) with the stored key (ES256 DER
// handled strictly), and a signature counter that must increase whenever the
// authenticator counts.

import { base64urlEncode } from '../../util/base64url.js';
import { bytesEqual, sha256, utf8Encode } from '../../util/bytes.js';
import {
  SUPPORTED_COSE_ALGORITHMS,
  VerificationError,
  type VerifiedAuthentication,
  type VerifiedRegistration,
  type VerifyAuthenticationInput,
  type VerifyRegistrationInput,
  type WebAuthnVerifier,
} from '../types.js';
import { FLAG_BE, FLAG_BS, FLAG_UP, FLAG_UV, challengeFromBase64url, parseAuthenticatorData, parseClientData, signedData, type ClientDataType } from '../webauthn-bytes.js';
import { parseAttestationObject, verifyAttestationStatement } from './attestation.js';
import { isSupportedAlgorithm, verifyWebAuthnSignature, type CoseKey } from './cose.js';

export interface StandardWebAuthnVerifierOptions {
  /** COSE algorithms accepted at registration. Default: EdDSA and ES256. */
  allowedAlgorithms?: readonly number[];
}

export class StandardWebAuthnVerifier implements WebAuthnVerifier {
  private readonly allowedAlgorithms: readonly number[];

  constructor(options: StandardWebAuthnVerifierOptions = {}) {
    this.allowedAlgorithms = options.allowedAlgorithms ?? SUPPORTED_COSE_ALGORITHMS;
    for (const alg of this.allowedAlgorithms) {
      if (!isSupportedAlgorithm(alg)) throw new Error(`StandardWebAuthnVerifier cannot verify COSE algorithm ${alg}`);
    }
  }

  async verifyRegistration(input: VerifyRegistrationInput): Promise<VerifiedRegistration> {
    const { response } = input;
    checkClientData(response.clientDataJSON, 'webauthn.create', input.expectedChallenge, input.expectedOrigins);
    if (!response.attestationObject) throw new VerificationError('MALFORMED_ATTESTATION', 'registration response lacks an attestationObject');
    const attestation = parseAttestationObject(response.attestationObject);
    if (response.authenticatorData && !bytesEqual(response.authenticatorData, attestation.authData)) {
      throw new VerificationError('MALFORMED_ATTESTATION', 'authenticatorData does not match the attestation object');
    }
    const authData = parseAuthenticatorData(attestation.authData);
    checkRpIdHash(authData.rpIdHash, input.expectedRpId);
    const userVerified = checkFlags(authData.flags, input.requireUserVerification);
    const attested = authData.attestedCredential;
    if (!attested) throw new VerificationError('MALFORMED_AUTHENTICATOR_DATA', 'registration lacks attested credential data');
    if (!isSupportedAlgorithm(attested.algorithm) || !this.allowedAlgorithms.includes(attested.algorithm)) {
      throw new VerificationError('UNSUPPORTED_ALGORITHM', 'credential algorithm is not accepted');
    }
    const credentialId = base64urlEncode(attested.credentialId);
    if (credentialId !== response.credentialId) {
      throw new VerificationError('CREDENTIAL_MISMATCH', 'credential id does not match attested credential');
    }
    const key: CoseKey = { algorithm: attested.algorithm, publicKey: attested.publicKey };
    const attestationFormat = verifyAttestationStatement(attestation, response.clientDataJSON, key);
    return {
      credentialId,
      publicKey: attested.publicKey,
      algorithm: attested.algorithm,
      aaguid: hex(attested.aaguid),
      attestationFormat,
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
    if (!isSupportedAlgorithm(credential.algorithm)) {
      throw new VerificationError('UNSUPPORTED_ALGORITHM', 'stored credential uses an algorithm this verifier cannot check');
    }
    checkClientData(response.clientDataJSON, 'webauthn.get', input.expectedChallenge, input.expectedOrigins);
    const authData = parseAuthenticatorData(response.authenticatorData);
    checkRpIdHash(authData.rpIdHash, input.expectedRpId);
    const userVerified = checkFlags(authData.flags, input.requireUserVerification);
    if (authData.attestedCredential) {
      throw new VerificationError('MALFORMED_AUTHENTICATOR_DATA', 'assertion must not carry attested credential data');
    }
    if (!verifyWebAuthnSignature(credential, signedData(response.authenticatorData, response.clientDataJSON), response.signature)) {
      throw new VerificationError('INVALID_SIGNATURE', 'assertion signature does not verify');
    }
    // WebAuthn §7.2 step 21: when either counter is nonzero the new value must
    // be greater than the stored one. A smaller or equal value means a replayed
    // assertion or a cloned authenticator. Authenticators that never count
    // (both zero) are accepted; the relying policy may treat them differently.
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

function hex(bytes: Uint8Array): string {
  let out = '';
  for (const b of bytes) out += b.toString(16).padStart(2, '0');
  return out;
}
