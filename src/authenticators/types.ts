// Authenticator and verifier shapes modelled on WebAuthn Level 2. The byte
// formats (clientDataJSON, authenticatorData, COSE key) follow the
// specification so that a real browser/passkey pair and a real server library
// can replace the test implementations without touching the ceremony layer.

import { HumanKeyError } from '../core/errors.js';

export type UserVerificationRequirement = 'required' | 'preferred' | 'discouraged';

/** COSE algorithm identifier for EdDSA (Ed25519). The only algorithm this package verifies. */
export const COSE_ALG_EDDSA = -8;

export interface RegistrationRequest {
  rpId: string;
  origin: string;
  challenge: Uint8Array;
  userHandle: Uint8Array;
  userVerification: UserVerificationRequirement;
  pubKeyCredParams: number[];
}

/** What the client returns from navigator.credentials.create(), minus attestation (we use "none"). */
export interface RegistrationResponse {
  credentialId: string; // base64url
  clientDataJSON: Uint8Array;
  authenticatorData: Uint8Array;
  transports?: string[];
}

export interface AssertionRequest {
  rpId: string;
  origin: string;
  challenge: Uint8Array;
  allowCredentialIds?: string[]; // base64url
  userVerification: UserVerificationRequirement;
}

/** What the client returns from navigator.credentials.get(). */
export interface AssertionResponse {
  credentialId: string; // base64url
  clientDataJSON: Uint8Array;
  authenticatorData: Uint8Array;
  signature: Uint8Array;
  userHandle: Uint8Array | null;
}

/**
 * Client side of a WebAuthn ceremony: a user agent plus an authenticator. In
 * production this is the browser; in tests it is TestAuthenticator.
 */
export interface Authenticator {
  register(request: RegistrationRequest): Promise<RegistrationResponse>;
  assert(request: AssertionRequest): Promise<AssertionResponse>;
}

export type AuthenticatorErrorCode =
  | 'ORIGIN_RP_ID_MISMATCH'
  | 'NO_CREDENTIAL'
  | 'UNSUPPORTED_ALGORITHM'
  | 'NOTHING_TO_REPLAY';

export class AuthenticatorError extends HumanKeyError<AuthenticatorErrorCode> {}

export interface VerifyRegistrationInput {
  response: RegistrationResponse;
  expectedChallenge: Uint8Array;
  expectedOrigins: readonly string[];
  expectedRpId: string;
  requireUserVerification: boolean;
}

export interface VerifiedRegistration {
  credentialId: string; // base64url
  publicKey: Uint8Array; // raw Ed25519 public key
  algorithm: number;
  signCount: number;
  userVerified: boolean;
  backupEligible: boolean;
  backupState: boolean;
}

export interface VerifyAuthenticationInput {
  response: AssertionResponse;
  expectedChallenge: Uint8Array;
  expectedOrigins: readonly string[];
  expectedRpId: string;
  requireUserVerification: boolean;
  credential: {
    credentialId: string;
    publicKey: Uint8Array;
    algorithm: number;
    signCount: number;
  };
}

export interface VerifiedAuthentication {
  newSignCount: number;
  userVerified: boolean;
  backupState: boolean;
}

export type VerificationErrorCode =
  | 'MALFORMED_CLIENT_DATA'
  | 'WRONG_CEREMONY_TYPE'
  | 'CHALLENGE_MISMATCH'
  | 'ORIGIN_NOT_ALLOWED'
  | 'RP_ID_MISMATCH'
  | 'MALFORMED_AUTHENTICATOR_DATA'
  | 'USER_NOT_PRESENT'
  | 'USER_VERIFICATION_REQUIRED'
  | 'UNSUPPORTED_ALGORITHM'
  | 'CREDENTIAL_MISMATCH'
  | 'INVALID_SIGNATURE'
  | 'COUNTER_ANOMALY';

export class VerificationError extends HumanKeyError<VerificationErrorCode> {}

/**
 * Server side of a WebAuthn ceremony. This is the seam for a maintained
 * WebAuthn library: an adapter that wraps, for example, SimpleWebAuthn's
 * verifyRegistrationResponse/verifyAuthenticationResponse and maps its output
 * onto VerifiedRegistration/VerifiedAuthentication can be injected into
 * HumanKey in place of Ed25519WebAuthnVerifier without changing ceremony.ts.
 */
export interface WebAuthnVerifier {
  verifyRegistration(input: VerifyRegistrationInput): Promise<VerifiedRegistration>;
  verifyAuthentication(input: VerifyAuthenticationInput): Promise<VerifiedAuthentication>;
}
