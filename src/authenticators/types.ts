// Authenticator and verifier shapes modelled on WebAuthn Level 2. The byte
// formats (clientDataJSON, authenticatorData, COSE key) follow the
// specification so that a real browser/passkey pair and a real server library
// can replace the test implementations without touching the ceremony layer.

import { HumanKeyError } from '../core/errors.js';

export type UserVerificationRequirement = 'required' | 'preferred' | 'discouraged';

/** COSE algorithm identifier for EdDSA (Ed25519). */
export const COSE_ALG_EDDSA = -8;
/** COSE algorithm identifier for ES256 (ECDSA over P-256 with SHA-256), the algorithm every passkey platform supports. */
export const COSE_ALG_ES256 = -7;
/** Algorithms offered at enrollment, in order of preference. */
export const SUPPORTED_COSE_ALGORITHMS: readonly number[] = [COSE_ALG_EDDSA, COSE_ALG_ES256];

export interface RegistrationRequest {
  rpId: string;
  origin: string;
  challenge: Uint8Array;
  userHandle: Uint8Array;
  userVerification: UserVerificationRequirement;
  pubKeyCredParams: number[];
}

/**
 * What the client returns from navigator.credentials.create(). A browser
 * supplies `attestationObject` (CBOR: fmt, attStmt, authData); the standard
 * verifier requires it. `authenticatorData` alone is the shape of the older
 * Ed25519 verifier and the test authenticator; when both are present they
 * must agree byte for byte.
 */
export interface RegistrationResponse {
  credentialId: string; // base64url
  clientDataJSON: Uint8Array;
  attestationObject?: Uint8Array;
  authenticatorData?: Uint8Array;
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
  /** Raw public key: 32 bytes for Ed25519, the 65-byte uncompressed point for P-256. */
  publicKey: Uint8Array;
  algorithm: number;
  /** Authenticator model identifier from attested credential data, lowercase hex (32 chars); all zeros for "none" attestation on most platforms. */
  aaguid: string;
  /** Attestation format that was verified: "none" or "packed" (self-attestation). */
  attestationFormat: 'none' | 'packed';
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
  | 'COUNTER_ANOMALY'
  | 'MALFORMED_CBOR'
  | 'MALFORMED_ATTESTATION'
  | 'UNSUPPORTED_ATTESTATION_FORMAT'
  | 'INVALID_ATTESTATION_SIGNATURE';

export class VerificationError extends HumanKeyError<VerificationErrorCode> {}

/**
 * Server side of a WebAuthn ceremony. StandardWebAuthnVerifier (ES256 and
 * EdDSA, "none" and packed self-attestation, node:crypto only) is the
 * production implementation; Ed25519WebAuthnVerifier is the older EdDSA-only
 * one. An adapter over an external WebAuthn library can also implement this
 * interface and be injected without changing ceremony.ts.
 */
export interface WebAuthnVerifier {
  verifyRegistration(input: VerifyRegistrationInput): Promise<VerifiedRegistration>;
  verifyAuthentication(input: VerifyAuthenticationInput): Promise<VerifiedAuthentication>;
}
