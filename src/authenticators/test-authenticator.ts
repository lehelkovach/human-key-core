// TEST ONLY. A deterministic software authenticator plus a minimal user agent.
//
// It exists so the ceremony, receipt and recovery code can be exercised end to
// end without a browser. It holds private keys in process memory, derives them
// from a seed, and can be told to misbehave (skip user verification, replay an
// assertion, present a stale counter). None of that is acceptable in
// production, which is why this module is exported from its own entry point
// and never constructed by default anywhere in src/core.
//
// It produces what a browser produces: clientDataJSON, an attestation object
// ("none" by default, packed self-attestation on request) and, for assertions,
// authenticatorData plus a signature in the algorithm's wire form (raw
// Ed25519 or DER ECDSA).

import { createECDH, createHmac, createPrivateKey, sign, type KeyObject } from 'node:crypto';
import { ed25519PrivateKeyFromSeed } from './ed25519-verifier.js';
import { base64urlDecode, base64urlEncode } from '../util/base64url.js';
import { copyBytes, utf8Encode } from '../util/bytes.js';
import {
  AuthenticatorError,
  COSE_ALG_EDDSA,
  COSE_ALG_ES256,
  type AssertionRequest,
  type AssertionResponse,
  type Authenticator,
  type RegistrationRequest,
  type RegistrationResponse,
} from './types.js';
import { encodeCbor, type CborMap } from './webauthn/cbor.js';
import { ecdsaP1363ToDer, type CoseAlgorithm } from './webauthn/cose.js';
import { FLAG_AT, FLAG_BE, FLAG_BS, FLAG_UP, FLAG_UV, encodeAuthenticatorData, encodeClientData, rpIdMatchesOrigin, signedData } from './webauthn-bytes.js';

export interface TestAuthenticatorOptions {
  /** Seed for deterministic keys and credential ids. Same seed, same credentials. */
  seed: string | Uint8Array;
  /** Credential key algorithm. Default EdDSA; ES256 mirrors what platform passkeys use. */
  algorithm?: 'EdDSA' | 'ES256';
  /** Attestation statement format. Default "none"; "packed" produces self-attestation. */
  attestation?: 'none' | 'packed';
  /** Whether the simulated device performs user verification. Default true. */
  userVerification?: boolean;
  /** Whether the signature counter increases on each assertion. Default true; false mimics passkeys that stay at zero. */
  countSignatures?: boolean;
  backupEligible?: boolean;
  backupState?: boolean;
  /** Misbehaviour: put this RP ID's hash in authenticatorData instead of the requested one. Default null. */
  spoofRpId?: string | null;
  /** AAGUID to attest (16 bytes). Default all zeros, as platforms report under "none" attestation. */
  aaguid?: Uint8Array;
}

interface StoredCredential {
  credentialId: Uint8Array;
  rpId: string;
  privateKey: KeyObject;
  publicKey: Uint8Array;
  algorithm: CoseAlgorithm;
  userHandle: Uint8Array;
  signCount: number;
}

export class TestAuthenticator implements Authenticator {
  /** Marker so nothing can mistake this for a production component. */
  readonly testOnly = true as const;

  private readonly seed: Uint8Array;
  private readonly credentials = new Map<string, StoredCredential>();
  private counter = 0;
  private lastAssertion: AssertionResponse | null = null;
  readonly algorithm: CoseAlgorithm;
  attestation: 'none' | 'packed';
  userVerification: boolean;
  countSignatures: boolean;
  backupEligible: boolean;
  backupState: boolean;
  spoofRpId: string | null;
  aaguid: Uint8Array;
  /** Misbehaviour: when set, the next assertion carries exactly this counter (a cloned device that is behind). */
  nextSignCount: number | null = null;

  constructor(options: TestAuthenticatorOptions) {
    this.seed = typeof options.seed === 'string' ? utf8Encode(options.seed) : options.seed;
    this.algorithm = options.algorithm === 'ES256' ? COSE_ALG_ES256 : COSE_ALG_EDDSA;
    this.attestation = options.attestation ?? 'none';
    this.userVerification = options.userVerification ?? true;
    this.countSignatures = options.countSignatures ?? true;
    this.backupEligible = options.backupEligible ?? false;
    this.backupState = options.backupState ?? false;
    this.spoofRpId = options.spoofRpId ?? null;
    this.aaguid = options.aaguid ?? new Uint8Array(16);
  }

  async register(request: RegistrationRequest): Promise<RegistrationResponse> {
    if (!rpIdMatchesOrigin(request.rpId, request.origin)) {
      throw new AuthenticatorError('ORIGIN_RP_ID_MISMATCH', 'user agent refused: RP ID is not valid for this origin');
    }
    if (!request.pubKeyCredParams.includes(this.algorithm)) {
      throw new AuthenticatorError('UNSUPPORTED_ALGORITHM', `authenticator only supports COSE algorithm ${this.algorithm}`);
    }
    const index = this.counter++;
    const credentialId = this.derive('credential-id', index);
    const { privateKey, publicKey } = this.newKey(index);
    const stored: StoredCredential = { credentialId, rpId: request.rpId, privateKey, publicKey, algorithm: this.algorithm, userHandle: request.userHandle, signCount: 0 };
    const id = base64urlEncode(credentialId);
    this.credentials.set(id, stored);
    const clientDataJSON = encodeClientData({ type: 'webauthn.create', challenge: base64urlEncode(request.challenge), origin: request.origin, crossOrigin: false });
    const authenticatorData = encodeAuthenticatorData({
      rpId: request.rpId,
      flags: this.flags() | FLAG_AT,
      signCount: 0,
      attestedCredential: { credentialId, publicKey, algorithm: this.algorithm, aaguid: this.aaguid },
    });
    const attStmt: CborMap = new Map();
    if (this.attestation === 'packed') {
      attStmt.set('alg', this.algorithm);
      attStmt.set('sig', this.sign(stored, signedData(authenticatorData, clientDataJSON)));
    }
    const attestationObject = encodeCbor(new Map<string, Uint8Array | string | CborMap>([['fmt', this.attestation], ['attStmt', attStmt], ['authData', authenticatorData]]));
    return { credentialId: id, clientDataJSON, attestationObject, authenticatorData, transports: ['internal'] };
  }

  async assert(request: AssertionRequest): Promise<AssertionResponse> {
    if (!rpIdMatchesOrigin(request.rpId, request.origin)) {
      throw new AuthenticatorError('ORIGIN_RP_ID_MISMATCH', 'user agent refused: RP ID is not valid for this origin');
    }
    const candidates = [...this.credentials.entries()].filter(
      ([id, cred]) => cred.rpId === request.rpId && (request.allowCredentialIds === undefined || request.allowCredentialIds.includes(id)),
    );
    const chosen = candidates[0];
    if (!chosen) throw new AuthenticatorError('NO_CREDENTIAL', 'no credential for this RP ID');
    const [id, cred] = chosen;
    if (this.nextSignCount !== null) {
      cred.signCount = this.nextSignCount;
      this.nextSignCount = null;
    } else if (this.countSignatures) {
      cred.signCount += 1;
    }
    const clientDataJSON = encodeClientData({ type: 'webauthn.get', challenge: base64urlEncode(request.challenge), origin: request.origin, crossOrigin: false });
    const authenticatorData = encodeAuthenticatorData({ rpId: this.spoofRpId ?? request.rpId, flags: this.flags(), signCount: cred.signCount });
    const signature = this.sign(cred, signedData(authenticatorData, clientDataJSON));
    const response: AssertionResponse = { credentialId: id, clientDataJSON, authenticatorData, signature, userHandle: cred.userHandle };
    this.lastAssertion = cloneAssertion(response);
    return response;
  }

  /** Returns a copy of the most recent assertion, as a replaying attacker would present it. */
  replayLastAssertion(): AssertionResponse {
    if (!this.lastAssertion) throw new AuthenticatorError('NOTHING_TO_REPLAY', 'no assertion has been produced');
    return cloneAssertion(this.lastAssertion);
  }

  /** Credential ids this authenticator holds (base64url). */
  credentialIds(): string[] {
    return [...this.credentials.keys()];
  }

  /** Simulates losing the device: all credentials are gone. */
  wipe(): void {
    this.credentials.clear();
    this.lastAssertion = null;
  }

  private flags(): number {
    return FLAG_UP | (this.userVerification ? FLAG_UV : 0) | (this.backupEligible ? FLAG_BE : 0) | (this.backupState ? FLAG_BS : 0);
  }

  private derive(label: string, index: number): Uint8Array {
    return createHmac('sha256', this.seed).update(utf8Encode(`${label}:${index}`)).digest();
  }

  private newKey(index: number): { privateKey: KeyObject; publicKey: Uint8Array } {
    if (this.algorithm === COSE_ALG_EDDSA) {
      const privateKey = ed25519PrivateKeyFromSeed(this.derive('ed25519-seed', index));
      return { privateKey, publicKey: base64urlDecode(privateKey.export({ format: 'jwk' }).x!) };
    }
    // Deterministic P-256 key: derive a scalar, compute its public point with
    // ECDH and import the pair as a JWK. Scalars outside the group order are
    // astronomically unlikely from a hash; node refuses them, so retry.
    for (let attempt = 0; ; attempt++) {
      const d = this.derive(`p256-scalar:${attempt}`, index);
      try {
        const ecdh = createECDH('prime256v1');
        ecdh.setPrivateKey(d);
        const point = ecdh.getPublicKey();
        const jwk = { kty: 'EC', crv: 'P-256', d: base64urlEncode(d), x: base64urlEncode(point.slice(1, 33)), y: base64urlEncode(point.slice(33, 65)) };
        return { privateKey: createPrivateKey({ key: jwk, format: 'jwk' }), publicKey: copyBytes(point) };
      } catch {
        if (attempt > 4) throw new Error('could not derive a P-256 key');
      }
    }
  }

  private sign(cred: StoredCredential, data: Uint8Array): Uint8Array {
    if (cred.algorithm === COSE_ALG_EDDSA) return sign(null, data, cred.privateKey);
    return ecdsaP1363ToDer(sign('sha256', data, { key: cred.privateKey, dsaEncoding: 'ieee-p1363' }));
  }
}

function cloneAssertion(a: AssertionResponse): AssertionResponse {
  return {
    credentialId: a.credentialId,
    clientDataJSON: copyBytes(a.clientDataJSON),
    authenticatorData: copyBytes(a.authenticatorData),
    signature: copyBytes(a.signature),
    userHandle: a.userHandle ? copyBytes(a.userHandle) : null,
  };
}
