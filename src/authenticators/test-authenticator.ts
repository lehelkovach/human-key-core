// TEST ONLY. A deterministic software authenticator plus a minimal user agent.
//
// It exists so the ceremony, receipt and recovery code can be exercised end to
// end without a browser. It holds private keys in process memory, derives them
// from a seed, and can be told to misbehave (skip user verification, replay an
// assertion). None of that is acceptable in production, which is why this
// module is exported from its own entry point and never constructed by default
// anywhere in src/core.

import { createHmac, createPrivateKey, sign } from 'node:crypto';
import { base64urlDecode, base64urlEncode } from '../util/base64url.js';
import { concatBytes, copyBytes, utf8Encode } from '../util/bytes.js';
import {
  AuthenticatorError,
  COSE_ALG_EDDSA,
  type AssertionRequest,
  type AssertionResponse,
  type Authenticator,
  type RegistrationRequest,
  type RegistrationResponse,
} from './types.js';
import { FLAG_AT, FLAG_BE, FLAG_BS, FLAG_UP, FLAG_UV, encodeAuthenticatorData, encodeClientData, rpIdMatchesOrigin, signedData } from './webauthn-bytes.js';

// PKCS#8 PrivateKeyInfo prefix for an Ed25519 seed (RFC 8410).
const PKCS8_ED25519_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

export interface TestAuthenticatorOptions {
  /** Seed for deterministic keys and credential ids. Same seed, same credentials. */
  seed: string | Uint8Array;
  /** Whether the simulated device performs user verification. Default true. */
  userVerification?: boolean;
  /** Whether the signature counter increases on each assertion. Default true; false mimics passkeys that stay at zero. */
  countSignatures?: boolean;
  backupEligible?: boolean;
  backupState?: boolean;
  /** Misbehaviour: put this RP ID's hash in authenticatorData instead of the requested one. Default null. */
  spoofRpId?: string | null;
}

interface StoredCredential {
  credentialId: Uint8Array;
  rpId: string;
  privateKey: ReturnType<typeof createPrivateKey>;
  publicKey: Uint8Array;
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
  userVerification: boolean;
  countSignatures: boolean;
  backupEligible: boolean;
  backupState: boolean;
  spoofRpId: string | null;

  constructor(options: TestAuthenticatorOptions) {
    this.seed = typeof options.seed === 'string' ? utf8Encode(options.seed) : options.seed;
    this.userVerification = options.userVerification ?? true;
    this.countSignatures = options.countSignatures ?? true;
    this.backupEligible = options.backupEligible ?? false;
    this.backupState = options.backupState ?? false;
    this.spoofRpId = options.spoofRpId ?? null;
  }

  async register(request: RegistrationRequest): Promise<RegistrationResponse> {
    if (!rpIdMatchesOrigin(request.rpId, request.origin)) {
      throw new AuthenticatorError('ORIGIN_RP_ID_MISMATCH', 'user agent refused: RP ID is not valid for this origin');
    }
    if (!request.pubKeyCredParams.includes(COSE_ALG_EDDSA)) {
      throw new AuthenticatorError('UNSUPPORTED_ALGORITHM', 'authenticator only supports EdDSA');
    }
    const index = this.counter++;
    const keySeed = this.derive('ed25519-seed', index);
    const credentialId = this.derive('credential-id', index);
    const privateKey = createPrivateKey({ key: concatBytes(PKCS8_ED25519_PREFIX, keySeed), format: 'der', type: 'pkcs8' });
    const jwk = privateKey.export({ format: 'jwk' });
    const publicKey = base64urlDecode(jwk.x!);
    const stored: StoredCredential = { credentialId, rpId: request.rpId, privateKey, publicKey, userHandle: request.userHandle, signCount: 0 };
    const id = base64urlEncode(credentialId);
    this.credentials.set(id, stored);
    const clientDataJSON = encodeClientData({ type: 'webauthn.create', challenge: base64urlEncode(request.challenge), origin: request.origin, crossOrigin: false });
    const authenticatorData = encodeAuthenticatorData({
      rpId: request.rpId,
      flags: this.flags() | FLAG_AT,
      signCount: 0,
      attestedCredential: { credentialId, publicKey },
    });
    return { credentialId: id, clientDataJSON, authenticatorData, transports: ['internal'] };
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
    if (this.countSignatures) cred.signCount += 1;
    const clientDataJSON = encodeClientData({ type: 'webauthn.get', challenge: base64urlEncode(request.challenge), origin: request.origin, crossOrigin: false });
    const authenticatorData = encodeAuthenticatorData({ rpId: this.spoofRpId ?? request.rpId, flags: this.flags(), signCount: cred.signCount });
    const signature = sign(null, signedData(authenticatorData, clientDataJSON), cred.privateKey);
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
