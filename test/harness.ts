// Shared fixture for ceremony, recovery and status tests: fixed clock at the
// profile's positive-test instant, in-memory store, test authenticator, and
// the production verifier so every acceptance scenario exercises it.

import { StandardWebAuthnVerifier } from '../src/authenticators/webauthn/verifier.js';
import { COSE_ALG_EDDSA } from '../src/authenticators/types.js';
import type { TestAuthenticator } from '../src/authenticators/test-authenticator.js';
import { FixedClock } from '../src/core/clock.js';
import { CeremonyService, InMemoryRequestStore, type EnrollmentAuthorization, type ApprovalResult } from '../src/core/ceremony.js';
import { Ed25519ReceiptSigner, trustStoreFor, type ReceiptTrustStore } from '../src/core/receipt.js';
import { InMemoryStore } from '../src/core/store.js';
import { base64urlDecode } from '../src/util/base64url.js';
import { HumanKeyError } from '../src/core/errors.js';
import { loadVectors } from './vectors.js';

export const NOW = 1800000060;
export const RP_ID = 'localhost';
export const ORIGIN = 'http://localhost:5173';
export const ISSUER = 'humankey-lab';

const vectors = loadVectors();
export const BALLOT_VECTOR = vectors.vectors.find((v) => v.name === 'ballot-cast-positive')!.action;
export const READ_VECTOR = vectors.vectors.find((v) => v.name === 'explanation-read-positive')!.action;

export interface Lab {
  store: InMemoryStore;
  clock: FixedClock;
  signer: Ed25519ReceiptSigner;
  trust: ReceiptTrustStore;
  requests: InMemoryRequestStore;
  service: CeremonyService;
}

export function makeLab(options: { ceremonyTtlSeconds?: number; receiptTtlSeconds?: number } = {}): Lab {
  const store = new InMemoryStore();
  const clock = new FixedClock(NOW);
  const signer = Ed25519ReceiptSigner.generate(ISSUER);
  const requests = new InMemoryRequestStore();
  const service = new CeremonyService({
    store,
    clock,
    verifier: new StandardWebAuthnVerifier(),
    signer,
    requests,
    rp: { rpId: RP_ID, allowedOrigins: [ORIGIN] },
    ...(options.ceremonyTtlSeconds !== undefined ? { ceremonyTtlSeconds: options.ceremonyTtlSeconds } : {}),
    ...(options.receiptTtlSeconds !== undefined ? { receiptTtlSeconds: options.receiptTtlSeconds } : {}),
  });
  return { store, clock, signer, trust: trustStoreFor(signer), requests, service };
}

export async function enrollNewAccount(lab: Lab, authenticator: TestAuthenticator, session = 'sess-1', origin = ORIGIN) {
  const options = await lab.service.enrollmentOptions({ session });
  const response = await authenticator.register({
    rpId: options.publicKey.rp.id,
    origin,
    challenge: base64urlDecode(options.publicKey.challenge),
    userHandle: base64urlDecode(options.publicKey.user.id),
    userVerification: 'required',
    pubKeyCredParams: options.publicKey.pubKeyCredParams.map((p) => p.alg),
  });
  return lab.service.enrollmentFinish({ ceremonyId: options.ceremonyId, session, response });
}

export async function enrollAdditional(lab: Lab, authenticator: TestAuthenticator, accountId: string, authorization: EnrollmentAuthorization, session = 'sess-2') {
  const options = await lab.service.enrollmentOptions({ session, account: { accountId, authorization } });
  const response = await authenticator.register({
    rpId: options.publicKey.rp.id,
    origin: ORIGIN,
    challenge: base64urlDecode(options.publicKey.challenge),
    userHandle: base64urlDecode(options.publicKey.user.id),
    userVerification: 'required',
    pubKeyCredParams: [COSE_ALG_EDDSA],
  });
  return lab.service.enrollmentFinish({ ceremonyId: options.ceremonyId, session, response });
}

let requestCounter = 100;

/** A ballot.cast action for `subject`, valid at NOW, with a fresh request reference. */
export function ballotFor(subject: string, overrides: Record<string, unknown> = {}, now = NOW): Record<string, unknown> {
  requestCounter += 1;
  return { ...BALLOT_VECTOR, request: `req-${requestCounter}`, subject, issuedAt: now - 60, expiresAt: now + 60, ...overrides };
}

export function readFor(actorKind: 'human' | 'agent', overrides: Record<string, unknown> = {}): Record<string, unknown> {
  requestCounter += 1;
  return { ...READ_VECTOR, request: `req-${requestCounter}`, actorKind, issuedAt: NOW - 60, expiresAt: NOW + 60, ...overrides };
}

export interface ApproveInput {
  accountId: string;
  action: Record<string, unknown>;
  session?: string;
  purpose?: string;
  finishPurpose?: string;
  finishSession?: string;
  origin?: string;
  /** Hook between options and finish. */
  between?: (ceremonyId: string) => Promise<void> | void;
}

/** Runs a full approval: store the action, options, assert, finish. */
export async function approve(lab: Lab, authenticator: TestAuthenticator, input: ApproveInput): Promise<ApprovalResult> {
  const session = input.session ?? 'sess-1';
  const requestRef = input.action['request'] as string;
  lab.requests.set(requestRef, input.action);
  const options = await lab.service.approvalOptions({
    session,
    accountId: input.accountId,
    requestRef,
    ...(input.purpose !== undefined ? { purpose: input.purpose } : {}),
  });
  if (input.between) await input.between(options.ceremonyId);
  const response = await authenticator.assert({
    rpId: options.publicKey.rpId,
    origin: input.origin ?? ORIGIN,
    challenge: base64urlDecode(options.publicKey.challenge),
    allowCredentialIds: options.publicKey.allowCredentials.map((c) => c.id),
    userVerification: 'required',
  });
  return lab.service.approvalFinish({
    ceremonyId: options.ceremonyId,
    session: input.finishSession ?? session,
    response,
    ...(input.finishPurpose !== undefined ? { purpose: input.finishPurpose } : {}),
  });
}

export async function codeOf(promise: Promise<unknown>): Promise<string> {
  try {
    await promise;
    return 'OK';
  } catch (error) {
    if (error instanceof HumanKeyError) return error.code;
    throw error;
  }
}
