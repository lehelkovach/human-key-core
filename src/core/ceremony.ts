// Enrollment, approval and sign-in ceremonies (BUILD-HANDOFF §Proposed
// interfaces and ceremony, items 1-3). This is the library behind the HTTP
// surface in src/http: /v1/enrollment/options, /v1/enrollment/finish,
// /v1/approval/options, /v1/approval/finish, /v1/session/options,
// /v1/session/finish, plus cancel.
//
// Invariants enforced here:
//   - every challenge is fresh, random and bound server-side to the ceremony's
//     type, session, account, epoch, purpose, action digest and deadline;
//   - one challenge, one attempt: any finish attempt consumes the ceremony,
//     successful or not; a second attempt fails;
//   - approval finish consumes the ceremony and writes the receipt event in one
//     transaction; cancel produces no receipt;
//   - the proposal is re-resolved from the trusted request store at finish and
//     must still hash to the digest the challenge was bound to.

import { base64urlDecode, base64urlEncode } from '../util/base64url.js';
import { randomBytesOf } from '../util/bytes.js';
import { newId, type RandomSource } from '../util/ids.js';
import { SUPPORTED_COSE_ALGORITHMS, VerificationError, type AssertionResponse, type RegistrationResponse, type VerifiedAuthentication, type WebAuthnVerifier } from '../authenticators/types.js';
import { actionDigest } from '../canonical/digest.js';
import type { Clock } from './clock.js';
import { HumanKeyError } from './errors.js';
import { signControllerReceipt, type ControllerReceipt, type ReceiptSigner } from './receipt.js';
import { parseActionAt, type Action } from './records.js';
import type { AccountRecord, CeremonyKind, CeremonyRecord, CredentialRecord, Store, Transaction } from './store.js';

export type CeremonyErrorCode =
  | 'CEREMONY_NOT_FOUND'
  | 'WRONG_CEREMONY_TYPE'
  | 'CEREMONY_CONSUMED'
  | 'CEREMONY_CANCELLED'
  | 'CEREMONY_CLOSED'
  | 'CEREMONY_EXPIRED'
  | 'SESSION_MISMATCH'
  | 'PURPOSE_MISMATCH'
  | 'STALE_EPOCH'
  | 'ACCOUNT_NOT_FOUND'
  | 'ACCOUNT_SUSPENDED'
  | 'ACCOUNT_CLOSED'
  | 'REQUEST_NOT_FOUND'
  | 'HUMAN_REQUIRED'
  | 'SUBJECT_MISMATCH'
  | 'NO_ACTIVE_CREDENTIAL'
  | 'UNKNOWN_CREDENTIAL'
  | 'CREDENTIAL_REVOKED'
  | 'CREDENTIAL_REASSIGNMENT'
  | 'BINDING_MISMATCH'
  | 'NOT_AUTHORIZED';

export class CeremonyError extends HumanKeyError<CeremonyErrorCode> {}

/**
 * The trusted request store: GovernChain's immutable actions, addressed by the
 * request reference. HumanKey never accepts an action from the client; it
 * resolves the reference here and renders the fields from that record.
 */
export interface RequestStore {
  resolve(requestRef: string): Promise<unknown> | unknown;
}

export class InMemoryRequestStore implements RequestStore {
  private readonly requests = new Map<string, unknown>();
  set(requestRef: string, action: unknown): void {
    this.requests.set(requestRef, structuredClone(action));
  }
  delete(requestRef: string): void {
    this.requests.delete(requestRef);
  }
  resolve(requestRef: string): unknown {
    return structuredClone(this.requests.get(requestRef));
  }
}

export interface RelyingPartyConfig {
  rpId: string;
  /** Exact origins (scheme://host[:port]) allowed to run ceremonies. */
  allowedOrigins: readonly string[];
}

export interface CeremonyServiceOptions {
  store: Store;
  clock: Clock;
  verifier: WebAuthnVerifier;
  signer: ReceiptSigner;
  requests: RequestStore;
  rp: RelyingPartyConfig;
  /** How long a ceremony's challenge stays valid. Default 120 s; always capped by the action's expiresAt. */
  ceremonyTtlSeconds?: number;
  /** Receipt lifetime from verifiedAt. Default 60 s; always capped by the action's expiresAt. */
  receiptTtlSeconds?: number;
  /** COSE algorithms offered at enrollment, in order of preference. Default EdDSA then ES256. */
  algorithms?: readonly number[];
  random?: RandomSource;
}

export type EnrollmentAuthorization =
  /** The relying service vouches that `session` is authenticated with an active credential of this account. */
  | { kind: 'authenticated-session' }
  /** A completed recovery case for this account under its current epoch. */
  | { kind: 'recovery-case'; caseId: string };

export interface EnrollmentOptionsInput {
  session: string;
  /** Omit to enrol a brand-new account. */
  account?: { accountId: string; authorization: EnrollmentAuthorization };
}

export interface EnrollmentOptions {
  ceremonyId: string;
  publicKey: {
    rp: { id: string };
    user: { id: string };
    challenge: string;
    pubKeyCredParams: { type: 'public-key'; alg: number }[];
    authenticatorSelection: { userVerification: 'required'; residentKey: 'required' };
    attestation: 'none';
    timeout: number;
  };
}

export interface EnrollmentFinishInput {
  ceremonyId: string;
  session: string;
  response: RegistrationResponse;
}

export interface EnrollmentResult {
  accountId: string;
  credentialId: string;
  credentialEpoch: number;
}

export interface ApprovalOptionsInput {
  session: string;
  accountId: string;
  requestRef: string;
  /** Caller-defined purpose the finish must repeat. Defaults to the action kind. */
  purpose?: string;
}

/** Exact human-readable fields rendered from the trusted request record. */
export interface ApprovalDisplay {
  polity: string;
  aud: string;
  request: string;
  action: Action['action'];
  expiresAt: number;
  choice?: string;
  motion?: string;
  resource?: string;
}

export interface ApprovalOptions {
  ceremonyId: string;
  purpose: string;
  display: ApprovalDisplay;
  publicKey: {
    rpId: string;
    challenge: string;
    allowCredentials: { type: 'public-key'; id: string }[];
    userVerification: 'required';
    timeout: number;
  };
}

export interface ApprovalFinishInput {
  ceremonyId: string;
  session: string;
  purpose?: string;
  response: AssertionResponse;
}

export interface ApprovalResult {
  receipt: ControllerReceipt;
  jws: string;
}

export interface SignInOptionsInput {
  session: string;
}

/** A discoverable-credential assertion: no allowCredentials, the authenticator picks the passkey. */
export interface SignInOptions {
  ceremonyId: string;
  publicKey: {
    rpId: string;
    challenge: string;
    userVerification: 'required';
    timeout: number;
  };
}

export interface SignInFinishInput {
  ceremonyId: string;
  session: string;
  response: AssertionResponse;
}

export interface SignInResult {
  accountId: string;
  credentialId: string;
  credentialEpoch: number;
}

export class CeremonyService {
  private readonly store: Store;
  private readonly clock: Clock;
  private readonly verifier: WebAuthnVerifier;
  private readonly signer: ReceiptSigner;
  private readonly requests: RequestStore;
  private readonly rp: RelyingPartyConfig;
  private readonly ceremonyTtl: number;
  private readonly receiptTtl: number;
  private readonly algorithms: readonly number[];
  private readonly random: RandomSource;

  constructor(options: CeremonyServiceOptions) {
    this.store = options.store;
    this.clock = options.clock;
    this.verifier = options.verifier;
    this.signer = options.signer;
    this.requests = options.requests;
    this.rp = options.rp;
    this.ceremonyTtl = options.ceremonyTtlSeconds ?? 120;
    this.receiptTtl = options.receiptTtlSeconds ?? 60;
    this.algorithms = options.algorithms ?? SUPPORTED_COSE_ALGORITHMS;
    this.random = options.random ?? randomBytesOf;
    if (this.rp.allowedOrigins.length === 0) throw new Error('allowedOrigins must not be empty');
    if (this.algorithms.length === 0 || this.algorithms.some((a) => !SUPPORTED_COSE_ALGORITHMS.includes(a))) {
      throw new Error(`algorithms must be a nonempty subset of ${SUPPORTED_COSE_ALGORITHMS.join(', ')}`);
    }
  }

  /**
   * Returns the opaque subject for (account, polity), creating the binding on
   * first use. This is how a polity's admission service learns the subject it
   * will later see in receipts; it never learns the account id.
   */
  async resolveSubject(accountId: string, polity: string): Promise<string> {
    return this.store.transaction((tx) => this.subjectFor(tx, this.requireAccount(tx, accountId), polity));
  }

  // ---- enrollment -------------------------------------------------------

  async enrollmentOptions(input: EnrollmentOptionsInput): Promise<EnrollmentOptions> {
    const now = this.clock.now();
    return this.store.transaction((tx) => {
      let accountId: string | null = null;
      let epoch: number | null = null;
      let userHandle: string;
      if (input.account) {
        const account = this.requireAccount(tx, input.account.accountId);
        this.authorizeEnrollment(tx, account, input.account.authorization);
        accountId = account.accountId;
        epoch = account.credentialEpoch;
        userHandle = account.userHandle;
      } else {
        userHandle = base64urlEncode(this.random(32));
      }
      const ceremony: CeremonyRecord = {
        ceremonyId: newId('cer', this.random),
        kind: 'enrollment',
        accountId,
        request: null,
        purpose: 'enrollment',
        session: input.session,
        challenge: base64urlEncode(this.random(32)),
        actionDigest: null,
        subject: null,
        polity: null,
        epoch,
        userHandle,
        expiresAt: now + this.ceremonyTtl,
        consumedAt: null,
        status: 'pending',
        createdAt: now,
      };
      tx.insertCeremony(ceremony);
      return {
        ceremonyId: ceremony.ceremonyId,
        publicKey: {
          rp: { id: this.rp.rpId },
          user: { id: userHandle },
          challenge: ceremony.challenge,
          pubKeyCredParams: this.algorithms.map((alg) => ({ type: 'public-key' as const, alg })),
          authenticatorSelection: { userVerification: 'required', residentKey: 'required' },
          attestation: 'none',
          timeout: this.ceremonyTtl * 1000,
        },
      };
    });
  }

  async enrollmentFinish(input: EnrollmentFinishInput): Promise<EnrollmentResult> {
    const ceremony = await this.loadPendingCeremony(input.ceremonyId, 'enrollment', input.session);
    try {
      const verified = await this.verifier.verifyRegistration({
        response: input.response,
        expectedChallenge: base64urlDecode(ceremony.challenge),
        expectedOrigins: this.rp.allowedOrigins,
        expectedRpId: this.rp.rpId,
        requireUserVerification: true,
      });
      const now = this.clock.now();
      return await this.store.transaction((tx) => {
        const current = this.recheckPending(tx, ceremony.ceremonyId, now);
        let account: AccountRecord;
        if (current.accountId === null) {
          account = {
            accountId: newId('acct', this.random),
            status: 'active',
            credentialEpoch: 1,
            createdAt: now,
            userHandle: current.userHandle!,
          };
          tx.insertAccount(account);
        } else {
          account = this.requireActiveAccount(tx, current.accountId);
          if (account.credentialEpoch !== current.epoch) throw new CeremonyError('STALE_EPOCH', 'account credentials were rotated during enrollment');
        }
        if (tx.getCredential(verified.credentialId)) {
          // A credential id already known to the service may not be attached to any account again.
          throw new CeremonyError('CREDENTIAL_REASSIGNMENT', 'credential is already registered');
        }
        const credential: CredentialRecord = {
          credentialId: verified.credentialId,
          accountId: account.accountId,
          publicKey: base64urlEncode(verified.publicKey),
          algorithm: verified.algorithm,
          aaguid: verified.aaguid,
          signCount: verified.signCount,
          backupEligible: verified.backupEligible,
          backupState: verified.backupState,
          status: 'active',
          epoch: account.credentialEpoch,
          createdAt: now,
          revokedAt: null,
        };
        tx.insertCredential(credential);
        tx.updateCeremony(current.ceremonyId, { status: 'completed', consumedAt: now, accountId: account.accountId });
        tx.insertOutboxEvent({
          eventId: newId('evt', this.random),
          accountId: account.accountId,
          epoch: account.credentialEpoch,
          eventKind: 'credential.enrolled',
          payload: { credentialId: credential.credentialId, backupEligible: credential.backupEligible },
          deliveryState: 'pending',
          createdAt: now,
          deliveredAt: null,
        });
        return { accountId: account.accountId, credentialId: credential.credentialId, credentialEpoch: account.credentialEpoch };
      });
    } catch (error) {
      await this.failCeremony(ceremony.ceremonyId);
      throw error;
    }
  }

  // ---- approval ---------------------------------------------------------

  async approvalOptions(input: ApprovalOptionsInput): Promise<ApprovalOptions> {
    const now = this.clock.now();
    const action = await this.resolveAction(input.requestRef, now);
    if (action.actorKind !== 'human') throw new CeremonyError('HUMAN_REQUIRED', 'approval ceremonies are for human actors');
    const purpose = input.purpose ?? action.action;
    return this.store.transaction((tx) => {
      const account = this.requireActiveAccount(tx, input.accountId);
      const subject = this.subjectFor(tx, account, action.polity);
      if (action.action === 'ballot.cast' && action.subject !== subject) {
        throw new CeremonyError('SUBJECT_MISMATCH', 'the action names a different participant');
      }
      const credentials = tx.listCredentials(account.accountId).filter((c) => c.status === 'active');
      if (credentials.length === 0) throw new CeremonyError('NO_ACTIVE_CREDENTIAL', 'account has no active credential');
      const ceremony: CeremonyRecord = {
        ceremonyId: newId('cer', this.random),
        kind: 'approval',
        accountId: account.accountId,
        request: input.requestRef,
        purpose,
        session: input.session,
        challenge: base64urlEncode(this.random(32)),
        actionDigest: actionDigest(action),
        subject,
        polity: action.polity,
        epoch: account.credentialEpoch,
        userHandle: null,
        expiresAt: Math.min(now + this.ceremonyTtl, action.expiresAt),
        consumedAt: null,
        status: 'pending',
        createdAt: now,
      };
      tx.insertCeremony(ceremony);
      return {
        ceremonyId: ceremony.ceremonyId,
        purpose,
        display: displayFor(action),
        publicKey: {
          rpId: this.rp.rpId,
          challenge: ceremony.challenge,
          allowCredentials: credentials.map((c) => ({ type: 'public-key' as const, id: c.credentialId })),
          userVerification: 'required',
          timeout: Math.max(0, ceremony.expiresAt - now) * 1000,
        },
      };
    });
  }

  async approvalFinish(input: ApprovalFinishInput): Promise<ApprovalResult> {
    const ceremony = await this.loadPendingCeremony(input.ceremonyId, 'approval', input.session);
    try {
      if (input.purpose !== undefined && input.purpose !== ceremony.purpose) {
        throw new CeremonyError('PURPOSE_MISMATCH', 'purpose does not match the ceremony');
      }
      const now = this.clock.now();
      // Re-resolve the immutable action; a changed proposal must not be approvable under the old challenge.
      const action = await this.resolveAction(ceremony.request!, now);
      if (actionDigest(action) !== ceremony.actionDigest) throw new CeremonyError('BINDING_MISMATCH', 'the proposal changed after the challenge was issued');
      const credential = await this.store.transaction((tx) => {
        const account = this.requireActiveAccount(tx, ceremony.accountId!);
        if (account.credentialEpoch !== ceremony.epoch) throw new CeremonyError('STALE_EPOCH', 'the challenge was bound to a superseded credential epoch');
        return this.requireActiveCredential(tx, input.response.credentialId, account.accountId);
      });
      const verified = await this.verifyAssertion(ceremony, credential, input.response);
      if (!verified.userVerified) throw new CeremonyError('NOT_AUTHORIZED', 'user verification is required');
      const verifiedAt = this.clock.now();
      return await this.store.transaction((tx) => {
        const current = this.recheckPending(tx, ceremony.ceremonyId, verifiedAt);
        const account = this.requireActiveAccount(tx, current.accountId!);
        if (account.credentialEpoch !== current.epoch) throw new CeremonyError('STALE_EPOCH', 'the challenge was bound to a superseded credential epoch');
        this.requireActiveCredential(tx, credential.credentialId, account.accountId);
        tx.updateCredential(credential.credentialId, { signCount: verified.newSignCount, backupState: verified.backupState });
        tx.updateCeremony(current.ceremonyId, { status: 'completed', consumedAt: verifiedAt });
        const receipt: ControllerReceipt = {
          profile: 'civic-lab/0.1',
          issuer: this.signer.issuer,
          receiptId: newId('rcpt', this.random),
          subject: current.subject!,
          polity: current.polity!,
          request: action.request,
          actionDigest: current.actionDigest!,
          aud: action.aud,
          verifiedAt,
          expiresAt: Math.min(verifiedAt + this.receiptTtl, action.expiresAt),
          credentialEpoch: account.credentialEpoch,
          userVerified: true,
        };
        const jws = signControllerReceipt(receipt, this.signer);
        tx.insertOutboxEvent({
          eventId: newId('evt', this.random),
          accountId: account.accountId,
          epoch: account.credentialEpoch,
          eventKind: 'receipt.issued',
          payload: { receiptId: receipt.receiptId, request: receipt.request, polity: receipt.polity, actionDigest: receipt.actionDigest, ceremonyId: current.ceremonyId },
          deliveryState: 'pending',
          createdAt: verifiedAt,
          deliveredAt: null,
        });
        return { receipt, jws };
      });
    } catch (error) {
      await this.failCeremony(ceremony.ceremonyId);
      throw error;
    }
  }

  // ---- sign-in ----------------------------------------------------------

  /**
   * Establishes which account a device holds a passkey for, so the transport
   * can bind a session to it (BUILD-HANDOFF item 2, "an authenticated
   * session"). No action is involved and no receipt is issued; the assertion
   * is verified exactly as an approval is, counter included.
   */
  async signInOptions(input: SignInOptionsInput): Promise<SignInOptions> {
    const now = this.clock.now();
    return this.store.transaction((tx) => {
      const ceremony: CeremonyRecord = {
        ceremonyId: newId('cer', this.random),
        kind: 'sign-in',
        accountId: null,
        request: null,
        purpose: 'sign-in',
        session: input.session,
        challenge: base64urlEncode(this.random(32)),
        actionDigest: null,
        subject: null,
        polity: null,
        epoch: null,
        userHandle: null,
        expiresAt: now + this.ceremonyTtl,
        consumedAt: null,
        status: 'pending',
        createdAt: now,
      };
      tx.insertCeremony(ceremony);
      return {
        ceremonyId: ceremony.ceremonyId,
        publicKey: { rpId: this.rp.rpId, challenge: ceremony.challenge, userVerification: 'required', timeout: this.ceremonyTtl * 1000 },
      };
    });
  }

  async signInFinish(input: SignInFinishInput): Promise<SignInResult> {
    const ceremony = await this.loadPendingCeremony(input.ceremonyId, 'sign-in', input.session);
    try {
      const credential = await this.store.transaction((tx) => {
        const found = tx.getCredential(input.response.credentialId);
        if (!found) throw new CeremonyError('UNKNOWN_CREDENTIAL', 'credential is not registered');
        this.requireActiveAccount(tx, found.accountId);
        return this.requireActiveCredential(tx, found.credentialId, found.accountId);
      });
      const verified = await this.verifyAssertion(ceremony, credential, input.response);
      if (!verified.userVerified) throw new CeremonyError('NOT_AUTHORIZED', 'user verification is required');
      const now = this.clock.now();
      return await this.store.transaction((tx) => {
        const current = this.recheckPending(tx, ceremony.ceremonyId, now);
        const account = this.requireActiveAccount(tx, credential.accountId);
        this.requireActiveCredential(tx, credential.credentialId, account.accountId);
        tx.updateCredential(credential.credentialId, { signCount: verified.newSignCount, backupState: verified.backupState });
        tx.updateCeremony(current.ceremonyId, { status: 'completed', consumedAt: now, accountId: account.accountId, epoch: account.credentialEpoch });
        return { accountId: account.accountId, credentialId: credential.credentialId, credentialEpoch: account.credentialEpoch };
      });
    } catch (error) {
      await this.failCeremony(ceremony.ceremonyId);
      throw error;
    }
  }

  /** The user declined. The ceremony is consumed and no receipt or event is written. */
  async cancel(input: { ceremonyId: string; session: string }): Promise<void> {
    const now = this.clock.now();
    await this.store.transaction((tx) => {
      const ceremony = tx.getCeremony(input.ceremonyId);
      if (!ceremony) throw new CeremonyError('CEREMONY_NOT_FOUND', 'unknown ceremony');
      if (ceremony.session !== input.session) throw new CeremonyError('SESSION_MISMATCH', 'ceremony belongs to another session');
      if (ceremony.status !== 'pending') return; // already final; cancelling is idempotent
      tx.updateCeremony(ceremony.ceremonyId, { status: 'cancelled', consumedAt: now });
    });
  }

  // ---- helpers ----------------------------------------------------------

  private async resolveAction(requestRef: string, now: number): Promise<Action> {
    const raw = await this.requests.resolve(requestRef);
    if (raw === undefined) throw new CeremonyError('REQUEST_NOT_FOUND', 'unknown request reference');
    const action = parseActionAt(raw, now);
    if (action.request !== requestRef) throw new CeremonyError('BINDING_MISMATCH', 'request record does not match its reference');
    return action;
  }

  private async loadPendingCeremony(ceremonyId: string, kind: CeremonyKind, session: string): Promise<CeremonyRecord> {
    const now = this.clock.now();
    const ceremony = await this.store.transaction((tx) => tx.getCeremony(ceremonyId));
    if (!ceremony) throw new CeremonyError('CEREMONY_NOT_FOUND', 'unknown ceremony');
    try {
      if (ceremony.kind !== kind) throw new CeremonyError('WRONG_CEREMONY_TYPE', `expected a ${kind} ceremony`);
      assertPending(ceremony, now);
      if (ceremony.session !== session) throw new CeremonyError('SESSION_MISMATCH', 'ceremony belongs to another session');
      return ceremony;
    } catch (error) {
      await this.failCeremony(ceremonyId);
      throw error;
    }
  }

  private recheckPending(tx: Transaction, ceremonyId: string, now: number): CeremonyRecord {
    const current = tx.getCeremony(ceremonyId);
    if (!current) throw new CeremonyError('CEREMONY_NOT_FOUND', 'unknown ceremony');
    assertPending(current, now);
    return current;
  }

  /** Verifies an assertion against a stored credential; a stale counter is recorded before the refusal propagates. */
  private async verifyAssertion(ceremony: CeremonyRecord, credential: CredentialRecord, response: AssertionResponse): Promise<VerifiedAuthentication> {
    try {
      return await this.verifier.verifyAuthentication({
        response,
        expectedChallenge: base64urlDecode(ceremony.challenge),
        expectedOrigins: this.rp.allowedOrigins,
        expectedRpId: this.rp.rpId,
        requireUserVerification: true,
        credential: {
          credentialId: credential.credentialId,
          publicKey: base64urlDecode(credential.publicKey),
          algorithm: credential.algorithm,
          signCount: credential.signCount,
        },
      });
    } catch (error) {
      if (error instanceof VerificationError && error.code === 'COUNTER_ANOMALY') {
        // Clone or replay signal (WebAuthn §7.2 step 21). The stored counter is
        // left as it was; the event lets the risk policy decide what follows.
        await this.recordCounterAnomaly(credential, ceremony.ceremonyId);
      }
      throw error;
    }
  }

  private async recordCounterAnomaly(credential: CredentialRecord, ceremonyId: string): Promise<void> {
    const now = this.clock.now();
    await this.store.transaction((tx) => {
      tx.insertOutboxEvent({
        eventId: newId('evt', this.random),
        accountId: credential.accountId,
        epoch: credential.epoch,
        eventKind: 'credential.counter_anomaly',
        payload: { credentialId: credential.credentialId, ceremonyId, storedSignCount: credential.signCount },
        deliveryState: 'pending',
        createdAt: now,
        deliveredAt: null,
      });
    });
  }

  /** One challenge, one attempt: a ceremony that reached finish is consumed whatever the outcome. */
  private async failCeremony(ceremonyId: string): Promise<void> {
    const now = this.clock.now();
    await this.store.transaction((tx) => {
      const current = tx.getCeremony(ceremonyId);
      if (current && current.status === 'pending') tx.updateCeremony(ceremonyId, { status: 'failed', consumedAt: now });
    });
  }

  private requireAccount(tx: Transaction, accountId: string): AccountRecord {
    const account = tx.getAccount(accountId);
    if (!account) throw new CeremonyError('ACCOUNT_NOT_FOUND', 'unknown account');
    return account;
  }

  private requireActiveAccount(tx: Transaction, accountId: string): AccountRecord {
    const account = this.requireAccount(tx, accountId);
    if (account.status === 'suspended') throw new CeremonyError('ACCOUNT_SUSPENDED', 'issuance is suspended for this account');
    if (account.status === 'closed') throw new CeremonyError('ACCOUNT_CLOSED', 'account is closed');
    return account;
  }

  private requireActiveCredential(tx: Transaction, credentialId: string, accountId: string): CredentialRecord {
    const credential = tx.getCredential(credentialId);
    if (!credential || credential.accountId !== accountId) throw new CeremonyError('UNKNOWN_CREDENTIAL', 'credential is not registered to this account');
    if (credential.status !== 'active') throw new CeremonyError('CREDENTIAL_REVOKED', 'credential has been revoked');
    return credential;
  }

  private subjectFor(tx: Transaction, account: AccountRecord, polity: string): string {
    const existing = tx.getBinding(account.accountId, polity);
    if (existing) return existing.subject;
    for (let attempt = 0; attempt < 8; attempt++) {
      const subject = base64urlEncode(this.random(16));
      if (tx.getBindingBySubject(polity, subject)) continue;
      tx.insertBinding({ accountId: account.accountId, polity, subject, createdAt: this.clock.now() });
      return subject;
    }
    throw new Error('could not allocate a unique subject');
  }

  private authorizeEnrollment(tx: Transaction, account: AccountRecord, authorization: EnrollmentAuthorization): void {
    if (account.status === 'closed') throw new CeremonyError('ACCOUNT_CLOSED', 'account is closed');
    switch (authorization.kind) {
      case 'authenticated-session': {
        if (account.status !== 'active') throw new CeremonyError('ACCOUNT_SUSPENDED', 'issuance is suspended for this account');
        const active = tx.listCredentials(account.accountId).some((c) => c.status === 'active');
        if (!active) throw new CeremonyError('NOT_AUTHORIZED', 'an account without active credentials cannot have an authenticated session');
        return;
      }
      case 'recovery-case': {
        // A completed case authorizes exactly the first device of the new epoch.
        // Further devices attach through an authenticated session on that device.
        const recoveryCase = tx.getRecoveryCase(authorization.caseId);
        if (!recoveryCase || recoveryCase.accountId !== account.accountId || recoveryCase.state !== 'completed' || recoveryCase.completedEpoch !== account.credentialEpoch) {
          throw new CeremonyError('NOT_AUTHORIZED', 'recovery case does not authorize enrollment for this account');
        }
        if (tx.listCredentials(account.accountId).some((c) => c.status === 'active')) {
          throw new CeremonyError('NOT_AUTHORIZED', 'recovery case was already used to attach a device');
        }
        return;
      }
    }
  }
}

function assertPending(ceremony: CeremonyRecord, now: number): void {
  switch (ceremony.status) {
    case 'pending':
      break;
    case 'cancelled':
      throw new CeremonyError('CEREMONY_CANCELLED', 'ceremony was cancelled');
    case 'closed':
      throw new CeremonyError('CEREMONY_CLOSED', 'ceremony was closed by credential rotation');
    case 'completed':
    case 'failed':
      throw new CeremonyError('CEREMONY_CONSUMED', 'ceremony was already used');
  }
  if (ceremony.consumedAt !== null) throw new CeremonyError('CEREMONY_CONSUMED', 'ceremony was already used');
  if (now >= ceremony.expiresAt) throw new CeremonyError('CEREMONY_EXPIRED', 'ceremony deadline passed');
}

function displayFor(action: Action): ApprovalDisplay {
  const base: ApprovalDisplay = { polity: action.polity, aud: action.aud, request: action.request, action: action.action, expiresAt: action.expiresAt };
  if (action.action === 'ballot.cast') return { ...base, choice: action.choice, motion: action.motion };
  return { ...base, resource: action.resource };
}
