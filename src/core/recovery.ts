// Recovery (BUILD-HANDOFF §Proposed interfaces and ceremony, item 4; whitepaper
// §Recovery is political).
//
// A case opens through a channel the HTTP layer rate-limits and answers
// generically. Opening a case suspends issuance for the account, writes an
// audit event and an alert for every registered authenticator so the owner can
// stop it from any device. Loss of all authenticators requires independent
// review. Completion waits for the hold, then in ONE transaction revokes every
// credential, increments credential_epoch, closes pending ceremonies and emits
// the revocation event; a receipt issued under the old epoch fails the status
// check from that moment, whether or not the event has been delivered.
// The recovered account keeps its bindings, so each polity sees the same subject.

import { randomBytesOf } from '../util/bytes.js';
import { newId, type RandomSource } from '../util/ids.js';
import type { Clock } from './clock.js';
import { HumanKeyError } from './errors.js';
import type { RecoveryCaseRecord, Store, Transaction } from './store.js';

export type RecoveryErrorCode =
  | 'ACCOUNT_NOT_FOUND'
  | 'ACCOUNT_CLOSED'
  | 'CASE_NOT_FOUND'
  | 'CASE_ALREADY_OPEN'
  | 'INVALID_STATE'
  | 'HOLD_ACTIVE'
  | 'REVIEW_REQUIRED';

export class RecoveryError extends HumanKeyError<RecoveryErrorCode> {}

export interface RecoveryServiceOptions {
  store: Store;
  clock: Clock;
  /** Hold between opening and completion. The owner's choice (24 h, 72 h, 7 d) is a deployment parameter. */
  holdSeconds: number;
  random?: RandomSource;
}

export interface OpenRecoveryInput {
  accountId: string;
  /** Which channel the request arrived on (e.g. "recovery-form", "support-desk"). Recorded, never interpreted. */
  channel: string;
  /** True when the person reports having no working authenticator. Requires independent review. */
  lostAllAuthenticators: boolean;
}

export interface ReviewInput {
  caseId: string;
  reviewer: string;
  decision: 'approve' | 'deny';
  /** Reference to the review record kept outside HumanKey. */
  decisionRef: string;
}

export interface CompletionResult {
  caseId: string;
  accountId: string;
  previousEpoch: number;
  newEpoch: number;
  revokedCredentials: number;
  closedCeremonies: number;
}

const LIVE_STATES: ReadonlySet<RecoveryCaseRecord['state']> = new Set(['held', 'approved', 'appealed']);

type RecoveryEventKind = 'recovery.opened' | 'recovery.alert' | 'recovery.cancelled' | 'recovery.reviewed' | 'recovery.appealed' | 'recovery.completed' | 'credential.revoked';

export class RecoveryService {
  private readonly store: Store;
  private readonly clock: Clock;
  private readonly holdSeconds: number;
  private readonly random: RandomSource;

  constructor(options: RecoveryServiceOptions) {
    if (!Number.isSafeInteger(options.holdSeconds) || options.holdSeconds < 0) throw new Error('holdSeconds must be a non-negative integer');
    this.store = options.store;
    this.clock = options.clock;
    this.holdSeconds = options.holdSeconds;
    this.random = options.random ?? randomBytesOf;
  }

  async open(input: OpenRecoveryInput): Promise<RecoveryCaseRecord> {
    const now = this.clock.now();
    return this.store.transaction((tx) => {
      const account = tx.getAccount(input.accountId);
      if (!account) throw new RecoveryError('ACCOUNT_NOT_FOUND', 'unknown account');
      if (account.status === 'closed') throw new RecoveryError('ACCOUNT_CLOSED', 'account is closed');
      if (tx.listRecoveryCases(account.accountId).some((c) => LIVE_STATES.has(c.state))) {
        throw new RecoveryError('CASE_ALREADY_OPEN', 'a recovery case is already live for this account');
      }
      const recoveryCase: RecoveryCaseRecord = {
        caseId: newId('case', this.random),
        accountId: account.accountId,
        state: 'held',
        holdUntil: now + this.holdSeconds,
        reviewer: null,
        decisionRef: null,
        appealRef: null,
        channel: input.channel,
        lostAllAuthenticators: input.lostAllAuthenticators,
        requiresReview: input.lostAllAuthenticators,
        openedAt: now,
        completedEpoch: null,
      };
      tx.insertRecoveryCase(recoveryCase);
      tx.updateAccount(account.accountId, { status: 'suspended' });
      this.emit(tx, account.accountId, account.credentialEpoch, 'recovery.opened', now, {
        caseId: recoveryCase.caseId,
        holdUntil: recoveryCase.holdUntil,
        requiresReview: recoveryCase.requiresReview,
        channel: input.channel,
      });
      for (const credential of tx.listCredentials(account.accountId)) {
        if (credential.status !== 'active') continue;
        this.emit(tx, account.accountId, account.credentialEpoch, 'recovery.alert', now, {
          caseId: recoveryCase.caseId,
          credentialId: credential.credentialId,
          holdUntil: recoveryCase.holdUntil,
          canCancel: true,
        });
      }
      return recoveryCase;
    });
  }

  /** The owner (from any registered device) or a reviewer stops the case. Issuance resumes. */
  async cancel(input: { caseId: string; cancelledBy: 'owner' | 'reviewer' }): Promise<RecoveryCaseRecord> {
    const now = this.clock.now();
    return this.store.transaction((tx) => {
      const recoveryCase = this.requireCase(tx, input.caseId);
      if (!LIVE_STATES.has(recoveryCase.state)) throw new RecoveryError('INVALID_STATE', `cannot cancel a case in state ${recoveryCase.state}`);
      const updated = tx.updateRecoveryCase(recoveryCase.caseId, { state: 'cancelled' });
      const account = tx.updateAccount(recoveryCase.accountId, { status: 'active' });
      this.emit(tx, account.accountId, account.credentialEpoch, 'recovery.cancelled', now, { caseId: recoveryCase.caseId, cancelledBy: input.cancelledBy });
      return updated;
    });
  }

  /** Independent review. Denial is recorded and ends the suspension; the person may appeal. */
  async review(input: ReviewInput): Promise<RecoveryCaseRecord> {
    const now = this.clock.now();
    return this.store.transaction((tx) => {
      const recoveryCase = this.requireCase(tx, input.caseId);
      if (recoveryCase.state !== 'held' && recoveryCase.state !== 'appealed') {
        throw new RecoveryError('INVALID_STATE', `cannot review a case in state ${recoveryCase.state}`);
      }
      const state = input.decision === 'approve' ? 'approved' : 'denied';
      const updated = tx.updateRecoveryCase(recoveryCase.caseId, { state, reviewer: input.reviewer, decisionRef: input.decisionRef });
      let epoch = tx.getAccount(recoveryCase.accountId)!.credentialEpoch;
      if (state === 'denied') epoch = tx.updateAccount(recoveryCase.accountId, { status: 'active' }).credentialEpoch;
      this.emit(tx, recoveryCase.accountId, epoch, 'recovery.reviewed', now, { caseId: recoveryCase.caseId, decision: input.decision, decisionRef: input.decisionRef });
      return updated;
    });
  }

  /** Reopens a denied case for another review. Issuance is suspended again while it is live. */
  async appeal(input: { caseId: string; appealRef: string }): Promise<RecoveryCaseRecord> {
    const now = this.clock.now();
    return this.store.transaction((tx) => {
      const recoveryCase = this.requireCase(tx, input.caseId);
      if (recoveryCase.state !== 'denied') throw new RecoveryError('INVALID_STATE', 'only a denied case can be appealed');
      const updated = tx.updateRecoveryCase(recoveryCase.caseId, { state: 'appealed', appealRef: input.appealRef });
      const account = tx.updateAccount(recoveryCase.accountId, { status: 'suspended' });
      this.emit(tx, account.accountId, account.credentialEpoch, 'recovery.appealed', now, { caseId: recoveryCase.caseId, appealRef: input.appealRef });
      return updated;
    });
  }

  /**
   * Rotates the account: revoke all credentials, increment the epoch, close
   * pending ceremonies, emit the revocation event. Atomic. Requires the hold to
   * have passed and, for lost-all-authenticator cases, an approving review.
   */
  async complete(input: { caseId: string }): Promise<CompletionResult> {
    const now = this.clock.now();
    return this.store.transaction((tx) => {
      const recoveryCase = this.requireCase(tx, input.caseId);
      if (recoveryCase.state === 'held' && recoveryCase.requiresReview) throw new RecoveryError('REVIEW_REQUIRED', 'independent review is required before completion');
      if (recoveryCase.state !== 'held' && recoveryCase.state !== 'approved') throw new RecoveryError('INVALID_STATE', `cannot complete a case in state ${recoveryCase.state}`);
      if (now < recoveryCase.holdUntil) throw new RecoveryError('HOLD_ACTIVE', 'the hold period has not elapsed');
      const account = tx.getAccount(recoveryCase.accountId);
      if (!account) throw new RecoveryError('ACCOUNT_NOT_FOUND', 'unknown account');
      const previousEpoch = account.credentialEpoch;
      const newEpoch = previousEpoch + 1;

      let revokedCredentials = 0;
      for (const credential of tx.listCredentials(account.accountId)) {
        if (credential.status !== 'active') continue;
        tx.updateCredential(credential.credentialId, { status: 'revoked', revokedAt: now });
        revokedCredentials += 1;
      }
      let closedCeremonies = 0;
      for (const ceremony of tx.listCeremonies({ accountId: account.accountId, status: 'pending' })) {
        tx.updateCeremony(ceremony.ceremonyId, { status: 'closed', consumedAt: now });
        closedCeremonies += 1;
      }
      tx.updateAccount(account.accountId, { credentialEpoch: newEpoch, status: 'active' });
      tx.updateRecoveryCase(recoveryCase.caseId, { state: 'completed', completedEpoch: newEpoch });
      this.emit(tx, account.accountId, newEpoch, 'credential.revoked', now, { caseId: recoveryCase.caseId, previousEpoch, newEpoch, revokedCredentials });
      this.emit(tx, account.accountId, newEpoch, 'recovery.completed', now, { caseId: recoveryCase.caseId, newEpoch, closedCeremonies });
      return { caseId: recoveryCase.caseId, accountId: account.accountId, previousEpoch, newEpoch, revokedCredentials, closedCeremonies };
    });
  }

  private requireCase(tx: Transaction, caseId: string): RecoveryCaseRecord {
    const recoveryCase = tx.getRecoveryCase(caseId);
    if (!recoveryCase) throw new RecoveryError('CASE_NOT_FOUND', 'unknown recovery case');
    return recoveryCase;
  }

  private emit(tx: Transaction, accountId: string, epoch: number, eventKind: RecoveryEventKind, now: number, payload: Record<string, string | number | boolean | null>): void {
    tx.insertOutboxEvent({ eventId: newId('evt', this.random), accountId, epoch, eventKind, payload, deliveryState: 'pending', createdAt: now, deliveredAt: null });
  }
}
