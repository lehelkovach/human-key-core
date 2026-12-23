// Private status(subject, polity) -> { epoch, active } for authorized verifiers
// only (BUILD-HANDOFF item 5). There is no public account lookup: the caller
// must present a verifier identity from the configured set, and the answer is
// keyed by the per-polity subject, never by account id.

import { HumanKeyError } from './core/errors.js';
import type { Store } from './core/store.js';

export type StatusErrorCode = 'VERIFIER_NOT_AUTHORIZED' | 'SUBJECT_UNKNOWN';

export class StatusError extends HumanKeyError<StatusErrorCode> {}

export interface SubjectStatus {
  epoch: number;
  active: boolean;
}

export interface StatusServiceOptions {
  store: Store;
  /** Identities (as established by the transport, e.g. mTLS or a service token id) allowed to ask. */
  authorizedVerifiers: Iterable<string>;
}

export type StatusFn = (subject: string, polity: string) => Promise<SubjectStatus>;

export class StatusService {
  private readonly store: Store;
  private readonly verifiers: Set<string>;

  constructor(options: StatusServiceOptions) {
    this.store = options.store;
    this.verifiers = new Set(options.authorizedVerifiers);
  }

  async status(verifierId: string, subject: string, polity: string): Promise<SubjectStatus> {
    if (!this.verifiers.has(verifierId)) throw new StatusError('VERIFIER_NOT_AUTHORIZED', 'verifier is not authorized for status lookups');
    return this.store.transaction((tx) => {
      const binding = tx.getBindingBySubject(polity, subject);
      const account = binding ? tx.getAccount(binding.accountId) : undefined;
      if (!binding || !account) throw new StatusError('SUBJECT_UNKNOWN', 'unknown subject for this polity');
      return { epoch: account.credentialEpoch, active: account.status === 'active' };
    });
  }

  /** Binds a verifier identity once and returns the handoff's status(subject, polity) signature. */
  authorize(verifierId: string): StatusFn {
    if (!this.verifiers.has(verifierId)) throw new StatusError('VERIFIER_NOT_AUTHORIZED', 'verifier is not authorized for status lookups');
    return (subject, polity) => this.status(verifierId, subject, polity);
  }
}
