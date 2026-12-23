// Private records (BUILD-HANDOFF §Modules and storage) and the transactional
// store interface they live behind. The SQL implementation is a follow-up; the
// in-memory implementation here is what the acceptance tests run against.
//
// Everything in these records is private to HumanKey. Nothing here is ever
// returned to a relying party: receipts carry only the per-polity subject.

import { HumanKeyError } from './errors.js';

export type AccountStatus = 'active' | 'suspended' | 'closed';

export interface AccountRecord {
  accountId: string;
  status: AccountStatus;
  credentialEpoch: number;
  createdAt: number;
  /** WebAuthn user handle (base64url, random, no PII). */
  userHandle: string;
}

export type CredentialStatus = 'active' | 'revoked';

export interface CredentialRecord {
  credentialId: string; // base64url
  accountId: string;
  /** base64url raw public key: 32 bytes (Ed25519) or the 65-byte uncompressed P-256 point. */
  publicKey: string;
  algorithm: number; // COSE algorithm identifier; -8 = EdDSA, -7 = ES256
  /** Authenticator model identifier (lowercase hex, 32 chars) as attested at enrollment; null when unknown. */
  aaguid: string | null;
  /** Last signature counter seen; must increase on every assertion from an authenticator that counts. */
  signCount: number;
  backupEligible: boolean;
  backupState: boolean;
  status: CredentialStatus;
  /** credential_epoch of the account when this credential was enrolled. */
  epoch: number;
  createdAt: number;
  revokedAt: number | null;
}

export interface BindingRecord {
  accountId: string;
  polity: string;
  subject: string; // random opaque per (account, polity)
  createdAt: number;
}

export type CeremonyKind = 'enrollment' | 'approval' | 'sign-in';
export type CeremonyStatus = 'pending' | 'completed' | 'failed' | 'cancelled' | 'closed';

export interface CeremonyRecord {
  ceremonyId: string;
  kind: CeremonyKind;
  /** Account the ceremony is for; null for a new-account enrollment until it finishes. */
  accountId: string | null;
  request: string | null;
  purpose: string;
  session: string;
  challenge: string; // base64url
  actionDigest: string | null;
  subject: string | null;
  polity: string | null;
  /** Account epoch the ceremony was bound to; null for a new account. */
  epoch: number | null;
  /** WebAuthn user handle (base64url) for enrollment ceremonies. */
  userHandle: string | null;
  expiresAt: number;
  consumedAt: number | null;
  status: CeremonyStatus;
  createdAt: number;
}

export type RecoveryState = 'held' | 'approved' | 'denied' | 'appealed' | 'cancelled' | 'completed';

export interface RecoveryCaseRecord {
  caseId: string;
  accountId: string;
  state: RecoveryState;
  holdUntil: number;
  reviewer: string | null;
  decisionRef: string | null;
  appealRef: string | null;
  channel: string;
  lostAllAuthenticators: boolean;
  requiresReview: boolean;
  openedAt: number;
  /** Epoch the account moved to when this case completed; null until then. */
  completedEpoch: number | null;
}

export type OutboxEventKind =
  | 'receipt.issued'
  | 'credential.enrolled'
  | 'credential.revoked'
  | 'credential.counter_anomaly'
  | 'recovery.opened'
  | 'recovery.alert'
  | 'recovery.cancelled'
  | 'recovery.reviewed'
  | 'recovery.appealed'
  | 'recovery.completed';

export type DeliveryState = 'pending' | 'delivered';

export interface OutboxRecord {
  eventId: string;
  accountId: string;
  epoch: number;
  eventKind: OutboxEventKind;
  payload: Record<string, string | number | boolean | null>;
  deliveryState: DeliveryState;
  createdAt: number;
  deliveredAt: number | null;
}

export type StoreErrorCode = 'DUPLICATE_KEY' | 'NOT_FOUND' | 'ACCOUNT_ID_REUSED';

export class StoreError extends HumanKeyError<StoreErrorCode> {}

export interface CeremonyFilter {
  accountId?: string;
  status?: CeremonyStatus;
  kind?: CeremonyKind;
}

export interface OutboxFilter {
  accountId?: string;
  eventKind?: OutboxEventKind;
  deliveryState?: DeliveryState;
}

/**
 * All reads and writes happen inside a Transaction. An implementation must make
 * `fn` atomic: either every write commits or none does, and the unique
 * constraints below hold at commit time.
 */
export interface Transaction {
  insertAccount(account: AccountRecord): void;
  getAccount(accountId: string): AccountRecord | undefined;
  updateAccount(accountId: string, patch: Partial<Omit<AccountRecord, 'accountId' | 'createdAt'>>): AccountRecord;

  insertCredential(credential: CredentialRecord): void;
  getCredential(credentialId: string): CredentialRecord | undefined;
  listCredentials(accountId: string): CredentialRecord[];
  updateCredential(credentialId: string, patch: Partial<Omit<CredentialRecord, 'credentialId' | 'accountId'>>): CredentialRecord;

  insertBinding(binding: BindingRecord): void;
  getBinding(accountId: string, polity: string): BindingRecord | undefined;
  getBindingBySubject(polity: string, subject: string): BindingRecord | undefined;
  listBindings(accountId: string): BindingRecord[];

  insertCeremony(ceremony: CeremonyRecord): void;
  getCeremony(ceremonyId: string): CeremonyRecord | undefined;
  updateCeremony(ceremonyId: string, patch: Partial<Omit<CeremonyRecord, 'ceremonyId' | 'kind' | 'createdAt'>>): CeremonyRecord;
  listCeremonies(filter?: CeremonyFilter): CeremonyRecord[];

  insertRecoveryCase(recoveryCase: RecoveryCaseRecord): void;
  getRecoveryCase(caseId: string): RecoveryCaseRecord | undefined;
  updateRecoveryCase(caseId: string, patch: Partial<Omit<RecoveryCaseRecord, 'caseId' | 'accountId' | 'openedAt'>>): RecoveryCaseRecord;
  listRecoveryCases(accountId: string): RecoveryCaseRecord[];

  insertOutboxEvent(event: OutboxRecord): void;
  getOutboxEvent(eventId: string): OutboxRecord | undefined;
  listOutbox(filter?: OutboxFilter): OutboxRecord[];
  /** Idempotent: returns true the first time an event is marked delivered, false afterwards. */
  markDelivered(eventId: string, deliveredAt: number): boolean;
}

export interface Store {
  transaction<T>(fn: (tx: Transaction) => Promise<T> | T): Promise<T>;
}

interface State {
  accounts: Map<string, AccountRecord>;
  /** Every account id ever inserted. Ids are never recycled, even after closure. */
  issuedAccountIds: Set<string>;
  credentials: Map<string, CredentialRecord>;
  bindings: Map<string, BindingRecord>; // key: accountId \0 polity
  bindingsBySubject: Map<string, string>; // key: polity \0 subject -> binding key
  ceremonies: Map<string, CeremonyRecord>;
  recoveryCases: Map<string, RecoveryCaseRecord>;
  outbox: Map<string, OutboxRecord>;
  outboxOrder: string[];
}

const SEP = '\u0000';

/**
 * In-memory Store. Transactions are serialized (one at a time) and operate on a
 * copy of the state that is committed only when `fn` resolves, so a throw rolls
 * everything back and concurrent callers observe each other's commits in
 * order. Adequate for tests and the demo; not durable.
 */
export class InMemoryStore implements Store {
  private state: State = emptyState();
  private queue: Promise<unknown> = Promise.resolve();

  transaction<T>(fn: (tx: Transaction) => Promise<T> | T): Promise<T> {
    const run = async (): Promise<T> => {
      const working = structuredClone(this.state);
      const tx = new InMemoryTransaction(working);
      const result = await fn(tx);
      tx.close();
      this.state = working;
      return result;
    };
    const next = this.queue.then(run, run);
    this.queue = next.catch(() => undefined);
    return next;
  }
}

function emptyState(): State {
  return {
    accounts: new Map(),
    issuedAccountIds: new Set(),
    credentials: new Map(),
    bindings: new Map(),
    bindingsBySubject: new Map(),
    ceremonies: new Map(),
    recoveryCases: new Map(),
    outbox: new Map(),
    outboxOrder: [],
  };
}

class InMemoryTransaction implements Transaction {
  private open = true;
  constructor(private readonly s: State) {}

  close(): void {
    this.open = false;
  }

  private guard(): void {
    if (!this.open) throw new Error('transaction is no longer open');
  }

  // accounts
  insertAccount(account: AccountRecord): void {
    this.guard();
    if (this.s.issuedAccountIds.has(account.accountId)) {
      throw new StoreError('ACCOUNT_ID_REUSED', 'account id was already issued');
    }
    this.s.issuedAccountIds.add(account.accountId);
    this.s.accounts.set(account.accountId, clone(account));
  }
  getAccount(accountId: string): AccountRecord | undefined {
    this.guard();
    return clone(this.s.accounts.get(accountId));
  }
  updateAccount(accountId: string, patch: Partial<Omit<AccountRecord, 'accountId' | 'createdAt'>>): AccountRecord {
    this.guard();
    const current = this.s.accounts.get(accountId);
    if (!current) throw new StoreError('NOT_FOUND', 'account not found');
    const updated = { ...current, ...clone(patch), accountId, createdAt: current.createdAt };
    this.s.accounts.set(accountId, updated);
    return clone(updated);
  }

  // credentials
  insertCredential(credential: CredentialRecord): void {
    this.guard();
    if (this.s.credentials.has(credential.credentialId)) {
      throw new StoreError('DUPLICATE_KEY', 'credential id already exists');
    }
    if (!this.s.accounts.has(credential.accountId)) throw new StoreError('NOT_FOUND', 'account not found');
    this.s.credentials.set(credential.credentialId, clone(credential));
  }
  getCredential(credentialId: string): CredentialRecord | undefined {
    this.guard();
    return clone(this.s.credentials.get(credentialId));
  }
  listCredentials(accountId: string): CredentialRecord[] {
    this.guard();
    return [...this.s.credentials.values()].filter((c) => c.accountId === accountId).map((c) => clone(c));
  }
  updateCredential(credentialId: string, patch: Partial<Omit<CredentialRecord, 'credentialId' | 'accountId'>>): CredentialRecord {
    this.guard();
    const current = this.s.credentials.get(credentialId);
    if (!current) throw new StoreError('NOT_FOUND', 'credential not found');
    const updated = { ...current, ...clone(patch), credentialId, accountId: current.accountId };
    this.s.credentials.set(credentialId, updated);
    return clone(updated);
  }

  // bindings
  insertBinding(binding: BindingRecord): void {
    this.guard();
    const key = binding.accountId + SEP + binding.polity;
    const subjectKey = binding.polity + SEP + binding.subject;
    if (this.s.bindings.has(key)) throw new StoreError('DUPLICATE_KEY', 'binding exists for (account, polity)');
    if (this.s.bindingsBySubject.has(subjectKey)) throw new StoreError('DUPLICATE_KEY', 'binding exists for (polity, subject)');
    if (!this.s.accounts.has(binding.accountId)) throw new StoreError('NOT_FOUND', 'account not found');
    this.s.bindings.set(key, clone(binding));
    this.s.bindingsBySubject.set(subjectKey, key);
  }
  getBinding(accountId: string, polity: string): BindingRecord | undefined {
    this.guard();
    return clone(this.s.bindings.get(accountId + SEP + polity));
  }
  getBindingBySubject(polity: string, subject: string): BindingRecord | undefined {
    this.guard();
    const key = this.s.bindingsBySubject.get(polity + SEP + subject);
    return key === undefined ? undefined : clone(this.s.bindings.get(key));
  }
  listBindings(accountId: string): BindingRecord[] {
    this.guard();
    return [...this.s.bindings.values()].filter((b) => b.accountId === accountId).map((b) => clone(b));
  }

  // ceremonies
  insertCeremony(ceremony: CeremonyRecord): void {
    this.guard();
    if (this.s.ceremonies.has(ceremony.ceremonyId)) throw new StoreError('DUPLICATE_KEY', 'ceremony id already exists');
    this.s.ceremonies.set(ceremony.ceremonyId, clone(ceremony));
  }
  getCeremony(ceremonyId: string): CeremonyRecord | undefined {
    this.guard();
    return clone(this.s.ceremonies.get(ceremonyId));
  }
  updateCeremony(ceremonyId: string, patch: Partial<Omit<CeremonyRecord, 'ceremonyId' | 'kind' | 'createdAt'>>): CeremonyRecord {
    this.guard();
    const current = this.s.ceremonies.get(ceremonyId);
    if (!current) throw new StoreError('NOT_FOUND', 'ceremony not found');
    const updated = { ...current, ...clone(patch), ceremonyId, kind: current.kind, createdAt: current.createdAt };
    this.s.ceremonies.set(ceremonyId, updated);
    return clone(updated);
  }
  listCeremonies(filter: CeremonyFilter = {}): CeremonyRecord[] {
    this.guard();
    return [...this.s.ceremonies.values()]
      .filter(
        (c) =>
          (filter.accountId === undefined || c.accountId === filter.accountId) &&
          (filter.status === undefined || c.status === filter.status) &&
          (filter.kind === undefined || c.kind === filter.kind),
      )
      .map((c) => clone(c));
  }

  // recovery cases
  insertRecoveryCase(recoveryCase: RecoveryCaseRecord): void {
    this.guard();
    if (this.s.recoveryCases.has(recoveryCase.caseId)) throw new StoreError('DUPLICATE_KEY', 'case id already exists');
    if (!this.s.accounts.has(recoveryCase.accountId)) throw new StoreError('NOT_FOUND', 'account not found');
    this.s.recoveryCases.set(recoveryCase.caseId, clone(recoveryCase));
  }
  getRecoveryCase(caseId: string): RecoveryCaseRecord | undefined {
    this.guard();
    return clone(this.s.recoveryCases.get(caseId));
  }
  updateRecoveryCase(caseId: string, patch: Partial<Omit<RecoveryCaseRecord, 'caseId' | 'accountId' | 'openedAt'>>): RecoveryCaseRecord {
    this.guard();
    const current = this.s.recoveryCases.get(caseId);
    if (!current) throw new StoreError('NOT_FOUND', 'recovery case not found');
    const updated = { ...current, ...clone(patch), caseId, accountId: current.accountId, openedAt: current.openedAt };
    this.s.recoveryCases.set(caseId, updated);
    return clone(updated);
  }
  listRecoveryCases(accountId: string): RecoveryCaseRecord[] {
    this.guard();
    return [...this.s.recoveryCases.values()].filter((c) => c.accountId === accountId).map((c) => clone(c));
  }

  // outbox
  insertOutboxEvent(event: OutboxRecord): void {
    this.guard();
    if (this.s.outbox.has(event.eventId)) throw new StoreError('DUPLICATE_KEY', 'event id already exists');
    this.s.outbox.set(event.eventId, clone(event));
    this.s.outboxOrder.push(event.eventId);
  }
  getOutboxEvent(eventId: string): OutboxRecord | undefined {
    this.guard();
    return clone(this.s.outbox.get(eventId));
  }
  listOutbox(filter: OutboxFilter = {}): OutboxRecord[] {
    this.guard();
    return this.s.outboxOrder
      .map((id) => this.s.outbox.get(id)!)
      .filter(
        (e) =>
          (filter.accountId === undefined || e.accountId === filter.accountId) &&
          (filter.eventKind === undefined || e.eventKind === filter.eventKind) &&
          (filter.deliveryState === undefined || e.deliveryState === filter.deliveryState),
      )
      .map((e) => clone(e));
  }
  markDelivered(eventId: string, deliveredAt: number): boolean {
    this.guard();
    const current = this.s.outbox.get(eventId);
    if (!current) throw new StoreError('NOT_FOUND', 'event not found');
    if (current.deliveryState === 'delivered') return false;
    this.s.outbox.set(eventId, { ...current, deliveryState: 'delivered', deliveredAt });
    return true;
  }
}

function clone<T>(value: T): T {
  return value === undefined ? value : structuredClone(value);
}
