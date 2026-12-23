// Strict parsing of civic-lab/0.1 actions (INTEGRATION-PROFILE §Contract fixture).
//
// Exact keys, exact types, no coercion, no extra fields. Fixture identifiers are
// nonempty printable ASCII. Times are integer Unix seconds with a lifetime of
// 1–120 seconds. An action is valid at `now` when issuedAt <= now < expiresAt.
// ballot.cast is a human write with a choice; explanation.read is a read of a
// public resource and never carries subject or choice.

import { HumanKeyError } from './errors.js';

export const PROFILE = 'civic-lab/0.1' as const;
export const BALLOT_CHOICES = ['yes', 'no', 'abstain'] as const;
export const ACTOR_KINDS = ['human', 'agent'] as const;
export const MIN_LIFETIME_SECONDS = 1;
export const MAX_LIFETIME_SECONDS = 120;

export type BallotChoice = (typeof BALLOT_CHOICES)[number];
export type ActorKind = (typeof ACTOR_KINDS)[number];

export interface ActionBase {
  profile: typeof PROFILE;
  request: string;
  aud: string;
  polity: string;
  actorKind: ActorKind;
  issuedAt: number;
  expiresAt: number;
}

export interface BallotCastAction extends ActionBase {
  action: 'ballot.cast';
  actorKind: 'human';
  subject: string;
  motion: string;
  charter: string;
  franchise: string;
  deliberation: string;
  choice: BallotChoice;
}

export interface ExplanationReadAction extends ActionBase {
  action: 'explanation.read';
  resource: string;
}

export type Action = BallotCastAction | ExplanationReadAction;
export type ActionKind = Action['action'];

export type ActionParseCode = 'INVALID_SCHEMA' | 'UNKNOWN_ACTION' | 'INVALID_LIFETIME' | 'NOT_YET_VALID' | 'EXPIRED';

export class ActionParseError extends HumanKeyError<ActionParseCode> {
  readonly field: string | undefined;
  constructor(code: ActionParseCode, message: string, field?: string) {
    super(code, field ? `${message} (field: ${field})` : message);
    this.field = field;
  }
}

const BASE_KEYS = ['profile', 'request', 'aud', 'polity', 'action', 'actorKind', 'issuedAt', 'expiresAt'] as const;
const BALLOT_KEYS = [...BASE_KEYS, 'subject', 'motion', 'charter', 'franchise', 'deliberation', 'choice'] as const;
const READ_KEYS = [...BASE_KEYS, 'resource'] as const;

const IDENTIFIER = /^[\x21-\x7e]{1,256}$/;

/** Structural parse only (keys, types, allowed values, lifetime). Use `checkActionWindow` for time. */
export function parseAction(input: unknown): Action {
  if (typeof input !== 'object' || input === null || Array.isArray(input)) {
    throw new ActionParseError('INVALID_SCHEMA', 'action must be a JSON object');
  }
  const record = input as Record<string, unknown>;
  const action = record['action'];
  if (action === 'ballot.cast') {
    requireExactKeys(record, BALLOT_KEYS);
    const base = parseBase(record);
    if (base.actorKind !== 'human') {
      throw new ActionParseError('INVALID_SCHEMA', 'ballot.cast requires actorKind "human"', 'actorKind');
    }
    const choice = record['choice'];
    if (!isOneOf(choice, BALLOT_CHOICES)) {
      throw new ActionParseError('INVALID_SCHEMA', 'choice must be yes, no or abstain', 'choice');
    }
    return {
      ...base,
      action: 'ballot.cast',
      actorKind: 'human',
      subject: identifier(record, 'subject'),
      motion: identifier(record, 'motion'),
      charter: identifier(record, 'charter'),
      franchise: identifier(record, 'franchise'),
      deliberation: identifier(record, 'deliberation'),
      choice,
    };
  }
  if (action === 'explanation.read') {
    requireExactKeys(record, READ_KEYS);
    const base = parseBase(record);
    return { ...base, action: 'explanation.read', resource: identifier(record, 'resource') };
  }
  if (typeof action !== 'string') {
    throw new ActionParseError('INVALID_SCHEMA', 'action must be a string', 'action');
  }
  throw new ActionParseError('UNKNOWN_ACTION', 'unknown action', 'action');
}

/** Enforces issuedAt <= now < expiresAt. */
export function checkActionWindow(action: Pick<Action, 'issuedAt' | 'expiresAt'>, now: number): void {
  if (!Number.isSafeInteger(now)) throw new ActionParseError('INVALID_SCHEMA', 'now must be an integer');
  if (now < action.issuedAt) throw new ActionParseError('NOT_YET_VALID', 'action is not yet valid');
  if (now >= action.expiresAt) throw new ActionParseError('EXPIRED', 'action has expired');
}

/** Structural parse plus validity at `now`. */
export function parseActionAt(input: unknown, now: number): Action {
  const action = parseAction(input);
  checkActionWindow(action, now);
  return action;
}

function parseBase(record: Record<string, unknown>): Omit<ActionBase, never> {
  if (record['profile'] !== PROFILE) {
    throw new ActionParseError('INVALID_SCHEMA', 'unsupported profile', 'profile');
  }
  const actorKind = record['actorKind'];
  if (!isOneOf(actorKind, ACTOR_KINDS)) {
    throw new ActionParseError('INVALID_SCHEMA', 'actorKind must be human or agent', 'actorKind');
  }
  const issuedAt = integer(record, 'issuedAt');
  const expiresAt = integer(record, 'expiresAt');
  const lifetime = expiresAt - issuedAt;
  if (lifetime < MIN_LIFETIME_SECONDS || lifetime > MAX_LIFETIME_SECONDS) {
    throw new ActionParseError('INVALID_LIFETIME', `lifetime must be ${MIN_LIFETIME_SECONDS}-${MAX_LIFETIME_SECONDS} seconds`);
  }
  return {
    profile: PROFILE,
    request: identifier(record, 'request'),
    aud: identifier(record, 'aud'),
    polity: identifier(record, 'polity'),
    actorKind,
    issuedAt,
    expiresAt,
  };
}

function requireExactKeys(record: Record<string, unknown>, allowed: readonly string[]): void {
  const present = Object.keys(record);
  for (const key of present) {
    if (!allowed.includes(key)) throw new ActionParseError('INVALID_SCHEMA', 'unknown property', key);
  }
  for (const key of allowed) {
    if (!Object.prototype.hasOwnProperty.call(record, key)) {
      throw new ActionParseError('INVALID_SCHEMA', 'missing property', key);
    }
  }
}

function identifier(record: Record<string, unknown>, key: string): string {
  const value = record[key];
  if (typeof value !== 'string' || !IDENTIFIER.test(value)) {
    throw new ActionParseError('INVALID_SCHEMA', 'expected a nonempty printable ASCII identifier', key);
  }
  return value;
}

function integer(record: Record<string, unknown>, key: string): number {
  const value = record[key];
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) {
    throw new ActionParseError('INVALID_SCHEMA', 'expected a non-negative integer', key);
  }
  return value;
}

function isOneOf<T extends string>(value: unknown, allowed: readonly T[]): value is T {
  return typeof value === 'string' && (allowed as readonly string[]).includes(value);
}
