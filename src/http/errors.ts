// HTTP error type and the mapping from library error codes to status codes.
// Bodies are always { error: <code>, message }. Messages never carry private
// action data, account ids or credential ids beyond what the caller sent.

import { VerificationError } from '../authenticators/types.js';
import { CeremonyError } from '../core/ceremony.js';
import { HumanKeyError } from '../core/errors.js';
import { ActionParseError } from '../core/records.js';
import { RecoveryError } from '../core/recovery.js';
import { StoreError } from '../core/store.js';
import { StatusError } from '../status.js';

export class HttpError extends Error {
  readonly status: number;
  readonly code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = 'HttpError';
    this.status = status;
    this.code = code;
  }
}

export function badRequest(message: string, code = 'BAD_REQUEST'): HttpError {
  return new HttpError(400, code, message);
}

const CEREMONY_STATUS: Record<CeremonyError['code'], number> = {
  CEREMONY_NOT_FOUND: 404,
  ACCOUNT_NOT_FOUND: 404,
  REQUEST_NOT_FOUND: 404,
  UNKNOWN_CREDENTIAL: 404,
  SESSION_MISMATCH: 403,
  NOT_AUTHORIZED: 403,
  CEREMONY_CONSUMED: 409,
  CEREMONY_CANCELLED: 409,
  CEREMONY_CLOSED: 409,
  CEREMONY_EXPIRED: 410,
  STALE_EPOCH: 409,
  ACCOUNT_SUSPENDED: 409,
  ACCOUNT_CLOSED: 409,
  NO_ACTIVE_CREDENTIAL: 409,
  CREDENTIAL_REVOKED: 409,
  CREDENTIAL_REASSIGNMENT: 409,
  WRONG_CEREMONY_TYPE: 400,
  PURPOSE_MISMATCH: 400,
  HUMAN_REQUIRED: 400,
  SUBJECT_MISMATCH: 400,
  BINDING_MISMATCH: 409,
};

const RECOVERY_STATUS: Record<RecoveryError['code'], number> = {
  ACCOUNT_NOT_FOUND: 404,
  CASE_NOT_FOUND: 404,
  ACCOUNT_CLOSED: 409,
  CASE_ALREADY_OPEN: 409,
  INVALID_STATE: 409,
  HOLD_ACTIVE: 409,
  REVIEW_REQUIRED: 409,
};

/** Maps any thrown value to an HttpError. Unknown errors become an opaque 500. */
export function toHttpError(error: unknown): HttpError {
  if (error instanceof HttpError) return error;
  if (error instanceof CeremonyError) return new HttpError(CEREMONY_STATUS[error.code] ?? 400, error.code, error.message);
  if (error instanceof RecoveryError) return new HttpError(RECOVERY_STATUS[error.code] ?? 409, error.code, error.message);
  if (error instanceof StatusError) return new HttpError(error.code === 'SUBJECT_UNKNOWN' ? 404 : 403, error.code, error.message);
  if (error instanceof VerificationError) return new HttpError(400, error.code, error.message);
  if (error instanceof ActionParseError) return new HttpError(400, error.code, error.message);
  if (error instanceof StoreError) return new HttpError(500, 'STORE_ERROR', 'storage failure');
  if (error instanceof HumanKeyError) return new HttpError(400, error.code, error.message);
  return new HttpError(500, 'INTERNAL', 'internal error');
}
