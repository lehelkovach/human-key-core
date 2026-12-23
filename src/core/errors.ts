/**
 * Every failure this library reports carries a stable `code` so callers can map
 * it to a profile result (INVALID_SCHEMA, BINDING_MISMATCH, WRONG_SCOPE, EXPIRED,
 * REVOKED, ...) without parsing messages. Messages never include private action
 * data, credential ids or account ids.
 */
export class HumanKeyError<Code extends string = string> extends Error {
  readonly code: Code;
  constructor(code: Code, message: string) {
    super(message);
    this.name = new.target.name;
    this.code = code;
  }
}

export function isHumanKeyError(error: unknown, code?: string): error is HumanKeyError {
  return error instanceof HumanKeyError && (code === undefined || error.code === code);
}
