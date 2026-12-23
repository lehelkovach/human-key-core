import test from 'node:test';
import assert from 'node:assert/strict';
import { parseAction, parseActionAt, checkActionWindow, ActionParseError } from '../src/core/records.js';
import { loadVectors } from './vectors.js';

const vectors = loadVectors();
const NOW = vectors.now; // 1800000060
const ballot = vectors.vectors.find((v) => v.name === 'ballot-cast-positive')!.action;
const read = vectors.vectors.find((v) => v.name === 'explanation-read-positive')!.action;

function code(fn: () => unknown): string {
  try {
    fn();
  } catch (error) {
    if (error instanceof ActionParseError) return error.code;
    throw error;
  }
  return 'OK';
}

test('parses the positive ballot.cast vector at now', () => {
  const parsed = parseActionAt(ballot, NOW);
  assert.equal(parsed.action, 'ballot.cast');
  if (parsed.action === 'ballot.cast') {
    assert.equal(parsed.choice, 'yes');
    assert.equal(parsed.subject, 'member-b');
  }
  assert.deepEqual(parsed, ballot);
});

test('parses the positive explanation.read vector at now', () => {
  const parsed = parseActionAt(read, NOW);
  assert.equal(parsed.action, 'explanation.read');
  assert.deepEqual(parsed, read);
});

test('rejects non-objects', () => {
  for (const bad of [null, undefined, 'x', 1, [], true]) {
    assert.equal(code(() => parseAction(bad)), 'INVALID_SCHEMA');
  }
});

test('rejects unknown property and missing property', () => {
  assert.equal(code(() => parseAction({ ...ballot, extra: 1 })), 'INVALID_SCHEMA');
  const { motion: _omit, ...missing } = ballot;
  assert.equal(code(() => parseAction(missing)), 'INVALID_SCHEMA');
});

test('rejects unknown profile and unknown action', () => {
  assert.equal(code(() => parseAction({ ...ballot, profile: 'civic-lab/0.2' })), 'INVALID_SCHEMA');
  assert.equal(code(() => parseAction({ ...ballot, action: 'ballot.delete' })), 'UNKNOWN_ACTION');
  assert.equal(code(() => parseAction({ ...ballot, action: 7 })), 'INVALID_SCHEMA');
});

test('rejects wrong types and coercible values', () => {
  assert.equal(code(() => parseAction({ ...ballot, issuedAt: '1800000000' })), 'INVALID_SCHEMA');
  assert.equal(code(() => parseAction({ ...ballot, issuedAt: 1800000000.5 })), 'INVALID_SCHEMA');
  assert.equal(code(() => parseAction({ ...ballot, request: '' })), 'INVALID_SCHEMA');
  assert.equal(code(() => parseAction({ ...ballot, request: 'req 007' })), 'INVALID_SCHEMA');
  assert.equal(code(() => parseAction({ ...ballot, polity: 'coop-\u00e9' })), 'INVALID_SCHEMA');
  assert.equal(code(() => parseAction({ ...ballot, aud: 42 })), 'INVALID_SCHEMA');
});

test('rejects disallowed choice and non-human ballot', () => {
  assert.equal(code(() => parseAction({ ...ballot, choice: 'maybe' })), 'INVALID_SCHEMA');
  assert.equal(code(() => parseAction({ ...ballot, choice: 'YES' })), 'INVALID_SCHEMA');
  assert.equal(code(() => parseAction({ ...ballot, actorKind: 'agent' })), 'INVALID_SCHEMA');
  assert.equal(code(() => parseAction({ ...ballot, actorKind: 'robot' })), 'INVALID_SCHEMA');
});

test('explanation.read never carries subject or choice', () => {
  assert.equal(code(() => parseAction({ ...read, subject: 'member-b' })), 'INVALID_SCHEMA');
  assert.equal(code(() => parseAction({ ...read, choice: 'yes' })), 'INVALID_SCHEMA');
  assert.equal(code(() => parseAction({ ...read, actorKind: 'human' })), 'OK');
});

test('enforces lifetime 1-120 seconds', () => {
  assert.equal(code(() => parseAction({ ...ballot, expiresAt: ballot['issuedAt'] })), 'INVALID_LIFETIME');
  assert.equal(code(() => parseAction({ ...ballot, expiresAt: (ballot['issuedAt'] as number) - 1 })), 'INVALID_LIFETIME');
  assert.equal(code(() => parseAction({ ...ballot, expiresAt: (ballot['issuedAt'] as number) + 121 })), 'INVALID_LIFETIME');
  assert.equal(code(() => parseAction({ ...ballot, expiresAt: (ballot['issuedAt'] as number) + 1 })), 'OK');
  assert.equal(code(() => parseAction({ ...ballot, expiresAt: (ballot['issuedAt'] as number) + 120 })), 'OK');
});

test('enforces issuedAt <= now < expiresAt', () => {
  const parsed = parseAction(ballot);
  assert.equal(code(() => checkActionWindow(parsed, parsed.issuedAt)), 'OK');
  assert.equal(code(() => checkActionWindow(parsed, parsed.issuedAt - 1)), 'NOT_YET_VALID');
  assert.equal(code(() => checkActionWindow(parsed, parsed.expiresAt - 1)), 'OK');
  assert.equal(code(() => checkActionWindow(parsed, parsed.expiresAt)), 'EXPIRED');
  assert.equal(code(() => parseActionAt(ballot, parsed.expiresAt + 5)), 'EXPIRED');
});

test('error reports the offending field without the value', () => {
  try {
    parseAction({ ...ballot, choice: 'maybe' });
    assert.fail('expected throw');
  } catch (error) {
    assert.ok(error instanceof ActionParseError);
    assert.equal(error.field, 'choice');
    assert.ok(!error.message.includes('maybe'));
  }
});
