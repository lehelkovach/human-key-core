import test from 'node:test';
import assert from 'node:assert/strict';
import { TestAuthenticator } from '../src/authenticators/test-authenticator.js';
import { StatusService } from '../src/status.js';
import { codeOf, enrollNewAccount, makeLab } from './harness.js';

test('status answers only authorized verifiers, by subject, never by account', async () => {
  const lab = makeLab();
  const enrolled = await enrollNewAccount(lab, new TestAuthenticator({ seed: 'phone' }));
  const subject = await lab.service.resolveSubject(enrolled.accountId, 'coop-a');
  const status = new StatusService({ store: lab.store, authorizedVerifiers: ['keychain'] });

  assert.deepEqual(await status.status('keychain', subject, 'coop-a'), { epoch: 1, active: true });
  assert.equal(await codeOf(status.status('stranger', subject, 'coop-a')), 'VERIFIER_NOT_AUTHORIZED');
  assert.equal(await codeOf(status.status('keychain', subject, 'coop-b')), 'SUBJECT_UNKNOWN');
  assert.equal(await codeOf(status.status('keychain', enrolled.accountId, 'coop-a')), 'SUBJECT_UNKNOWN');
  assert.throws(() => status.authorize('stranger'), (e: unknown) => (e as { code: string }).code === 'VERIFIER_NOT_AUTHORIZED');

  const bound = status.authorize('keychain');
  await lab.store.transaction((tx) => void tx.updateAccount(enrolled.accountId, { status: 'suspended', credentialEpoch: 3 }));
  assert.deepEqual(await bound(subject, 'coop-a'), { epoch: 3, active: false });
});
