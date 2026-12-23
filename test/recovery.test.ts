import test from 'node:test';
import assert from 'node:assert/strict';
import { TestAuthenticator } from '../src/authenticators/test-authenticator.js';
import { RecoveryService } from '../src/core/recovery.js';
import { checkReceiptStatus, verifyControllerReceipt } from '../src/core/receipt.js';
import { StatusService } from '../src/status.js';
import { base64urlDecode } from '../src/util/base64url.js';
import { approve, ballotFor, codeOf, enrollAdditional, enrollNewAccount, makeLab, NOW, ORIGIN, RP_ID, type Lab } from './harness.js';

const HOLD = 72 * 3600;

function recoveryFor(lab: Lab) {
  return new RecoveryService({ store: lab.store, clock: lab.clock, holdSeconds: HOLD });
}

test('opening a case suspends issuance, alerts every authenticator and the owner can stop it', async () => {
  const lab = makeLab();
  const recovery = recoveryFor(lab);
  const phone = new TestAuthenticator({ seed: 'phone' });
  const laptop = new TestAuthenticator({ seed: 'laptop' });
  const enrolled = await enrollNewAccount(lab, phone);
  await enrollAdditional(lab, laptop, enrolled.accountId, { kind: 'authenticated-session' });
  const subject = await lab.service.resolveSubject(enrolled.accountId, 'coop-a');
  const status = new StatusService({ store: lab.store, authorizedVerifiers: ['keychain'] });

  const opened = await recovery.open({ accountId: enrolled.accountId, channel: 'recovery-form', lostAllAuthenticators: false });
  assert.equal(opened.state, 'held');
  assert.equal(opened.holdUntil, NOW + HOLD);
  assert.equal(opened.requiresReview, false);

  const alerts = await lab.store.transaction((tx) => tx.listOutbox({ eventKind: 'recovery.alert' }));
  assert.equal(alerts.length, 2);
  assert.deepEqual(alerts.map((a) => a.payload['credentialId']).sort(), [enrolled.credentialId, ...laptop.credentialIds()].sort());
  assert.ok(alerts.every((a) => a.deliveryState === 'pending'));

  assert.equal(await codeOf(approve(lab, phone, { accountId: enrolled.accountId, action: ballotFor(subject) })), 'ACCOUNT_SUSPENDED');
  assert.deepEqual(await status.status('keychain', subject, 'coop-a'), { epoch: 1, active: false });
  assert.equal(await codeOf(recovery.open({ accountId: enrolled.accountId, channel: 'recovery-form', lostAllAuthenticators: false })), 'CASE_ALREADY_OPEN');

  await recovery.cancel({ caseId: opened.caseId, cancelledBy: 'owner' });
  assert.deepEqual(await status.status('keychain', subject, 'coop-a'), { epoch: 1, active: true });
  assert.equal(await codeOf(approve(lab, phone, { accountId: enrolled.accountId, action: ballotFor(subject) })), 'OK');
  assert.equal(await codeOf(recovery.cancel({ caseId: opened.caseId, cancelledBy: 'owner' })), 'INVALID_STATE');
  assert.equal(await codeOf(recovery.complete({ caseId: opened.caseId })), 'INVALID_STATE');
});

test('completion needs the hold to pass and, for lost-all-devices, an approving review', async () => {
  const lab = makeLab();
  const recovery = recoveryFor(lab);
  const phone = new TestAuthenticator({ seed: 'phone' });
  const enrolled = await enrollNewAccount(lab, phone);
  const opened = await recovery.open({ accountId: enrolled.accountId, channel: 'support-desk', lostAllAuthenticators: true });
  assert.equal(await codeOf(recovery.complete({ caseId: opened.caseId })), 'REVIEW_REQUIRED');
  await recovery.review({ caseId: opened.caseId, reviewer: 'reviewer-1', decision: 'approve', decisionRef: 'review-42' });
  assert.equal(await codeOf(recovery.complete({ caseId: opened.caseId })), 'HOLD_ACTIVE');
  lab.clock.advance(HOLD - 1);
  assert.equal(await codeOf(recovery.complete({ caseId: opened.caseId })), 'HOLD_ACTIVE');
  lab.clock.advance(1);
  const result = await recovery.complete({ caseId: opened.caseId });
  assert.equal(result.previousEpoch, 1);
  assert.equal(result.newEpoch, 2);
  assert.equal(result.revokedCredentials, 1);
  assert.equal(await codeOf(recovery.complete({ caseId: opened.caseId })), 'INVALID_STATE');
  assert.equal(await codeOf(recovery.complete({ caseId: 'case_nope' })), 'CASE_NOT_FOUND');
});

test('denial is recorded and ends the suspension; an appeal reopens the case', async () => {
  const lab = makeLab();
  const recovery = recoveryFor(lab);
  const phone = new TestAuthenticator({ seed: 'phone' });
  const enrolled = await enrollNewAccount(lab, phone);
  const subject = await lab.service.resolveSubject(enrolled.accountId, 'coop-a');
  const opened = await recovery.open({ accountId: enrolled.accountId, channel: 'support-desk', lostAllAuthenticators: true });
  const denied = await recovery.review({ caseId: opened.caseId, reviewer: 'reviewer-1', decision: 'deny', decisionRef: 'review-43' });
  assert.equal(denied.state, 'denied');
  assert.equal(denied.reviewer, 'reviewer-1');
  assert.equal(await codeOf(approve(lab, phone, { accountId: enrolled.accountId, action: ballotFor(subject) })), 'OK');
  lab.clock.advance(HOLD);
  assert.equal(await codeOf(recovery.complete({ caseId: opened.caseId })), 'INVALID_STATE');
  assert.equal(await codeOf(recovery.review({ caseId: opened.caseId, reviewer: 'r', decision: 'approve', decisionRef: 'x' })), 'INVALID_STATE');
  const appealed = await recovery.appeal({ caseId: opened.caseId, appealRef: 'appeal-7' });
  assert.equal(appealed.state, 'appealed');
  assert.equal(await codeOf(approve(lab, phone, { accountId: enrolled.accountId, action: ballotFor(subject, {}, lab.clock.now()) })), 'ACCOUNT_SUSPENDED');
  await recovery.review({ caseId: opened.caseId, reviewer: 'reviewer-2', decision: 'approve', decisionRef: 'review-44' });
  const result = await recovery.complete({ caseId: opened.caseId });
  assert.equal(result.newEpoch, 2);
  const kinds = (await lab.store.transaction((tx) => tx.listOutbox({ accountId: enrolled.accountId }))).map((e) => e.eventKind);
  assert.deepEqual(kinds, ['credential.enrolled', 'recovery.opened', 'recovery.alert', 'recovery.reviewed', 'receipt.issued', 'recovery.appealed', 'recovery.reviewed', 'credential.revoked', 'recovery.completed']);
});

test('loss of all authenticators: recovery rotates, old receipt rejected, new approval accepted for the same subject', async () => {
  const lab = makeLab();
  const recovery = recoveryFor(lab);
  const status = new StatusService({ store: lab.store, authorizedVerifiers: ['keychain'] });
  const keychainStatus = status.authorize('keychain');
  const phone = new TestAuthenticator({ seed: 'phone' });
  const enrolled = await enrollNewAccount(lab, phone);
  const subject = await lab.service.resolveSubject(enrolled.accountId, 'coop-a');
  const subjectB = await lab.service.resolveSubject(enrolled.accountId, 'coop-b');

  // A receipt under epoch 1, and a ceremony left pending.
  const before = await approve(lab, phone, { accountId: enrolled.accountId, action: ballotFor(subject) });
  checkReceiptStatus(verifyControllerReceipt(before.jws, { trust: lab.trust, now: NOW }), await keychainStatus(subject, 'coop-a'));
  const pendingAction = ballotFor(subject);
  lab.requests.set(pendingAction['request'] as string, pendingAction);
  const pending = await lab.service.approvalOptions({ session: 'sess-1', accountId: enrolled.accountId, requestRef: pendingAction['request'] as string });
  const pendingAssertion = await phone.assert({ rpId: RP_ID, origin: ORIGIN, challenge: base64urlDecode(pending.publicKey.challenge), userVerification: 'required' });

  // The phone is lost.
  phone.wipe();
  const opened = await recovery.open({ accountId: enrolled.accountId, channel: 'support-desk', lostAllAuthenticators: true });
  await recovery.review({ caseId: opened.caseId, reviewer: 'reviewer-1', decision: 'approve', decisionRef: 'review-42' });
  lab.clock.advance(HOLD);
  const result = await recovery.complete({ caseId: opened.caseId });
  assert.equal(result.newEpoch, 2);
  assert.equal(result.closedCeremonies, 1);

  // The pending ceremony was closed; the old credential is revoked.
  assert.equal(await codeOf(lab.service.approvalFinish({ ceremonyId: pending.ceremonyId, session: 'sess-1', response: pendingAssertion })), 'CEREMONY_CLOSED');
  const credential = await lab.store.transaction((tx) => tx.getCredential(enrolled.credentialId)!);
  assert.equal(credential.status, 'revoked');
  assert.equal(credential.revokedAt, lab.clock.now());
  const revocation = await lab.store.transaction((tx) => tx.listOutbox({ eventKind: 'credential.revoked' }));
  assert.equal(revocation.length, 1);
  assert.equal(revocation[0]!.deliveryState, 'pending'); // delivery is delayed...

  // ...yet the old receipt already fails the status check (the signature itself is still valid).
  const oldReceipt = verifyControllerReceipt(before.jws, { trust: lab.trust, now: NOW + 30 });
  assert.equal(await codeOf(keychainStatus(subject, 'coop-a').then((s) => checkReceiptStatus(oldReceipt, s))), 'REVOKED');
  assert.deepEqual(await keychainStatus(subject, 'coop-a'), { epoch: 2, active: true });

  // No device yet: approval cannot start. The new device attaches through the completed case.
  assert.equal(await codeOf(approve(lab, new TestAuthenticator({ seed: 'anything' }), { accountId: enrolled.accountId, action: ballotFor(subject, {}, lab.clock.now()) })), 'NO_ACTIVE_CREDENTIAL');
  const newPhone = new TestAuthenticator({ seed: 'new-phone' });
  assert.equal(await codeOf(enrollAdditional(lab, newPhone, enrolled.accountId, { kind: 'authenticated-session' })), 'NOT_AUTHORIZED');
  assert.equal(await codeOf(enrollAdditional(lab, newPhone, enrolled.accountId, { kind: 'recovery-case', caseId: 'case_nope' })), 'NOT_AUTHORIZED');
  const reenrolled = await enrollAdditional(lab, newPhone, enrolled.accountId, { kind: 'recovery-case', caseId: opened.caseId });
  assert.equal(reenrolled.accountId, enrolled.accountId);
  assert.equal(reenrolled.credentialEpoch, 2);
  // The case authorizes exactly one device; a second one must come through an authenticated session.
  assert.equal(await codeOf(enrollAdditional(lab, new TestAuthenticator({ seed: 'tablet' }), enrolled.accountId, { kind: 'recovery-case', caseId: opened.caseId })), 'NOT_AUTHORIZED');
  assert.equal(await codeOf(enrollAdditional(lab, new TestAuthenticator({ seed: 'tablet' }), enrolled.accountId, { kind: 'authenticated-session' })), 'OK');

  // Same subjects after recovery, in both polities; new receipt under epoch 2 is accepted.
  assert.equal(await lab.service.resolveSubject(enrolled.accountId, 'coop-a'), subject);
  assert.equal(await lab.service.resolveSubject(enrolled.accountId, 'coop-b'), subjectB);
  const after = await approve(lab, newPhone, { accountId: enrolled.accountId, action: ballotFor(subject, {}, lab.clock.now()) });
  assert.equal(after.receipt.subject, subject);
  assert.equal(after.receipt.credentialEpoch, 2);
  checkReceiptStatus(verifyControllerReceipt(after.jws, { trust: lab.trust, now: lab.clock.now() }), await keychainStatus(subject, 'coop-a'));

  // An assertion from the lost phone's credential (if an attacker still had it) is refused server-side.
  const stolen = new TestAuthenticator({ seed: 'phone' }); // same seed: same key material as the lost device
  await stolen.register({ rpId: RP_ID, origin: ORIGIN, challenge: new Uint8Array(32), userHandle: new Uint8Array(32), userVerification: 'required', pubKeyCredParams: [-8] });
  const action = ballotFor(subject, {}, lab.clock.now());
  lab.requests.set(action['request'] as string, action);
  const options = await lab.service.approvalOptions({ session: 'sess-1', accountId: enrolled.accountId, requestRef: action['request'] as string });
  const forged = await stolen.assert({ rpId: RP_ID, origin: ORIGIN, challenge: base64urlDecode(options.publicKey.challenge), userVerification: 'required' });
  assert.equal(forged.credentialId, enrolled.credentialId);
  assert.equal(await codeOf(lab.service.approvalFinish({ ceremonyId: options.ceremonyId, session: 'sess-1', response: forged })), 'CREDENTIAL_REVOKED');
});
