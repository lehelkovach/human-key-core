import test from 'node:test';
import assert from 'node:assert/strict';
import { TestAuthenticator } from '../src/authenticators/test-authenticator.js';
import { actionDigest } from '../src/canonical/digest.js';
import { decodeReceiptSegments, verifyControllerReceipt } from '../src/core/receipt.js';
import { base64urlDecode } from '../src/util/base64url.js';
import { approve, ballotFor, codeOf, enrollAdditional, enrollNewAccount, makeLab, readFor, ISSUER, NOW, ORIGIN, RP_ID } from './harness.js';

test('enrollment then verified approval issues a receipt that verifies', async () => {
  const lab = makeLab();
  const device = new TestAuthenticator({ seed: 'device-1' });
  const enrolled = await enrollNewAccount(lab, device);
  assert.match(enrolled.accountId, /^acct_/);
  assert.equal(enrolled.credentialEpoch, 1);

  const subject = await lab.service.resolveSubject(enrolled.accountId, 'coop-a');
  const action = ballotFor(subject);
  const { receipt, jws } = await approve(lab, device, { accountId: enrolled.accountId, action });

  assert.equal(receipt.issuer, ISSUER);
  assert.equal(receipt.subject, subject);
  assert.equal(receipt.polity, 'coop-a');
  assert.equal(receipt.request, action['request']);
  assert.equal(receipt.aud, 'governchain-lab');
  assert.equal(receipt.actionDigest, actionDigest(action));
  assert.equal(receipt.verifiedAt, NOW);
  assert.ok(receipt.expiresAt <= (action['expiresAt'] as number));
  assert.equal(receipt.credentialEpoch, 1);
  assert.equal(receipt.userVerified, true);

  const verified = verifyControllerReceipt(jws, { trust: lab.trust, now: NOW + 5, expect: { aud: 'governchain-lab', polity: 'coop-a', request: receipt.request, actionDigest: receipt.actionDigest } });
  assert.deepEqual(verified, receipt);

  const { header } = decodeReceiptSegments(jws);
  assert.deepEqual(header, { alg: 'EdDSA', kid: lab.signer.kid, typ: 'civic-lab/ControllerReceipt+jws' });
  assert.match(lab.signer.kid, /^ed25519:[A-Za-z0-9_-]{43}$/);

  const events = await lab.store.transaction((tx) => tx.listOutbox({ eventKind: 'receipt.issued' }));
  assert.equal(events.length, 1);
  assert.equal(events[0]!.payload['receiptId'], receipt.receiptId);
});

test('no private credential or account identifier appears in the receipt', async () => {
  const lab = makeLab();
  const device = new TestAuthenticator({ seed: 'device-1' });
  const enrolled = await enrollNewAccount(lab, device);
  const subject = await lab.service.resolveSubject(enrolled.accountId, 'coop-a');
  const { jws, receipt } = await approve(lab, device, { accountId: enrolled.accountId, action: ballotFor(subject) });
  const credential = await lab.store.transaction((tx) => tx.getCredential(enrolled.credentialId)!);
  const payloadText = new TextDecoder().decode(base64urlDecode(jws.split('.')[1]!));
  for (const secret of [enrolled.accountId, enrolled.credentialId, credential.publicKey, credential.accountId]) {
    assert.ok(!payloadText.includes(secret), `receipt payload leaks ${secret}`);
    assert.ok(!JSON.stringify(receipt).includes(secret));
  }
  assert.deepEqual(Object.keys(receipt).sort(), ['actionDigest', 'aud', 'credentialEpoch', 'expiresAt', 'issuer', 'polity', 'profile', 'receiptId', 'request', 'subject', 'userVerified', 'verifiedAt']);
});

test('wrong origin is rejected and the ceremony is consumed', async () => {
  const lab = makeLab();
  const device = new TestAuthenticator({ seed: 'device-1' });
  const enrolled = await enrollNewAccount(lab, device);
  const subject = await lab.service.resolveSubject(enrolled.accountId, 'coop-a');
  let ceremonyId = '';
  assert.equal(await codeOf(approve(lab, device, { accountId: enrolled.accountId, action: ballotFor(subject), origin: 'http://evil.localhost:5173', between: (id) => { ceremonyId = id; } })), 'ORIGIN_NOT_ALLOWED');
  const ceremony = await lab.store.transaction((tx) => tx.getCeremony(ceremonyId)!);
  assert.equal(ceremony.status, 'failed');
  assert.equal(ceremony.consumedAt, NOW);
  const events = await lab.store.transaction((tx) => tx.listOutbox({ eventKind: 'receipt.issued' }));
  assert.equal(events.length, 0);
});

test('wrong RP ID in authenticator data is rejected', async () => {
  const lab = makeLab();
  const device = new TestAuthenticator({ seed: 'device-1' });
  const enrolled = await enrollNewAccount(lab, device);
  const subject = await lab.service.resolveSubject(enrolled.accountId, 'coop-a');
  device.spoofRpId = 'other.example';
  assert.equal(await codeOf(approve(lab, device, { accountId: enrolled.accountId, action: ballotFor(subject) })), 'RP_ID_MISMATCH');
});

test('enrollment with a wrong origin or RP ID is rejected', async () => {
  const lab = makeLab();
  const device = new TestAuthenticator({ seed: 'device-1' });
  assert.equal(await codeOf(enrollNewAccount(lab, device, 'sess-1', 'http://evil.localhost:5173')), 'ORIGIN_NOT_ALLOWED');
  const spoofing = new TestAuthenticator({ seed: 'device-2' });
  const options = await lab.service.enrollmentOptions({ session: 's' });
  const response = await spoofing.register({ rpId: 'other.localhost', origin: ORIGIN, challenge: base64urlDecode(options.publicKey.challenge), userHandle: base64urlDecode(options.publicKey.user.id), userVerification: 'required', pubKeyCredParams: [-8] }).catch(() => null);
  // The user agent refuses an RP ID that is not a suffix of the origin; nothing reaches the server.
  assert.equal(response, null);
  const accounts = await lab.store.transaction((tx) => tx.listOutbox({ eventKind: 'credential.enrolled' }));
  assert.equal(accounts.length, 0);
  assert.equal(RP_ID, 'localhost');
});

test('wrong session is rejected', async () => {
  const lab = makeLab();
  const device = new TestAuthenticator({ seed: 'device-1' });
  const enrolled = await enrollNewAccount(lab, device);
  const subject = await lab.service.resolveSubject(enrolled.accountId, 'coop-a');
  assert.equal(await codeOf(approve(lab, device, { accountId: enrolled.accountId, action: ballotFor(subject), finishSession: 'someone-else' })), 'SESSION_MISMATCH');
});

test('wrong purpose is rejected', async () => {
  const lab = makeLab();
  const device = new TestAuthenticator({ seed: 'device-1' });
  const enrolled = await enrollNewAccount(lab, device);
  const subject = await lab.service.resolveSubject(enrolled.accountId, 'coop-a');
  assert.equal(await codeOf(approve(lab, device, { accountId: enrolled.accountId, action: ballotFor(subject), purpose: 'approve-ballot', finishPurpose: 'approve-transfer' })), 'PURPOSE_MISMATCH');
  assert.equal(await codeOf(approve(lab, device, { accountId: enrolled.accountId, action: ballotFor(subject), purpose: 'approve-ballot', finishPurpose: 'approve-ballot' })), 'OK');
});

test('stale epoch is rejected', async () => {
  const lab = makeLab();
  const device = new TestAuthenticator({ seed: 'device-1' });
  const enrolled = await enrollNewAccount(lab, device);
  const subject = await lab.service.resolveSubject(enrolled.accountId, 'coop-a');
  const code = await codeOf(
    approve(lab, device, {
      accountId: enrolled.accountId,
      action: ballotFor(subject),
      between: () => lab.store.transaction((tx) => void tx.updateAccount(enrolled.accountId, { credentialEpoch: 2 })),
    }),
  );
  assert.equal(code, 'STALE_EPOCH');
});

test('missing user verification is rejected', async () => {
  const lab = makeLab();
  const device = new TestAuthenticator({ seed: 'device-1' });
  const enrolled = await enrollNewAccount(lab, device);
  const subject = await lab.service.resolveSubject(enrolled.accountId, 'coop-a');
  device.userVerification = false;
  assert.equal(await codeOf(approve(lab, device, { accountId: enrolled.accountId, action: ballotFor(subject) })), 'USER_VERIFICATION_REQUIRED');
  const lazy = new TestAuthenticator({ seed: 'device-2', userVerification: false });
  assert.equal(await codeOf(enrollNewAccount(lab, lazy, 'sess-9')), 'USER_VERIFICATION_REQUIRED');
});

test('changed proposal (digest mismatch) is rejected', async () => {
  const lab = makeLab();
  const device = new TestAuthenticator({ seed: 'device-1' });
  const enrolled = await enrollNewAccount(lab, device);
  const subject = await lab.service.resolveSubject(enrolled.accountId, 'coop-a');
  const action = ballotFor(subject);
  const code = await codeOf(
    approve(lab, device, {
      accountId: enrolled.accountId,
      action,
      between: () => lab.requests.set(action['request'] as string, { ...action, choice: 'no' }),
    }),
  );
  assert.equal(code, 'BINDING_MISMATCH');
});

test('cancelled request produces no receipt and cannot be finished', async () => {
  const lab = makeLab();
  const device = new TestAuthenticator({ seed: 'device-1' });
  const enrolled = await enrollNewAccount(lab, device);
  const subject = await lab.service.resolveSubject(enrolled.accountId, 'coop-a');
  const action = ballotFor(subject);
  const code = await codeOf(
    approve(lab, device, {
      accountId: enrolled.accountId,
      action,
      between: (ceremonyId) => lab.service.cancel({ ceremonyId, session: 'sess-1' }),
    }),
  );
  assert.equal(code, 'CEREMONY_CANCELLED');
  const events = await lab.store.transaction((tx) => tx.listOutbox());
  assert.deepEqual(events.map((e) => e.eventKind), ['credential.enrolled']);
  // cancel requires the owning session
  lab.requests.set('req-x', ballotFor(subject, { request: 'req-x' }));
  const options = await lab.service.approvalOptions({ session: 'sess-1', accountId: enrolled.accountId, requestRef: 'req-x' });
  assert.equal(await codeOf(lab.service.cancel({ ceremonyId: options.ceremonyId, session: 'other' })), 'SESSION_MISMATCH');
});

test('concurrent duplicate finishes yield exactly one receipt', async () => {
  const lab = makeLab();
  const device = new TestAuthenticator({ seed: 'device-1' });
  const enrolled = await enrollNewAccount(lab, device);
  const subject = await lab.service.resolveSubject(enrolled.accountId, 'coop-a');
  const action = ballotFor(subject);
  lab.requests.set(action['request'] as string, action);
  const options = await lab.service.approvalOptions({ session: 'sess-1', accountId: enrolled.accountId, requestRef: action['request'] as string });
  const response = await device.assert({ rpId: RP_ID, origin: ORIGIN, challenge: base64urlDecode(options.publicKey.challenge), userVerification: 'required' });
  const results = await Promise.allSettled(
    Array.from({ length: 5 }, () => lab.service.approvalFinish({ ceremonyId: options.ceremonyId, session: 'sess-1', response })),
  );
  const fulfilled = results.filter((r) => r.status === 'fulfilled');
  assert.equal(fulfilled.length, 1);
  for (const r of results) {
    if (r.status === 'rejected') assert.equal((r.reason as { code: string }).code, 'CEREMONY_CONSUMED');
  }
  const events = await lab.store.transaction((tx) => tx.listOutbox({ eventKind: 'receipt.issued' }));
  assert.equal(events.length, 1);
});

test('a replayed assertion cannot satisfy a new challenge', async () => {
  const lab = makeLab();
  const device = new TestAuthenticator({ seed: 'device-1' });
  const enrolled = await enrollNewAccount(lab, device);
  const subject = await lab.service.resolveSubject(enrolled.accountId, 'coop-a');
  await approve(lab, device, { accountId: enrolled.accountId, action: ballotFor(subject) });
  const replay = device.replayLastAssertion();
  const action = ballotFor(subject);
  lab.requests.set(action['request'] as string, action);
  const options = await lab.service.approvalOptions({ session: 'sess-1', accountId: enrolled.accountId, requestRef: action['request'] as string });
  assert.equal(await codeOf(lab.service.approvalFinish({ ceremonyId: options.ceremonyId, session: 'sess-1', response: replay })), 'CHALLENGE_MISMATCH');
});

test('an expired ceremony cannot be finished', async () => {
  const lab = makeLab({ ceremonyTtlSeconds: 30 });
  const device = new TestAuthenticator({ seed: 'device-1' });
  const enrolled = await enrollNewAccount(lab, device);
  const subject = await lab.service.resolveSubject(enrolled.accountId, 'coop-a');
  assert.equal(await codeOf(approve(lab, device, { accountId: enrolled.accountId, action: ballotFor(subject), between: () => lab.clock.advance(30) })), 'CEREMONY_EXPIRED');
});

test('an enrollment ceremony cannot be used as an approval', async () => {
  const lab = makeLab();
  const device = new TestAuthenticator({ seed: 'device-1' });
  const enrolled = await enrollNewAccount(lab, device);
  const options = await lab.service.enrollmentOptions({ session: 'sess-1', account: { accountId: enrolled.accountId, authorization: { kind: 'authenticated-session' } } });
  const response = await device.assert({ rpId: RP_ID, origin: ORIGIN, challenge: base64urlDecode(options.publicKey.challenge), userVerification: 'required' });
  assert.equal(await codeOf(lab.service.approvalFinish({ ceremonyId: options.ceremonyId, session: 'sess-1', response })), 'WRONG_CEREMONY_TYPE');
  assert.equal(await codeOf(lab.service.approvalFinish({ ceremonyId: 'cer_nope', session: 'sess-1', response })), 'CEREMONY_NOT_FOUND');
});

test('two authenticators on one account can both approve; an unknown one cannot', async () => {
  const lab = makeLab();
  const phone = new TestAuthenticator({ seed: 'phone' });
  const laptop = new TestAuthenticator({ seed: 'laptop' });
  const stranger = new TestAuthenticator({ seed: 'stranger' });
  const enrolled = await enrollNewAccount(lab, phone);
  const second = await enrollAdditional(lab, laptop, enrolled.accountId, { kind: 'authenticated-session' });
  assert.equal(second.accountId, enrolled.accountId);
  assert.notEqual(second.credentialId, enrolled.credentialId);
  const subject = await lab.service.resolveSubject(enrolled.accountId, 'coop-a');
  const r1 = await approve(lab, phone, { accountId: enrolled.accountId, action: ballotFor(subject) });
  const r2 = await approve(lab, laptop, { accountId: enrolled.accountId, action: ballotFor(subject) });
  assert.equal(r1.receipt.subject, r2.receipt.subject);
  // An authenticator that was never enrolled: the user agent finds no credential for the RP.
  assert.equal(await codeOf(approve(lab, stranger, { accountId: enrolled.accountId, action: ballotFor(subject) })), 'NO_CREDENTIAL');
  // Re-registering an already known credential to another account is refused.
  const other = await enrollNewAccount(lab, new TestAuthenticator({ seed: 'other' }), 'sess-o');
  assert.equal(await codeOf(enrollAdditional(lab, new TestAuthenticator({ seed: 'phone' }), other.accountId, { kind: 'authenticated-session' }, 'sess-o')), 'CREDENTIAL_REASSIGNMENT');
});

test('two polities give different, stable subjects and receipts carry the right one', async () => {
  const lab = makeLab();
  const device = new TestAuthenticator({ seed: 'device-1' });
  const enrolled = await enrollNewAccount(lab, device);
  const a = await lab.service.resolveSubject(enrolled.accountId, 'coop-a');
  const b = await lab.service.resolveSubject(enrolled.accountId, 'coop-b');
  assert.notEqual(a, b);
  assert.equal(await lab.service.resolveSubject(enrolled.accountId, 'coop-a'), a);
  const ra = await approve(lab, device, { accountId: enrolled.accountId, action: ballotFor(a, { polity: 'coop-a' }) });
  const rb = await approve(lab, device, { accountId: enrolled.accountId, action: ballotFor(b, { polity: 'coop-b' }) });
  assert.equal(ra.receipt.subject, a);
  assert.equal(rb.receipt.subject, b);
  // A ballot in coop-a that names the coop-b subject is not this account's to approve.
  assert.equal(await codeOf(approve(lab, device, { accountId: enrolled.accountId, action: ballotFor(b, { polity: 'coop-a' }) })), 'SUBJECT_MISMATCH');
  // Another account gets its own subject in the same polity.
  const other = await enrollNewAccount(lab, new TestAuthenticator({ seed: 'other' }), 'sess-o');
  assert.notEqual(await lab.service.resolveSubject(other.accountId, 'coop-a'), a);
});

test('agents cannot run an approval ceremony; humans may approve explanation.read', async () => {
  const lab = makeLab();
  const device = new TestAuthenticator({ seed: 'device-1' });
  const enrolled = await enrollNewAccount(lab, device);
  assert.equal(await codeOf(approve(lab, device, { accountId: enrolled.accountId, action: readFor('agent') })), 'HUMAN_REQUIRED');
  const result = await approve(lab, device, { accountId: enrolled.accountId, action: readFor('human') });
  assert.equal(result.receipt.polity, 'coop-a');
});

test('invalid, unknown or expired request records are rejected at options', async () => {
  const lab = makeLab();
  const device = new TestAuthenticator({ seed: 'device-1' });
  const enrolled = await enrollNewAccount(lab, device);
  const subject = await lab.service.resolveSubject(enrolled.accountId, 'coop-a');
  assert.equal(await codeOf(lab.service.approvalOptions({ session: 's', accountId: enrolled.accountId, requestRef: 'req-missing' })), 'REQUEST_NOT_FOUND');
  lab.requests.set('req-bad', { ...ballotFor(subject, { request: 'req-bad' }), extra: true });
  assert.equal(await codeOf(lab.service.approvalOptions({ session: 's', accountId: enrolled.accountId, requestRef: 'req-bad' })), 'INVALID_SCHEMA');
  lab.requests.set('req-old', ballotFor(subject, { request: 'req-old', issuedAt: NOW - 200, expiresAt: NOW - 100 }));
  assert.equal(await codeOf(lab.service.approvalOptions({ session: 's', accountId: enrolled.accountId, requestRef: 'req-old' })), 'EXPIRED');
  lab.requests.set('req-alias', ballotFor(subject, { request: 'req-other' }));
  assert.equal(await codeOf(lab.service.approvalOptions({ session: 's', accountId: enrolled.accountId, requestRef: 'req-alias' })), 'BINDING_MISMATCH');
  lab.requests.set('req-ok', ballotFor(subject, { request: 'req-ok' }));
  assert.equal(await codeOf(lab.service.approvalOptions({ session: 's', accountId: 'acct_nope', requestRef: 'req-ok' })), 'ACCOUNT_NOT_FOUND');
});
