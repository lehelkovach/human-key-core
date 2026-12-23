// npm run demo:recovery
//
// Loss of all authenticators -> recovery -> the old receipt is rejected and a
// new approval is accepted for the same subject. Everything runs in memory
// with a fixed clock; no network, no real passkeys.

import { StandardWebAuthnVerifier } from '../src/authenticators/webauthn/verifier.js';
import { TestAuthenticator } from '../src/authenticators/test-authenticator.js';
import { FixedClock } from '../src/core/clock.js';
import { CeremonyService, InMemoryRequestStore } from '../src/core/ceremony.js';
import { HumanKeyError } from '../src/core/errors.js';
import { Ed25519ReceiptSigner, checkReceiptStatus, trustStoreFor, verifyControllerReceipt } from '../src/core/receipt.js';
import { RecoveryService } from '../src/core/recovery.js';
import { InMemoryStore } from '../src/core/store.js';
import { StatusService } from '../src/status.js';
import { base64urlDecode } from '../src/util/base64url.js';

const RP = { rpId: 'localhost', allowedOrigins: ['http://localhost:5173'] };
const ORIGIN = RP.allowedOrigins[0]!;
const START = 1800000060;
// A deployment would hold for 24 h to 7 d (HUMANKEY-V0 open question 2). The demo
// holds 30 s so the first receipt is still inside its time window afterwards and
// the rejection shown is the epoch check, not plain expiry.
const HOLD_SECONDS = 30;

const store = new InMemoryStore();
const clock = new FixedClock(START);
const signer = Ed25519ReceiptSigner.generate('humankey-lab');
const requests = new InMemoryRequestStore();
const humankey = new CeremonyService({ store, clock, verifier: new StandardWebAuthnVerifier(), signer, requests, rp: RP });
const recovery = new RecoveryService({ store, clock, holdSeconds: HOLD_SECONDS });
const status = new StatusService({ store, authorizedVerifiers: ['keychain-lab'] }).authorize('keychain-lab');
const trust = trustStoreFor(signer);

let step = 0;
function log(line: string): void {
  step += 1;
  console.log(`${String(step).padStart(2, ' ')}. ${line}`);
}

async function enroll(device: TestAuthenticator, session: string, account?: Parameters<CeremonyService['enrollmentOptions']>[0]['account']) {
  const options = await humankey.enrollmentOptions(account ? { session, account } : { session });
  const response = await device.register({
    rpId: options.publicKey.rp.id,
    origin: ORIGIN,
    challenge: base64urlDecode(options.publicKey.challenge),
    userHandle: base64urlDecode(options.publicKey.user.id),
    userVerification: 'required',
    pubKeyCredParams: options.publicKey.pubKeyCredParams.map((p) => p.alg),
  });
  return humankey.enrollmentFinish({ ceremonyId: options.ceremonyId, session, response });
}

let requestCounter = 0;
async function approveBallot(device: TestAuthenticator, accountId: string, subject: string, choice: 'yes' | 'no' | 'abstain') {
  requestCounter += 1;
  const now = clock.now();
  const requestRef = `req-${String(requestCounter).padStart(3, '0')}`;
  requests.set(requestRef, {
    profile: 'civic-lab/0.1',
    request: requestRef,
    aud: 'governchain-lab',
    polity: 'coop-a',
    action: 'ballot.cast',
    actorKind: 'human',
    subject,
    motion: 'meeting-day@2',
    charter: 'charter@1',
    franchise: 'roster@4',
    deliberation: 'reasons@9',
    choice,
    issuedAt: now,
    expiresAt: now + 120,
  });
  const session = 'session-' + requestRef;
  const options = await humankey.approvalOptions({ session, accountId, requestRef });
  const response = await device.assert({
    rpId: options.publicKey.rpId,
    origin: ORIGIN,
    challenge: base64urlDecode(options.publicKey.challenge),
    allowCredentialIds: options.publicKey.allowCredentials.map((c) => c.id),
    userVerification: 'required',
  });
  return humankey.approvalFinish({ ceremonyId: options.ceremonyId, session, response });
}

/** What KeyChain does with a receipt: verify the JWS, then check epoch/active with HumanKey's private status. */
async function keychainAccepts(jws: string): Promise<{ ok: true } | { ok: false; code: string }> {
  try {
    const receipt = verifyControllerReceipt(jws, { trust, now: clock.now(), expect: { aud: 'governchain-lab', polity: 'coop-a' } });
    checkReceiptStatus(receipt, await status(receipt.subject, receipt.polity));
    return { ok: true };
  } catch (error) {
    if (error instanceof HumanKeyError) return { ok: false, code: error.code };
    throw error;
  }
}

function codeOrDone(promise: Promise<unknown>): Promise<string> {
  return promise.then(
    () => 'completed',
    (error: unknown) => (error instanceof HumanKeyError ? error.code : String(error)),
  );
}

async function main(): Promise<void> {
  console.log('HumanKey recovery demo (in-memory, fixed clock, test authenticator)\n');

  const phone = new TestAuthenticator({ seed: 'demo-phone' });
  const enrolled = await enroll(phone, 'onboarding-1');
  const subject = await humankey.resolveSubject(enrolled.accountId, 'coop-a');
  log(`Enrolled one passkey. Subject in coop-a: ${subject} (the account id never leaves HumanKey).`);

  const first = await approveBallot(phone, enrolled.accountId, subject, 'yes');
  log(`Approved a ballot. Receipt ${first.receipt.receiptId}, credentialEpoch=${first.receipt.credentialEpoch}.`);
  const firstCheck = await keychainAccepts(first.jws);
  log(`KeyChain check of that receipt: ${firstCheck.ok ? 'ACCEPTED' : 'REJECTED ' + firstCheck.code}.`);

  phone.wipe();
  log('The phone is lost. All authenticators are gone.');

  const recoveryCase = await recovery.open({ accountId: enrolled.accountId, channel: 'support-desk', lostAllAuthenticators: true });
  const alerts = await store.transaction((tx) => tx.listOutbox({ eventKind: 'recovery.alert' }));
  log(`Recovery case ${recoveryCase.caseId} opened: issuance suspended, hold ${HOLD_SECONDS} s (demo value), ${alerts.length} alert(s) queued in the outbox, independent review required.`);

  log(`Completion attempt before review: ${await codeOrDone(recovery.complete({ caseId: recoveryCase.caseId }))}.`);
  await recovery.review({ caseId: recoveryCase.caseId, reviewer: 'reviewer-1', decision: 'approve', decisionRef: 'review-0001' });
  log(`Reviewer approved. Completion attempt during the hold: ${await codeOrDone(recovery.complete({ caseId: recoveryCase.caseId }))}.`);

  clock.advance(HOLD_SECONDS);
  const result = await recovery.complete({ caseId: recoveryCase.caseId });
  log(`Hold elapsed. Recovery completed atomically: ${result.revokedCredentials} credential revoked, epoch ${result.previousEpoch} -> ${result.newEpoch}, revocation event queued (not yet delivered).`);

  const oldCheck = await keychainAccepts(first.jws);
  log(`KeyChain re-checks the OLD receipt (signature still valid): ${oldCheck.ok ? 'ACCEPTED' : 'REJECTED ' + oldCheck.code}.`);

  const newPhone = new TestAuthenticator({ seed: 'demo-new-phone' });
  const reenrolled = await enroll(newPhone, 'recovery-1', { accountId: enrolled.accountId, authorization: { kind: 'recovery-case', caseId: recoveryCase.caseId } });
  log(`New passkey enrolled through the completed case. Same account, credentialEpoch=${reenrolled.credentialEpoch}.`);

  const second = await approveBallot(newPhone, enrolled.accountId, subject, 'no');
  const newCheck = await keychainAccepts(second.jws);
  log(`New approval. Receipt ${second.receipt.receiptId}, subject ${second.receipt.subject}, credentialEpoch=${second.receipt.credentialEpoch}: ${newCheck.ok ? 'ACCEPTED' : 'REJECTED ' + newCheck.code}.`);

  const sameSubject = second.receipt.subject === subject;
  console.log(`\nSame subject before and after recovery: ${sameSubject ? 'yes' : 'NO'}`);
  console.log(`Old receipt rejected: ${!oldCheck.ok && oldCheck.code === 'REVOKED' ? 'yes (REVOKED)' : 'NO'}`);
  console.log(`New approval accepted: ${newCheck.ok ? 'yes' : 'NO'}`);
  if (!sameSubject || oldCheck.ok || !newCheck.ok) {
    process.exitCode = 1;
  }
}

main().catch((error: unknown) => {
  console.error(error);
  process.exitCode = 1;
});
