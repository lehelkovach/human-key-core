import test from 'node:test';
import assert from 'node:assert/strict';
import { Ed25519WebAuthnVerifier, VerificationError, AuthenticatorError, COSE_ALG_EDDSA, parseAuthenticatorData } from '../src/authenticators/index.js';
import { TestAuthenticator } from '../src/authenticators/test-authenticator.js';
import { copyBytes, randomBytesOf } from '../src/util/bytes.js';

const RP_ID = 'localhost';
const ORIGIN = 'http://localhost:5173';
const ORIGINS = [ORIGIN];
const verifier = new Ed25519WebAuthnVerifier();

function codeOf(error: unknown): string {
  if (error instanceof VerificationError || error instanceof AuthenticatorError) return error.code;
  throw error;
}

async function enroll(authenticator: TestAuthenticator, origin = ORIGIN) {
  const challenge = randomBytesOf(32);
  const response = await authenticator.register({ rpId: RP_ID, origin, challenge, userHandle: randomBytesOf(32), userVerification: 'required', pubKeyCredParams: [COSE_ALG_EDDSA] });
  const verified = await verifier.verifyRegistration({ response, expectedChallenge: challenge, expectedOrigins: ORIGINS, expectedRpId: RP_ID, requireUserVerification: true });
  return verified;
}

test('registration round trip yields a 32-byte Ed25519 key and matching credential id', async () => {
  const a = new TestAuthenticator({ seed: 'device-1' });
  const verified = await enroll(a);
  assert.equal(verified.publicKey.length, 32);
  assert.equal(verified.algorithm, COSE_ALG_EDDSA);
  assert.equal(verified.userVerified, true);
  assert.equal(verified.signCount, 0);
  assert.deepEqual(a.credentialIds(), [verified.credentialId]);
});

test('same seed gives the same credential; different seed differs', async () => {
  const [a, b, c] = [new TestAuthenticator({ seed: 'x' }), new TestAuthenticator({ seed: 'x' }), new TestAuthenticator({ seed: 'y' })];
  const [va, vb, vc] = await Promise.all([enroll(a), enroll(b), enroll(c)]);
  assert.equal(va.credentialId, vb.credentialId);
  assert.deepEqual(Array.from(va.publicKey), Array.from(vb.publicKey));
  assert.notEqual(va.credentialId, vc.credentialId);
});

test('authentication round trip verifies and the counter increases', async () => {
  const a = new TestAuthenticator({ seed: 'device-1' });
  const cred = await enroll(a);
  const challenge = randomBytesOf(32);
  const response = await a.assert({ rpId: RP_ID, origin: ORIGIN, challenge, userVerification: 'required' });
  const result = await verifier.verifyAuthentication({ response, expectedChallenge: challenge, expectedOrigins: ORIGINS, expectedRpId: RP_ID, requireUserVerification: true, credential: { ...cred } });
  assert.equal(result.userVerified, true);
  assert.equal(result.newSignCount, 1);
});

test('user agent refuses an origin the RP ID is not valid for', async () => {
  const a = new TestAuthenticator({ seed: 'device-1' });
  await enroll(a);
  await assert.rejects(a.assert({ rpId: RP_ID, origin: 'https://attacker.example', challenge: randomBytesOf(32), userVerification: 'required' }), (e) => codeOf(e) === 'ORIGIN_RP_ID_MISMATCH');
  await assert.rejects(a.register({ rpId: 'bank.example', origin: ORIGIN, challenge: randomBytesOf(32), userHandle: randomBytesOf(32), userVerification: 'required', pubKeyCredParams: [COSE_ALG_EDDSA] }), (e) => codeOf(e) === 'ORIGIN_RP_ID_MISMATCH');
});

test('authenticator refuses a wrong RP ID (credentials are scoped)', async () => {
  const a = new TestAuthenticator({ seed: 'device-1' });
  await enroll(a);
  await assert.rejects(a.assert({ rpId: 'other.example', origin: 'https://other.example', challenge: randomBytesOf(32), userVerification: 'required' }), (e) => codeOf(e) === 'NO_CREDENTIAL');
});

test('verifier rejects a subdomain origin that is not on the allowlist', async () => {
  const a = new TestAuthenticator({ seed: 'device-1' });
  const cred = await enroll(a);
  const challenge = randomBytesOf(32);
  const response = await a.assert({ rpId: RP_ID, origin: 'http://evil.localhost:5173', challenge, userVerification: 'required' });
  await assert.rejects(verifier.verifyAuthentication({ response, expectedChallenge: challenge, expectedOrigins: ORIGINS, expectedRpId: RP_ID, requireUserVerification: true, credential: cred }), (e) => codeOf(e) === 'ORIGIN_NOT_ALLOWED');
});

test('verifier rejects RP ID hash mismatch', async () => {
  const a = new TestAuthenticator({ seed: 'device-1' });
  const cred = await enroll(a);
  const challenge = randomBytesOf(32);
  const response = await a.assert({ rpId: RP_ID, origin: ORIGIN, challenge, userVerification: 'required' });
  await assert.rejects(verifier.verifyAuthentication({ response, expectedChallenge: challenge, expectedOrigins: ORIGINS, expectedRpId: 'example.org', requireUserVerification: true, credential: cred }), (e) => codeOf(e) === 'RP_ID_MISMATCH');
});

test('verifier rejects challenge mismatch, wrong ceremony type and missing UV', async () => {
  const a = new TestAuthenticator({ seed: 'device-1' });
  const cred = await enroll(a);
  const challenge = randomBytesOf(32);
  const response = await a.assert({ rpId: RP_ID, origin: ORIGIN, challenge, userVerification: 'required' });
  await assert.rejects(verifier.verifyAuthentication({ response, expectedChallenge: randomBytesOf(32), expectedOrigins: ORIGINS, expectedRpId: RP_ID, requireUserVerification: true, credential: cred }), (e) => codeOf(e) === 'CHALLENGE_MISMATCH');
  // An assertion presented as a registration.
  await assert.rejects(verifier.verifyRegistration({ response: { credentialId: response.credentialId, clientDataJSON: response.clientDataJSON, authenticatorData: response.authenticatorData }, expectedChallenge: challenge, expectedOrigins: ORIGINS, expectedRpId: RP_ID, requireUserVerification: true }), (e) => codeOf(e) === 'WRONG_CEREMONY_TYPE');

  a.userVerification = false;
  const challenge2 = randomBytesOf(32);
  const noUv = await a.assert({ rpId: RP_ID, origin: ORIGIN, challenge: challenge2, userVerification: 'required' });
  await assert.rejects(verifier.verifyAuthentication({ response: noUv, expectedChallenge: challenge2, expectedOrigins: ORIGINS, expectedRpId: RP_ID, requireUserVerification: true, credential: { ...cred, signCount: 1 } }), (e) => codeOf(e) === 'USER_VERIFICATION_REQUIRED');
});

test('verifier rejects a tampered signature and a replayed counter', async () => {
  const a = new TestAuthenticator({ seed: 'device-1' });
  const cred = await enroll(a);
  const challenge = randomBytesOf(32);
  const response = await a.assert({ rpId: RP_ID, origin: ORIGIN, challenge, userVerification: 'required' });
  const tampered = { ...response, signature: copyBytes(response.signature) };
  tampered.signature[0]! ^= 1;
  await assert.rejects(verifier.verifyAuthentication({ response: tampered, expectedChallenge: challenge, expectedOrigins: ORIGINS, expectedRpId: RP_ID, requireUserVerification: true, credential: cred }), (e) => codeOf(e) === 'INVALID_SIGNATURE');

  const replay = a.replayLastAssertion();
  const ok = await verifier.verifyAuthentication({ response, expectedChallenge: challenge, expectedOrigins: ORIGINS, expectedRpId: RP_ID, requireUserVerification: true, credential: cred });
  await assert.rejects(verifier.verifyAuthentication({ response: replay, expectedChallenge: challenge, expectedOrigins: ORIGINS, expectedRpId: RP_ID, requireUserVerification: true, credential: { ...cred, signCount: ok.newSignCount } }), (e) => codeOf(e) === 'COUNTER_ANOMALY');
});

test('non-counting authenticators (counter stays 0) are accepted; a signature from another key is not', async () => {
  const a = new TestAuthenticator({ seed: 'device-1', countSignatures: false });
  const cred = await enroll(a);
  for (let i = 0; i < 2; i++) {
    const challenge = randomBytesOf(32);
    const response = await a.assert({ rpId: RP_ID, origin: ORIGIN, challenge, userVerification: 'required' });
    const result = await verifier.verifyAuthentication({ response, expectedChallenge: challenge, expectedOrigins: ORIGINS, expectedRpId: RP_ID, requireUserVerification: true, credential: cred });
    assert.equal(result.newSignCount, 0);
  }
  const other = new TestAuthenticator({ seed: 'device-2' });
  const otherCred = await enroll(other);
  const challenge = randomBytesOf(32);
  const response = await other.assert({ rpId: RP_ID, origin: ORIGIN, challenge, userVerification: 'required' });
  await assert.rejects(verifier.verifyAuthentication({ response, expectedChallenge: challenge, expectedOrigins: ORIGINS, expectedRpId: RP_ID, requireUserVerification: true, credential: cred }), (e) => codeOf(e) === 'CREDENTIAL_MISMATCH');
  await assert.rejects(verifier.verifyAuthentication({ response: { ...response, credentialId: cred.credentialId }, expectedChallenge: challenge, expectedOrigins: ORIGINS, expectedRpId: RP_ID, requireUserVerification: true, credential: cred }), (e) => codeOf(e) === 'INVALID_SIGNATURE');
  assert.notEqual(otherCred.credentialId, cred.credentialId);
});

test('authenticatorData parses back to its fields', async () => {
  const a = new TestAuthenticator({ seed: 'device-1', backupEligible: true, backupState: true });
  const challenge = randomBytesOf(32);
  const response = await a.register({ rpId: RP_ID, origin: ORIGIN, challenge, userHandle: randomBytesOf(32), userVerification: 'required', pubKeyCredParams: [COSE_ALG_EDDSA] });
  const parsed = parseAuthenticatorData(response.authenticatorData!);
  assert.equal(parsed.flags & 0x01, 0x01);
  assert.equal(parsed.flags & 0x04, 0x04);
  assert.equal(parsed.flags & 0x18, 0x18);
  assert.ok(parsed.attestedCredential);
  assert.equal(parsed.attestedCredential.publicKey.length, 32);
  assert.throws(() => parseAuthenticatorData(response.authenticatorData!.slice(0, 36)), (e) => codeOf(e) === 'MALFORMED_AUTHENTICATOR_DATA');
  const verified = await verifier.verifyRegistration({ response, expectedChallenge: challenge, expectedOrigins: ORIGINS, expectedRpId: RP_ID, requireUserVerification: true });
  assert.equal(verified.backupEligible, true);
  assert.equal(verified.backupState, true);
});
