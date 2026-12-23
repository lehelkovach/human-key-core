// The HTTP surface, end to end, with the test authenticator playing the browser
// and a node:http client. Fixed clock; in-memory store.

import test from 'node:test';
import assert from 'node:assert/strict';
import { TestAuthenticator } from '../src/authenticators/test-authenticator.js';
import { FixedClock } from '../src/core/clock.js';
import { InMemoryRequestStore } from '../src/core/ceremony.js';
import { Ed25519ReceiptSigner, trustStoreFromDescriptors, verifyControllerReceipt, type IssuerDescriptor } from '../src/core/receipt.js';
import { InMemoryStore } from '../src/core/store.js';
import { demoRoutes } from '../src/http/demo.js';
import { createHumanKeyServer, type HumanKeyServer } from '../src/http/server.js';
import { base64urlDecode, base64urlEncode } from '../src/util/base64url.js';
import { utf8Encode } from '../src/util/bytes.js';
import { client, sessionCookieOf, type Call, type CallResult } from './http-client.js';
import { BALLOT_VECTOR, ISSUER, NOW } from './harness.js';

const RP_ID = 'localhost';
const VERIFIER_TOKEN = 'verifier-token-0123456789';
const OPERATOR_TOKEN = 'operator-token-0123456789';

interface Lab {
  server: HumanKeyServer;
  call: Call;
  origin: string;
  clock: FixedClock;
  signer: Ed25519ReceiptSigner;
  requests: InMemoryRequestStore;
  close(): Promise<void>;
}

async function startLab(overrides: Partial<Parameters<typeof createHumanKeyServer>[0]> = {}): Promise<Lab> {
  const clock = new FixedClock(NOW);
  const signer = Ed25519ReceiptSigner.generate(ISSUER);
  const requests = new InMemoryRequestStore();
  // Origins must be known before the port is: bind first on an ephemeral port, then build the server for that origin.
  const probe = createHumanKeyServer({ rp: { rpId: RP_ID, allowedOrigins: ['http://localhost:1'] }, signer, store: new InMemoryStore(), clock, log: () => {} });
  const { port } = await probe.listen(0);
  await probe.close();
  const origin = `http://localhost:${port}`;
  const server = createHumanKeyServer({
    rp: { rpId: RP_ID, allowedOrigins: [origin] },
    signer,
    store: new InMemoryStore(),
    clock,
    requests,
    verifierTokens: [{ id: 'keychain', token: VERIFIER_TOKEN }],
    operatorTokens: [{ id: 'governchain', token: OPERATOR_TOKEN }],
    recoveryHoldSeconds: 30,
    recoveryRateLimit: { limit: 20, windowSeconds: 60 },
    log: () => {},
    ...overrides,
  });
  await server.listen(port);
  return { server, call: client(port), origin, clock, signer, requests, close: () => server.close() };
}

function json(result: CallResult): Record<string, unknown> {
  assert.ok(result.json !== undefined, `expected a JSON body, got ${result.status} ${result.text}`);
  return result.json as Record<string, unknown>;
}

function expectError(result: CallResult, status: number, code: string): void {
  assert.equal(result.status, status, `expected ${status} ${code}, got ${result.status} ${result.text}`);
  assert.equal(json(result)['error'], code, result.text);
}

/** Browser side of enrollment: options JSON -> authenticator -> PublicKeyCredential JSON. */
async function enrollCredential(device: TestAuthenticator, options: Record<string, unknown>, origin: string) {
  const pk = options['publicKey'] as { rp: { id: string }; user: { id: string }; challenge: string; pubKeyCredParams: { alg: number }[] };
  const r = await device.register({ rpId: pk.rp.id, origin, challenge: base64urlDecode(pk.challenge), userHandle: base64urlDecode(pk.user.id), userVerification: 'required', pubKeyCredParams: pk.pubKeyCredParams.map((p) => p.alg) });
  return {
    id: r.credentialId,
    rawId: r.credentialId,
    type: 'public-key',
    authenticatorAttachment: 'platform',
    clientExtensionResults: {},
    response: { clientDataJSON: base64urlEncode(r.clientDataJSON), attestationObject: base64urlEncode(r.attestationObject!), transports: r.transports },
  };
}

async function assertCredential(device: TestAuthenticator, options: Record<string, unknown>, origin: string) {
  const pk = options['publicKey'] as { rpId: string; challenge: string; allowCredentials?: { id: string }[] };
  const a = await device.assert({ rpId: pk.rpId, origin, challenge: base64urlDecode(pk.challenge), userVerification: 'required', ...(pk.allowCredentials ? { allowCredentialIds: pk.allowCredentials.map((c) => c.id) } : {}) });
  return {
    id: a.credentialId,
    rawId: a.credentialId,
    type: 'public-key',
    clientExtensionResults: {},
    response: { clientDataJSON: base64urlEncode(a.clientDataJSON), authenticatorData: base64urlEncode(a.authenticatorData), signature: base64urlEncode(a.signature), userHandle: a.userHandle ? base64urlEncode(a.userHandle) : null },
  };
}

async function enrollNew(lab: Lab, device: TestAuthenticator): Promise<{ session: string; accountId: string; credentialId: string }> {
  const options = await lab.call('POST', '/v1/enrollment/options', { body: {} });
  assert.equal(options.status, 200, options.text);
  const o = json(options);
  const session = o['session'] as string;
  const credential = await enrollCredential(device, o, lab.origin);
  const finish = await lab.call('POST', '/v1/enrollment/finish', { body: { ceremonyId: o['ceremonyId'], credential }, bearer: session });
  assert.equal(finish.status, 201, finish.text);
  const f = json(finish);
  return { session, accountId: f['accountId'] as string, credentialId: f['credentialId'] as string };
}

let requestCounter = 500;
function registerBallot(lab: Lab, subject: string, overrides: Record<string, unknown> = {}): Promise<CallResult> {
  requestCounter += 1;
  const action = { ...BALLOT_VECTOR, request: `req-${requestCounter}`, subject, issuedAt: NOW - 60, expiresAt: NOW + 60, ...overrides };
  return lab.call('PUT', `/v1/requests/${action.request}`, { body: action, bearer: OPERATOR_TOKEN }).then((r) => Object.assign(r, { requestRef: action.request as string }));
}

async function approveViaHttp(lab: Lab, device: TestAuthenticator, session: string, requestRef: string): Promise<{ options: CallResult; finish: CallResult }> {
  const options = await lab.call('POST', '/v1/approval/options', { body: { requestRef }, bearer: session });
  if (options.status !== 200) return { options, finish: options };
  const credential = await assertCredential(device, json(options), lab.origin);
  const finish = await lab.call('POST', '/v1/approval/finish', { body: { ceremonyId: json(options)['ceremonyId'], credential }, bearer: session });
  return { options, finish };
}

test('http: issuer descriptor is public and lets a verifier build its trust store', async () => {
  const lab = await startLab();
  try {
    const res = await lab.call('GET', '/.well-known/humankey/issuer.json');
    assert.equal(res.status, 200);
    const descriptor = res.json as IssuerDescriptor;
    assert.equal(descriptor.issuer, ISSUER);
    assert.equal(descriptor.kid, lab.signer.kid);
    assert.equal(descriptor.typ, 'civic-lab/ControllerReceipt+jws');
    assert.equal(descriptor.publicKeyJwk.kty, 'OKP');
    assert.ok(trustStoreFromDescriptors(descriptor).has(lab.signer.kid));
    assert.match(String(res.headers['content-type']), /^application\/json/);
    assert.equal(res.headers['x-content-type-options'], 'nosniff');
  } finally {
    await lab.close();
  }
});

test('http: enrollment, approval and verification end to end with a bearer session', async () => {
  const lab = await startLab();
  try {
    const device = new TestAuthenticator({ seed: 'phone-1', algorithm: 'ES256' });
    const options = await lab.call('POST', '/v1/enrollment/options', { body: {} });
    assert.equal(options.status, 200);
    const o = json(options);
    assert.equal(o['mode'], 'new-account');
    const pk = o['publicKey'] as Record<string, unknown>;
    assert.deepEqual(pk['rp'], { id: RP_ID, name: 'HumanKey' });
    assert.deepEqual((pk['user'] as Record<string, unknown>)['name'], 'HumanKey passkey');
    assert.deepEqual(pk['pubKeyCredParams'], [{ type: 'public-key', alg: -8 }, { type: 'public-key', alg: -7 }]);
    assert.equal(pk['attestation'], 'none');
    assert.match(o['session'] as string, /^hks_/);
    assert.ok(sessionCookieOf(options));

    const before = await lab.call('GET', '/v1/session', { bearer: o['session'] as string });
    assert.deepEqual((before.json as Record<string, unknown>)['authenticated'], false);

    const credential = await enrollCredential(device, o, lab.origin);
    const finish = await lab.call('POST', '/v1/enrollment/finish', { body: { ceremonyId: o['ceremonyId'], credential }, bearer: o['session'] as string });
    assert.equal(finish.status, 201, finish.text);
    const f = json(finish);
    assert.match(f['accountId'] as string, /^acct_/);
    assert.equal(f['credentialEpoch'], 1);
    const session = f['session'] as string;

    const after = await lab.call('GET', '/v1/session', { bearer: session });
    assert.equal((after.json as Record<string, unknown>)['authenticated'], true);
    assert.equal((after.json as Record<string, unknown>)['accountId'], f['accountId']);

    // The ceremony is single use: a second finish is refused.
    const again = await lab.call('POST', '/v1/enrollment/finish', { body: { ceremonyId: o['ceremonyId'], credential }, bearer: session });
    expectError(again, 409, 'CEREMONY_CONSUMED');

    // The owner learns their subject for the polity; the relying service registers the action for it.
    const subjects = await lab.call('POST', '/v1/subjects', { body: { polity: 'coop-a' }, bearer: session });
    assert.equal(subjects.status, 200);
    const subject = json(subjects)['subject'] as string;
    assert.match(subject, /^[A-Za-z0-9_-]{22}$/);
    const registered = await registerBallot(lab, subject);
    assert.equal(registered.status, 204, registered.text);
    const requestRef = (registered as CallResult & { requestRef: string }).requestRef;

    const approvalOptions = await lab.call('POST', '/v1/approval/options', { body: { requestRef }, bearer: session });
    assert.equal(approvalOptions.status, 200, approvalOptions.text);
    const ao = json(approvalOptions);
    assert.equal((ao['display'] as Record<string, unknown>)['choice'], 'yes');
    assert.equal((ao['display'] as Record<string, unknown>)['request'], requestRef);
    assert.equal(ao['purpose'], 'ballot.cast');
    const apk = ao['publicKey'] as Record<string, unknown>;
    assert.deepEqual(apk['allowCredentials'], [{ type: 'public-key', id: f['credentialId'] }]);

    const assertion = await assertCredential(device, ao, lab.origin);
    const approved = await lab.call('POST', '/v1/approval/finish', { body: { ceremonyId: ao['ceremonyId'], credential: assertion, purpose: 'ballot.cast' }, bearer: session });
    assert.equal(approved.status, 200, approved.text);
    const { receipt, jws } = json(approved) as { receipt: Record<string, unknown>; jws: string };
    assert.equal(receipt['subject'], subject);
    assert.equal(receipt['request'], requestRef);
    assert.equal(receipt['credentialEpoch'], 1);
    assert.ok(!JSON.stringify(receipt).includes(f['accountId'] as string));

    // Replaying the finished ceremony fails.
    const replay = await lab.call('POST', '/v1/approval/finish', { body: { ceremonyId: ao['ceremonyId'], credential: assertion }, bearer: session });
    expectError(replay, 409, 'CEREMONY_CONSUMED');

    // A verifier checks the JWS against the published descriptor and the status endpoint.
    const descriptor = (await lab.call('GET', '/.well-known/humankey/issuer.json')).json as IssuerDescriptor;
    const verified = verifyControllerReceipt(jws, { trust: trustStoreFromDescriptors(descriptor), now: NOW + 1, expect: { aud: 'governchain-lab', polity: 'coop-a', request: requestRef } });
    assert.equal(verified.subject, subject);
    const status = await lab.call('GET', `/v1/status/coop-a/${subject}`, { bearer: VERIFIER_TOKEN });
    assert.equal(status.status, 200, status.text);
    assert.deepEqual(status.json, { epoch: 1, active: true });

    // And the service's own verify route agrees.
    const check = await lab.call('POST', '/v1/receipts/verify', { body: { jws, expect: { polity: 'coop-a', request: requestRef } } });
    assert.equal(check.status, 200);
    assert.equal(json(check)['valid'], true);
    const wrongScope = await lab.call('POST', '/v1/receipts/verify', { body: { jws, expect: { polity: 'coop-b' } } });
    assert.deepEqual(json(wrongScope)['valid'], false);
    assert.equal(json(wrongScope)['error'], 'WRONG_SCOPE');
    const sigStart = jws.lastIndexOf('.') + 1;
    const flipped = jws[sigStart + 10] === 'A' ? 'B' : 'A';
    const tampered = await lab.call('POST', '/v1/receipts/verify', { body: { jws: jws.slice(0, sigStart + 10) + flipped + jws.slice(sigStart + 11) } });
    assert.equal(json(tampered)['valid'], false);
    assert.equal(json(tampered)['error'], 'INVALID_SIGNATURE');

    // Cancel produces no receipt and consumes the ceremony.
    const reg2 = await registerBallot(lab, subject);
    const ao2 = await lab.call('POST', '/v1/approval/options', { body: { requestRef: (reg2 as CallResult & { requestRef: string }).requestRef }, bearer: session });
    const cancelled = await lab.call('POST', '/v1/approval/cancel', { body: { ceremonyId: json(ao2)['ceremonyId'] }, bearer: session });
    assert.equal(cancelled.status, 204);
    const afterCancel = await lab.call('POST', '/v1/approval/finish', { body: { ceremonyId: json(ao2)['ceremonyId'], credential: await assertCredential(device, json(ao2), lab.origin) }, bearer: session });
    expectError(afterCancel, 409, 'CEREMONY_CANCELLED');
  } finally {
    await lab.close();
  }
});

test('http: cookie sessions work from the allowed origin and are refused cross-site', async () => {
  const lab = await startLab();
  try {
    const device = new TestAuthenticator({ seed: 'phone-1' });
    const options = await lab.call('POST', '/v1/enrollment/options', { body: {}, origin: lab.origin });
    const cookie = sessionCookieOf(options)!;
    assert.ok(cookie);
    const setCookie = String(options.headers['set-cookie']);
    assert.match(setCookie, /HttpOnly/);
    assert.match(setCookie, /SameSite=Strict/);
    assert.doesNotMatch(setCookie, /Secure/, 'http://localhost origins do not get Secure cookies');
    const o = json(options);
    const credential = await enrollCredential(device, o, lab.origin);

    // No Origin header with a cookie session: refused (CSRF guard).
    const noOrigin = await lab.call('POST', '/v1/enrollment/finish', { body: { ceremonyId: o['ceremonyId'], credential }, cookie });
    expectError(noOrigin, 403, 'ORIGIN_REQUIRED');
    // Wrong Origin: refused even with a bearer token.
    const wrongOrigin = await lab.call('POST', '/v1/enrollment/finish', { body: { ceremonyId: o['ceremonyId'], credential }, cookie, origin: 'https://evil.example' });
    expectError(wrongOrigin, 403, 'ORIGIN_NOT_ALLOWED');
    const nullOrigin = await lab.call('POST', '/v1/enrollment/finish', { body: { ceremonyId: o['ceremonyId'], credential }, bearer: o['session'] as string, origin: 'null' });
    expectError(nullOrigin, 403, 'ORIGIN_NOT_ALLOWED');
    // The ceremony was not consumed by refused requests that never reached it.
    const ok = await lab.call('POST', '/v1/enrollment/finish', { body: { ceremonyId: o['ceremonyId'], credential }, cookie, origin: lab.origin });
    assert.equal(ok.status, 201, ok.text);
    const authenticatedCookie = sessionCookieOf(ok)!;
    assert.equal(authenticatedCookie, cookie, 'the same token is upgraded to an authenticated session');

    const me = await lab.call('GET', '/v1/session', { cookie });
    assert.equal((me.json as Record<string, unknown>)['authenticated'], true);

    // Enrolling another account while authenticated is refused; add-device is the way to attach a second passkey.
    expectError(await lab.call('POST', '/v1/enrollment/options', { body: {}, cookie, origin: lab.origin }), 409, 'ALREADY_AUTHENTICATED');
    const second = new TestAuthenticator({ seed: 'key-2', algorithm: 'ES256' });
    const addOptions = await lab.call('POST', '/v1/enrollment/options', { body: { mode: 'add-device' }, cookie, origin: lab.origin });
    assert.equal(addOptions.status, 200, addOptions.text);
    const added = await lab.call('POST', '/v1/enrollment/finish', { body: { ceremonyId: json(addOptions)['ceremonyId'], credential: await enrollCredential(second, json(addOptions), lab.origin) }, cookie, origin: lab.origin });
    assert.equal(added.status, 201, added.text);
    assert.equal(json(added)['accountId'], json(ok)['accountId']);

    const logout = await lab.call('POST', '/v1/session/logout', { body: {}, cookie, origin: lab.origin });
    assert.equal(logout.status, 204);
    assert.match(String(logout.headers['set-cookie']), /Max-Age=0/);
    const gone = await lab.call('GET', '/v1/session', { cookie });
    assert.equal((gone.json as Record<string, unknown>)['authenticated'], false);
  } finally {
    await lab.close();
  }
});

test('http: sign-in with a discoverable credential binds a fresh session to the account', async () => {
  const lab = await startLab();
  try {
    const device = new TestAuthenticator({ seed: 'phone-1', algorithm: 'ES256' });
    const enrolled = await enrollNew(lab, device);
    const options = await lab.call('POST', '/v1/session/options', { body: {} });
    assert.equal(options.status, 200);
    const o = json(options);
    assert.notEqual(o['session'], enrolled.session);
    const pk = o['publicKey'] as Record<string, unknown>;
    assert.equal(pk['allowCredentials'], undefined, 'discoverable: the authenticator chooses');
    assert.equal(pk['userVerification'], 'required');
    const credential = await assertCredential(device, o, lab.origin);
    const finish = await lab.call('POST', '/v1/session/finish', { body: { ceremonyId: o['ceremonyId'], credential }, bearer: o['session'] as string });
    assert.equal(finish.status, 200, finish.text);
    assert.equal(json(finish)['accountId'], enrolled.accountId);
    const me = await lab.call('GET', '/v1/session', { bearer: o['session'] as string });
    assert.equal((me.json as Record<string, unknown>)['accountId'], enrolled.accountId);

    // A replayed sign-in assertion fails on the consumed ceremony, and a fresh ceremony fails on the counter.
    expectError(await lab.call('POST', '/v1/session/finish', { body: { ceremonyId: o['ceremonyId'], credential }, bearer: o['session'] as string }), 409, 'CEREMONY_CONSUMED');
    const o2 = json(await lab.call('POST', '/v1/session/options', { body: {} }));
    const replayed = { ...credential };
    expectError(await lab.call('POST', '/v1/session/finish', { body: { ceremonyId: o2['ceremonyId'], credential: replayed }, bearer: o2['session'] as string }), 400, 'CHALLENGE_MISMATCH');
    // An unknown credential cannot sign in.
    const stranger = new TestAuthenticator({ seed: 'stranger' });
    await stranger.register({ rpId: RP_ID, origin: lab.origin, challenge: new Uint8Array(32), userHandle: new Uint8Array(16), userVerification: 'required', pubKeyCredParams: [-8] });
    const o3 = json(await lab.call('POST', '/v1/session/options', { body: {} }));
    expectError(await lab.call('POST', '/v1/session/finish', { body: { ceremonyId: o3['ceremonyId'], credential: await assertCredential(stranger, o3, lab.origin) }, bearer: o3['session'] as string }), 404, 'UNKNOWN_CREDENTIAL');
  } finally {
    await lab.close();
  }
});

test('http: strict transport validation', async () => {
  const lab = await startLab();
  try {
    expectError(await lab.call('POST', '/v1/enrollment/options', { body: {}, contentType: 'text/plain' }), 415, 'UNSUPPORTED_MEDIA_TYPE');
    expectError(await lab.call('POST', '/v1/enrollment/options', { body: {}, contentType: 'application/x-www-form-urlencoded' }), 415, 'UNSUPPORTED_MEDIA_TYPE');
    assert.equal((await lab.call('POST', '/v1/enrollment/options', { body: {}, contentType: 'application/json; charset=utf-8' })).status, 200);
    expectError(await lab.call('POST', '/v1/enrollment/options', { rawBody: utf8Encode('{not json') }), 400, 'MALFORMED_JSON');
    expectError(await lab.call('POST', '/v1/enrollment/options', { rawBody: utf8Encode('[]') }), 400, 'MALFORMED_JSON');
    expectError(await lab.call('POST', '/v1/enrollment/options', { rawBody: new Uint8Array([0xff, 0xfe]) }), 400, 'MALFORMED_JSON');
    expectError(await lab.call('POST', '/v1/enrollment/options', { body: { mode: 'new-account', extra: 1 } }), 400, 'BAD_REQUEST');
    expectError(await lab.call('POST', '/v1/enrollment/options', { body: { mode: 'sideways' } }), 400, 'BAD_REQUEST');
    expectError(await lab.call('POST', '/v1/enrollment/options', { body: { mode: 'recovery' } }), 400, 'BAD_REQUEST');
    expectError(await lab.call('POST', '/v1/enrollment/options', { body: { caseId: 'x' } }), 400, 'BAD_REQUEST');
    expectError(await lab.call('POST', '/v1/enrollment/options', { rawBody: utf8Encode(JSON.stringify({ pad: 'x'.repeat(70 * 1024) })) }), 413, 'PAYLOAD_TOO_LARGE');
    expectError(await lab.call('GET', '/v1/nothing'), 404, 'NOT_FOUND');
    expectError(await lab.call('GET', '/v1/enrollment/options'), 405, 'METHOD_NOT_ALLOWED');
    expectError(await lab.call('POST', '/v1/approval/options', { body: { requestRef: 'req-1' } }), 401, 'AUTHENTICATION_REQUIRED');
    expectError(await lab.call('POST', '/v1/enrollment/finish', { body: { ceremonyId: 'cer_x', credential: {} } }), 401, 'SESSION_REQUIRED');
    expectError(await lab.call('POST', '/v1/subjects', { body: { polity: 'coop-a' }, bearer: 'hks_unknown' }), 401, 'AUTHENTICATION_REQUIRED');

    // Credential JSON strictness.
    const device = new TestAuthenticator({ seed: 'phone-1' });
    const o = json(await lab.call('POST', '/v1/enrollment/options', { body: {} }));
    const session = o['session'] as string;
    const good = await enrollCredential(device, o, lab.origin);
    const finishWith = (credential: unknown) => lab.call('POST', '/v1/enrollment/finish', { body: { ceremonyId: o['ceremonyId'], credential }, bearer: session });
    expectError(await finishWith({ ...good, rawId: 'AAAA' }), 400, 'BAD_REQUEST');
    expectError(await finishWith({ ...good, type: 'password' }), 400, 'BAD_REQUEST');
    expectError(await finishWith({ ...good, response: { ...good.response, extra: 1 } }), 400, 'BAD_REQUEST');
    expectError(await finishWith({ ...good, response: { clientDataJSON: good.response.clientDataJSON } }), 400, 'BAD_REQUEST');
    expectError(await finishWith({ ...good, response: { ...good.response, attestationObject: 'not*base64url' } }), 400, 'BAD_REQUEST');
    expectError(await finishWith({ ...good, id: 'not*base64url' }), 400, 'BAD_REQUEST');
    // Rejected bodies never reached the ceremony, so it is still usable; a wrong session is, and consumes it.
    expectError(await lab.call('POST', '/v1/enrollment/finish', { body: { ceremonyId: o['ceremonyId'], credential: good }, bearer: json(await lab.call('POST', '/v1/enrollment/options', { body: {} }))['session'] as string }), 403, 'SESSION_MISMATCH');
    expectError(await finishWith(good), 409, 'CEREMONY_CONSUMED');
  } finally {
    await lab.close();
  }
});

test('http: status lookups need a verifier token and never reveal account ids', async () => {
  const lab = await startLab();
  try {
    const device = new TestAuthenticator({ seed: 'phone-1' });
    const { session, accountId } = await enrollNew(lab, device);
    const subject = json(await lab.call('POST', '/v1/subjects', { body: { polity: 'coop-a' }, bearer: session }))['subject'] as string;
    expectError(await lab.call('GET', `/v1/status/coop-a/${subject}`), 403, 'VERIFIER_TOKEN_REQUIRED');
    expectError(await lab.call('GET', `/v1/status/coop-a/${subject}`, { bearer: 'wrong-token-0123456789' }), 403, 'VERIFIER_TOKEN_REQUIRED');
    expectError(await lab.call('GET', `/v1/status/coop-a/${subject}`, { bearer: OPERATOR_TOKEN }), 403, 'VERIFIER_TOKEN_REQUIRED');
    expectError(await lab.call('GET', `/v1/status/coop-a/${subject}`, { bearer: session }), 403, 'VERIFIER_TOKEN_REQUIRED');
    const ok = await lab.call('GET', `/v1/status/coop-a/${subject}`, { bearer: VERIFIER_TOKEN });
    assert.deepEqual(ok.json, { epoch: 1, active: true });
    assert.ok(!ok.text.includes(accountId));
    expectError(await lab.call('GET', `/v1/status/coop-b/${subject}`, { bearer: VERIFIER_TOKEN }), 404, 'SUBJECT_UNKNOWN');
    expectError(await lab.call('GET', `/v1/status/coop-a/${accountId}`, { bearer: VERIFIER_TOKEN }), 404, 'SUBJECT_UNKNOWN');
    expectError(await lab.call('GET', `/v1/status/coop-a/`, { bearer: VERIFIER_TOKEN }), 404, 'NOT_FOUND');
  } finally {
    await lab.close();
  }
});

test('http: operators register immutable actions; the ceremony refuses what does not match', async () => {
  const lab = await startLab();
  try {
    const device = new TestAuthenticator({ seed: 'phone-1' });
    const { session } = await enrollNew(lab, device);
    const subject = json(await lab.call('POST', '/v1/subjects', { body: { polity: 'coop-a' }, bearer: session }))['subject'] as string;
    const action = { ...BALLOT_VECTOR, request: 'req-op-1', subject, issuedAt: NOW - 60, expiresAt: NOW + 60 };
    expectError(await lab.call('PUT', '/v1/requests/req-op-1', { body: action }), 403, 'OPERATOR_TOKEN_REQUIRED');
    expectError(await lab.call('PUT', '/v1/requests/req-op-1', { body: action, bearer: VERIFIER_TOKEN }), 403, 'OPERATOR_TOKEN_REQUIRED');
    expectError(await lab.call('PUT', '/v1/requests/req-op-2', { body: action, bearer: OPERATOR_TOKEN }), 400, 'BINDING_MISMATCH');
    expectError(await lab.call('PUT', '/v1/requests/req-op-1', { body: { ...action, choice: 'maybe' }, bearer: OPERATOR_TOKEN }), 400, 'INVALID_SCHEMA');
    expectError(await lab.call('PUT', '/v1/requests/req-op-1', { body: { ...action, expiresAt: NOW - 1 }, bearer: OPERATOR_TOKEN }), 400, 'EXPIRED');
    assert.equal((await lab.call('PUT', '/v1/requests/req-op-1', { body: action, bearer: OPERATOR_TOKEN })).status, 204);
    expectError(await lab.call('POST', '/v1/approval/options', { body: { requestRef: 'req-missing' }, bearer: session }), 404, 'REQUEST_NOT_FOUND');
    // A ballot for another subject cannot be approved by this account.
    await registerBallot(lab, 'someone-else').then((r) => assert.equal(r.status, 204));
    expectError(await lab.call('POST', '/v1/approval/options', { body: { requestRef: `req-${requestCounter}` }, bearer: session }), 400, 'SUBJECT_MISMATCH');
    // Purpose must match between options and finish.
    const o = json(await lab.call('POST', '/v1/approval/options', { body: { requestRef: 'req-op-1', purpose: 'vote' }, bearer: session }));
    expectError(await lab.call('POST', '/v1/approval/finish', { body: { ceremonyId: o['ceremonyId'], credential: await assertCredential(device, o, lab.origin), purpose: 'other' }, bearer: session }), 400, 'PURPOSE_MISMATCH');
    // A changed proposal under the old challenge is refused.
    const o2 = json(await lab.call('POST', '/v1/approval/options', { body: { requestRef: 'req-op-1' }, bearer: session }));
    assert.equal((await lab.call('PUT', '/v1/requests/req-op-1', { body: { ...action, choice: 'no' }, bearer: OPERATOR_TOKEN })).status, 204);
    expectError(await lab.call('POST', '/v1/approval/finish', { body: { ceremonyId: o2['ceremonyId'], credential: await assertCredential(device, o2, lab.origin) }, bearer: session }), 409, 'BINDING_MISMATCH');
  } finally {
    await lab.close();
  }
});

test('http: recovery channel is generic and rate limited; the lifecycle runs through operator routes', async () => {
  const lab = await startLab({ recoveryRateLimit: { limit: 3, windowSeconds: 60 } });
  try {
    const device = new TestAuthenticator({ seed: 'phone-1', algorithm: 'ES256' });
    const { session, accountId } = await enrollNew(lab, device);
    const subject = json(await lab.call('POST', '/v1/subjects', { body: { polity: 'coop-a' }, bearer: session }))['subject'] as string;
    const reg = await registerBallot(lab, subject);
    const first = await approveViaHttp(lab, device, session, (reg as CallResult & { requestRef: string }).requestRef);
    assert.equal(first.finish.status, 200, first.finish.text);
    const oldJws = json(first.finish)['jws'] as string;

    // Unknown accounts get the same answer as real ones.
    const unknown = await lab.call('POST', '/v1/recovery', { body: { accountId: 'acct_nobody', lostAllAuthenticators: true } });
    assert.equal(unknown.status, 202);
    const opened = await lab.call('POST', '/v1/recovery', { body: { accountId, lostAllAuthenticators: true, channel: 'support-form' } });
    assert.equal(opened.status, 202);
    assert.deepEqual(opened.json, unknown.json);
    const duplicate = await lab.call('POST', '/v1/recovery', { body: { accountId, lostAllAuthenticators: true } });
    assert.equal(duplicate.status, 202);
    assert.deepEqual(duplicate.json, unknown.json);
    expectError(await lab.call('POST', '/v1/recovery', { body: { accountId, lostAllAuthenticators: true } }), 429, 'RATE_LIMITED');
    expectError(await lab.call('POST', '/v1/recovery', { body: { accountId, lostAllAuthenticators: 'yes' } }), 400, 'BAD_REQUEST');

    // Issuance is suspended while the case is live.
    const reg2 = await registerBallot(lab, subject);
    expectError((await approveViaHttp(lab, device, session, (reg2 as CallResult & { requestRef: string }).requestRef)).options, 409, 'ACCOUNT_SUSPENDED');

    // The operator sees the case; the person's channel never gets its id.
    expectError(await lab.call('GET', `/v1/recovery/cases?accountId=${accountId}`), 403, 'OPERATOR_TOKEN_REQUIRED');
    const list = json(await lab.call('GET', `/v1/recovery/cases?accountId=${accountId}`, { bearer: OPERATOR_TOKEN }));
    const cases = list['cases'] as Record<string, unknown>[];
    assert.equal(cases.length, 1);
    const caseId = cases[0]!['caseId'] as string;
    assert.equal(cases[0]!['state'], 'held');
    assert.equal(cases[0]!['requiresReview'], true);
    assert.equal(cases[0]!['channel'], 'http:support-form');
    expectError(await lab.call('GET', `/v1/recovery/cases?accountId=${accountId}&other=1`, { bearer: OPERATOR_TOKEN }), 400, 'BAD_REQUEST');
    assert.equal(json(await lab.call('GET', `/v1/recovery/cases/${caseId}`, { bearer: OPERATOR_TOKEN }))['caseId'], caseId);
    expectError(await lab.call('GET', `/v1/recovery/cases/case_nope`, { bearer: OPERATOR_TOKEN }), 404, 'CASE_NOT_FOUND');

    // Completion needs review and the hold.
    expectError(await lab.call('POST', `/v1/recovery/cases/${caseId}/complete`, { body: {}, bearer: OPERATOR_TOKEN }), 409, 'REVIEW_REQUIRED');
    expectError(await lab.call('POST', `/v1/recovery/cases/${caseId}/review`, { body: { decision: 'approve', decisionRef: 'rev-1' } }), 403, 'OPERATOR_TOKEN_REQUIRED');
    const reviewed = json(await lab.call('POST', `/v1/recovery/cases/${caseId}/review`, { body: { decision: 'approve', decisionRef: 'rev-1' }, bearer: OPERATOR_TOKEN }));
    assert.equal(reviewed['state'], 'approved');
    assert.equal(reviewed['reviewer'], 'governchain');
    expectError(await lab.call('POST', `/v1/recovery/cases/${caseId}/complete`, { body: {}, bearer: OPERATOR_TOKEN }), 409, 'HOLD_ACTIVE');
    lab.clock.advance(30);
    const completed = json(await lab.call('POST', `/v1/recovery/cases/${caseId}/complete`, { body: {}, bearer: OPERATOR_TOKEN }));
    assert.equal(completed['newEpoch'], 2);
    assert.equal(completed['revokedCredentials'], 1);
    assert.equal(completed['sessionsRevoked'], 1);

    // The old session is gone, the old receipt is revoked, the status shows epoch 2.
    expectError(await lab.call('POST', '/v1/subjects', { body: { polity: 'coop-a' }, bearer: session }), 401, 'AUTHENTICATION_REQUIRED');
    const check = json(await lab.call('POST', '/v1/receipts/verify', { body: { jws: oldJws } }));
    assert.equal(check['valid'], false);
    assert.equal(check['error'], 'REVOKED');
    assert.deepEqual((await lab.call('GET', `/v1/status/coop-a/${subject}`, { bearer: VERIFIER_TOKEN })).json, { epoch: 2, active: true });

    // The lost device cannot sign in; the new device enrols through the case and approves for the same subject.
    const so = json(await lab.call('POST', '/v1/session/options', { body: {} }));
    expectError(await lab.call('POST', '/v1/session/finish', { body: { ceremonyId: so['ceremonyId'], credential: await assertCredential(device, so, lab.origin) }, bearer: so['session'] as string }), 409, 'CREDENTIAL_REVOKED');
    const newDevice = new TestAuthenticator({ seed: 'phone-2', algorithm: 'ES256' });
    expectError(await lab.call('POST', '/v1/enrollment/options', { body: { mode: 'recovery', caseId: 'case_wrong', accountId } }), 403, 'NOT_AUTHORIZED');
    const ro = json(await lab.call('POST', '/v1/enrollment/options', { body: { mode: 'recovery', caseId, accountId } }));
    assert.equal(ro['mode'], 'recovery');
    const rf = await lab.call('POST', '/v1/enrollment/finish', { body: { ceremonyId: ro['ceremonyId'], credential: await enrollCredential(newDevice, ro, lab.origin) }, bearer: ro['session'] as string });
    assert.equal(rf.status, 201, rf.text);
    assert.equal(json(rf)['accountId'], accountId);
    assert.equal(json(rf)['credentialEpoch'], 2);
    const newSession = json(rf)['session'] as string;
    assert.equal(json(await lab.call('POST', '/v1/subjects', { body: { polity: 'coop-a' }, bearer: newSession }))['subject'], subject);
    const reg3 = await registerBallot(lab, subject, { issuedAt: NOW, expiresAt: NOW + 90 });
    const second = await approveViaHttp(lab, newDevice, newSession, (reg3 as CallResult & { requestRef: string }).requestRef);
    assert.equal(second.finish.status, 200, second.finish.text);
    assert.equal((json(second.finish)['receipt'] as Record<string, unknown>)['credentialEpoch'], 2);
    assert.equal(json(await lab.call('POST', '/v1/receipts/verify', { body: { jws: json(second.finish)['jws'] } }))['valid'], true);
    // The case cannot be used twice.
    expectError(await lab.call('POST', '/v1/enrollment/options', { body: { mode: 'recovery', caseId, accountId } }), 403, 'NOT_AUTHORIZED');
  } finally {
    await lab.close();
  }
});

test('http: the owner can cancel a recovery case from a registered device; appeals are generic', async () => {
  const lab = await startLab();
  try {
    const device = new TestAuthenticator({ seed: 'phone-1' });
    const { session, accountId } = await enrollNew(lab, device);
    const other = await enrollNew(lab, new TestAuthenticator({ seed: 'someone-else' }));
    assert.equal((await lab.call('POST', '/v1/recovery', { body: { accountId, lostAllAuthenticators: false } })).status, 202);
    const cases = json(await lab.call('GET', `/v1/recovery/cases?accountId=${accountId}`, { bearer: OPERATOR_TOKEN }))['cases'] as Record<string, unknown>[];
    const caseId = cases[0]!['caseId'] as string;
    expectError(await lab.call('POST', `/v1/recovery/cases/${caseId}/cancel`, { body: {} }), 401, 'AUTHENTICATION_REQUIRED');
    expectError(await lab.call('POST', `/v1/recovery/cases/${caseId}/cancel`, { body: {}, bearer: other.session }), 404, 'CASE_NOT_FOUND');
    const cancelled = json(await lab.call('POST', `/v1/recovery/cases/${caseId}/cancel`, { body: {}, bearer: session }));
    assert.equal(cancelled['state'], 'cancelled');
    expectError(await lab.call('POST', `/v1/recovery/cases/${caseId}/cancel`, { body: {}, bearer: OPERATOR_TOKEN }), 409, 'INVALID_STATE');
    // Appeals: denied case -> appealed; unknown case -> same generic answer.
    assert.equal((await lab.call('POST', '/v1/recovery', { body: { accountId, lostAllAuthenticators: true } })).status, 202);
    const cases2 = json(await lab.call('GET', `/v1/recovery/cases?accountId=${accountId}`, { bearer: OPERATOR_TOKEN }))['cases'] as Record<string, unknown>[];
    const caseId2 = cases2.find((c) => c['state'] === 'held')!['caseId'] as string;
    assert.equal(json(await lab.call('POST', `/v1/recovery/cases/${caseId2}/review`, { body: { decision: 'deny', decisionRef: 'rev-2', reviewer: 'desk-1' }, bearer: OPERATOR_TOKEN }))['state'], 'denied');
    const appealed = await lab.call('POST', `/v1/recovery/cases/${caseId2}/appeal`, { body: { appealRef: 'appeal-1' } });
    assert.equal(appealed.status, 202);
    const nothing = await lab.call('POST', `/v1/recovery/cases/case_nope/appeal`, { body: { appealRef: 'appeal-1' } });
    assert.equal(nothing.status, 202);
    assert.deepEqual(nothing.json, appealed.json);
    assert.equal(json(await lab.call('GET', `/v1/recovery/cases/${caseId2}`, { bearer: OPERATOR_TOKEN }))['state'], 'appealed');
  } finally {
    await lab.close();
  }
});

test('http: the demo page is served with a strict CSP and its ballot route needs a session', async () => {
  const lab = await startLab({ extraRoutes: demoRoutes() });
  try {
    const page = await lab.call('GET', '/');
    assert.equal(page.status, 200);
    assert.match(String(page.headers['content-type']), /^text\/html/);
    assert.match(String(page.headers['content-security-policy']), /default-src 'none'; script-src 'self'/);
    assert.match(page.text, /<script src="\/demo.js">/);
    assert.match(String((await lab.call('GET', '/demo.js')).headers['content-type']), /^text\/javascript/);
    assert.match(String((await lab.call('GET', '/demo.css')).headers['content-type']), /^text\/css/);
    expectError(await lab.call('GET', '/demo.html'), 404, 'NOT_FOUND');
    expectError(await lab.call('POST', '/v1/demo/ballot', { body: {} }), 401, 'AUTHENTICATION_REQUIRED');
    const device = new TestAuthenticator({ seed: 'phone-1', algorithm: 'ES256' });
    const { session } = await enrollNew(lab, device);
    const ballot = await lab.call('POST', '/v1/demo/ballot', { body: {}, bearer: session });
    assert.equal(ballot.status, 201, ballot.text);
    const b = json(ballot) as { requestRef: string; action: Record<string, unknown> };
    assert.equal(b.action['polity'], 'coop-a');
    assert.equal(b.action['subject'], json(await lab.call('POST', '/v1/subjects', { body: { polity: 'coop-a' }, bearer: session }))['subject']);
    const { finish } = await approveViaHttp(lab, device, session, b.requestRef);
    assert.equal(finish.status, 200, finish.text);
    // The demo is off by default: without extraRoutes the page and route do not exist.
    const plain = await startLab();
    try {
      expectError(await plain.call('GET', '/'), 404, 'NOT_FOUND');
      expectError(await plain.call('POST', '/v1/demo/ballot', { body: {}, bearer: session }), 404, 'NOT_FOUND');
    } finally {
      await plain.close();
    }
  } finally {
    await lab.close();
  }
});
