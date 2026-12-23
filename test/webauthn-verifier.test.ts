// StandardWebAuthnVerifier against vectors built by hand in this file from
// node:crypto keys: no TestAuthenticator, so the verifier is checked against
// the byte layouts of WebAuthn §6.1, §6.5 and RFC 9052/9053 directly.

import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign, type KeyObject } from 'node:crypto';
import { COSE_ALG_EDDSA, COSE_ALG_ES256, StandardWebAuthnVerifier, VerificationError, decodeCbor, ecdsaDerToP1363, ecdsaP1363ToDer, encodeCbor, type CborMap } from '../src/authenticators/index.js';
import { TestAuthenticator } from '../src/authenticators/test-authenticator.js';
import { base64urlDecode, base64urlEncode } from '../src/util/base64url.js';
import { concatBytes, randomBytesOf, sha256, u32be, utf8Encode } from '../src/util/bytes.js';
import { approve, ballotFor, codeOf, enrollNewAccount, makeLab } from './harness.js';

const RP_ID = 'localhost';
const ORIGIN = 'http://localhost:4100';
const verifier = new StandardWebAuthnVerifier();

type Alg = typeof COSE_ALG_EDDSA | typeof COSE_ALG_ES256;

interface Key {
  alg: Alg;
  privateKey: KeyObject;
  cose: CborMap;
  raw: Uint8Array;
}

function newKey(alg: Alg): Key {
  if (alg === COSE_ALG_EDDSA) {
    const { privateKey } = generateKeyPairSync('ed25519');
    const x = base64urlDecode(privateKey.export({ format: 'jwk' }).x!);
    return { alg, privateKey, raw: x, cose: new Map<number, number | Uint8Array>([[1, 1], [3, -8], [-1, 6], [-2, x]]) };
  }
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = privateKey.export({ format: 'jwk' });
  const x = base64urlDecode(jwk.x!);
  const y = base64urlDecode(jwk.y!);
  return { alg, privateKey, raw: concatBytes(new Uint8Array([4]), x, y), cose: new Map<number, number | Uint8Array>([[1, 2], [3, -7], [-1, 1], [-2, x], [-3, y]]) };
}

function signWith(key: Key, data: Uint8Array): Uint8Array {
  if (key.alg === COSE_ALG_EDDSA) return sign(null, data, key.privateKey);
  return sign('sha256', data, key.privateKey); // DER, as authenticators emit it
}

function clientData(type: 'webauthn.create' | 'webauthn.get', challenge: Uint8Array, origin = ORIGIN, extra: Record<string, unknown> = {}): Uint8Array {
  return utf8Encode(JSON.stringify({ type, challenge: base64urlEncode(challenge), origin, crossOrigin: false, ...extra }));
}

interface AuthDataInput {
  rpId?: string;
  flags?: number;
  signCount?: number;
  credentialId?: Uint8Array;
  coseKey?: Uint8Array;
  aaguid?: Uint8Array;
  extensions?: Uint8Array;
}

function authData(input: AuthDataInput): Uint8Array {
  const parts: Uint8Array[] = [sha256(utf8Encode(input.rpId ?? RP_ID)), new Uint8Array([input.flags ?? 0x45]), u32be(input.signCount ?? 0)];
  if (input.credentialId && input.coseKey) {
    const id = input.credentialId;
    parts.push(input.aaguid ?? new Uint8Array(16), new Uint8Array([id.length >> 8, id.length & 255]), id, input.coseKey);
  }
  if (input.extensions) parts.push(input.extensions);
  return concatBytes(...parts);
}

function attestationObject(fmt: string, attStmt: CborMap, data: Uint8Array): Uint8Array {
  return encodeCbor(new Map<string, string | CborMap | Uint8Array>([['fmt', fmt], ['attStmt', attStmt], ['authData', data]]));
}

interface RegistrationVector {
  key: Key;
  credentialId: Uint8Array;
  challenge: Uint8Array;
  clientDataJSON: Uint8Array;
  authenticatorData: Uint8Array;
  attestationObject: Uint8Array;
}

function registration(alg: Alg, overrides: { fmt?: string; attStmt?: CborMap; authData?: AuthDataInput; origin?: string; crossOrigin?: boolean } = {}): RegistrationVector {
  const key = newKey(alg);
  const credentialId = randomBytesOf(16);
  const challenge = randomBytesOf(32);
  const clientDataJSON = clientData('webauthn.create', challenge, overrides.origin, overrides.crossOrigin ? { crossOrigin: true } : {});
  const data = authData({ credentialId, coseKey: encodeCbor(key.cose), flags: 0x45, ...overrides.authData });
  let attStmt = overrides.attStmt;
  const fmt = overrides.fmt ?? 'none';
  if (!attStmt) {
    attStmt = new Map();
    if (fmt === 'packed') {
      attStmt.set('alg', alg);
      attStmt.set('sig', signWith(key, concatBytes(data, sha256(clientDataJSON))));
    }
  }
  return { key, credentialId, challenge, clientDataJSON, authenticatorData: data, attestationObject: attestationObject(fmt, attStmt, data) };
}

async function verifyRegistration(v: RegistrationVector, options: { origins?: string[]; rpId?: string; requireUv?: boolean } = {}) {
  return verifier.verifyRegistration({
    response: { credentialId: base64urlEncode(v.credentialId), clientDataJSON: v.clientDataJSON, attestationObject: v.attestationObject },
    expectedChallenge: v.challenge,
    expectedOrigins: options.origins ?? [ORIGIN],
    expectedRpId: options.rpId ?? RP_ID,
    requireUserVerification: options.requireUv ?? true,
  });
}

function assertion(v: RegistrationVector, options: { signCount?: number; flags?: number; rpId?: string; origin?: string; challenge?: Uint8Array; tamper?: (sig: Uint8Array) => Uint8Array } = {}) {
  const challenge = options.challenge ?? randomBytesOf(32);
  const clientDataJSON = clientData('webauthn.get', challenge, options.origin);
  const data = authData({ flags: options.flags ?? 0x05, signCount: options.signCount ?? 1, ...(options.rpId ? { rpId: options.rpId } : {}) });
  let signature = signWith(v.key, concatBytes(data, sha256(clientDataJSON)));
  if (options.tamper) signature = options.tamper(signature);
  return { challenge, response: { credentialId: base64urlEncode(v.credentialId), clientDataJSON, authenticatorData: data, signature, userHandle: null } };
}

async function verifyAssertion(v: RegistrationVector, a: ReturnType<typeof assertion>, options: { storedCount?: number; origins?: string[]; rpId?: string; expectedChallenge?: Uint8Array } = {}) {
  return verifier.verifyAuthentication({
    response: a.response,
    expectedChallenge: options.expectedChallenge ?? a.challenge,
    expectedOrigins: options.origins ?? [ORIGIN],
    expectedRpId: options.rpId ?? RP_ID,
    requireUserVerification: true,
    credential: { credentialId: base64urlEncode(v.credentialId), publicKey: v.key.raw, algorithm: v.key.alg, signCount: options.storedCount ?? 0 },
  });
}

function code(error: unknown): string {
  if (error instanceof VerificationError) return error.code;
  throw error;
}

for (const [name, alg] of [['EdDSA', COSE_ALG_EDDSA], ['ES256', COSE_ALG_ES256]] as const) {
  test(`${name}: "none" registration then assertion verifies; counter and flags are reported`, async () => {
    const v = registration(alg);
    const reg = await verifyRegistration(v);
    assert.equal(reg.algorithm, alg);
    assert.equal(reg.attestationFormat, 'none');
    assert.equal(reg.aaguid, '0'.repeat(32));
    assert.equal(reg.credentialId, base64urlEncode(v.credentialId));
    assert.deepEqual(Array.from(reg.publicKey), Array.from(v.key.raw));
    assert.equal(reg.publicKey.length, alg === COSE_ALG_EDDSA ? 32 : 65);
    assert.equal(reg.signCount, 0);
    assert.equal(reg.userVerified, true);

    const a = assertion(v, { signCount: 7, flags: 0x1d });
    const auth = await verifyAssertion(v, a, { storedCount: 3 });
    assert.equal(auth.newSignCount, 7);
    assert.equal(auth.userVerified, true);
    assert.equal(auth.backupState, true);
  });

  test(`${name}: packed self-attestation verifies; a tampered statement does not`, async () => {
    const v = registration(alg, { fmt: 'packed' });
    const reg = await verifyRegistration(v);
    assert.equal(reg.attestationFormat, 'packed');

    const stmt = decodeCbor(v.attestationObject) as CborMap;
    const attStmt = stmt.get('attStmt') as CborMap;
    const sig = (attStmt.get('sig') as Uint8Array).slice();
    sig[sig.length - 1]! ^= 0x01;
    attStmt.set('sig', sig);
    const tampered = { ...v, attestationObject: encodeCbor(stmt) };
    await assert.rejects(verifyRegistration(tampered), (e) => code(e) === 'INVALID_ATTESTATION_SIGNATURE');

    const wrongAlg = registration(alg, { fmt: 'packed' });
    const wrong = decodeCbor(wrongAlg.attestationObject) as CborMap;
    (wrong.get('attStmt') as CborMap).set('alg', alg === COSE_ALG_EDDSA ? COSE_ALG_ES256 : COSE_ALG_EDDSA);
    await assert.rejects(verifyRegistration({ ...wrongAlg, attestationObject: encodeCbor(wrong) }), (e) => code(e) === 'INVALID_ATTESTATION_SIGNATURE');
  });

  test(`${name}: assertion negatives — rpIdHash, UV, UP, challenge, origin, signature, counter`, async () => {
    const v = registration(alg);
    await verifyRegistration(v);
    await assert.rejects(verifyAssertion(v, assertion(v, { rpId: 'example.org' })), (e) => code(e) === 'RP_ID_MISMATCH');
    await assert.rejects(verifyAssertion(v, assertion(v, { flags: 0x01 })), (e) => code(e) === 'USER_VERIFICATION_REQUIRED');
    await assert.rejects(verifyAssertion(v, assertion(v, { flags: 0x04 })), (e) => code(e) === 'USER_NOT_PRESENT');
    await assert.rejects(verifyAssertion(v, assertion(v), { expectedChallenge: randomBytesOf(32) }), (e) => code(e) === 'CHALLENGE_MISMATCH');
    await assert.rejects(verifyAssertion(v, assertion(v, { origin: 'http://localhost:9999' })), (e) => code(e) === 'ORIGIN_NOT_ALLOWED');
    await assert.rejects(verifyAssertion(v, assertion(v, { origin: 'https://evil.example' })), (e) => code(e) === 'ORIGIN_NOT_ALLOWED');
    await assert.rejects(
      verifyAssertion(v, assertion(v, { tamper: (s) => { const t = s.slice(); t[t.length - 1]! ^= 1; return t; } })),
      (e) => code(e) === 'INVALID_SIGNATURE',
    );
    // Counter regression and stall: stored 5, presented 5 and 4.
    await assert.rejects(verifyAssertion(v, assertion(v, { signCount: 5 }), { storedCount: 5 }), (e) => code(e) === 'COUNTER_ANOMALY');
    await assert.rejects(verifyAssertion(v, assertion(v, { signCount: 4 }), { storedCount: 5 }), (e) => code(e) === 'COUNTER_ANOMALY');
    // Stored 0, presented 0: an authenticator that never counts.
    assert.equal((await verifyAssertion(v, assertion(v, { signCount: 0 }), { storedCount: 0 })).newSignCount, 0);
    // Another key's signature over otherwise valid data.
    const other = registration(alg);
    const a = assertion(other);
    a.response.credentialId = base64urlEncode(v.credentialId);
    await assert.rejects(verifyAssertion(v, a), (e) => code(e) === 'INVALID_SIGNATURE');
  });

  test(`${name}: registration negatives — rpIdHash, UV missing, challenge, origin, cross-origin, credential id`, async () => {
    await assert.rejects(verifyRegistration(registration(alg, { authData: { rpId: 'example.org' } })), (e) => code(e) === 'RP_ID_MISMATCH');
    await assert.rejects(verifyRegistration(registration(alg, { authData: { flags: 0x41 } })), (e) => code(e) === 'USER_VERIFICATION_REQUIRED');
    const v = registration(alg);
    await assert.rejects(verifyRegistration({ ...v, challenge: randomBytesOf(32) }), (e) => code(e) === 'CHALLENGE_MISMATCH');
    await assert.rejects(verifyRegistration(registration(alg, { origin: 'http://localhost:1' })), (e) => code(e) === 'ORIGIN_NOT_ALLOWED');
    await assert.rejects(verifyRegistration(registration(alg, { crossOrigin: true })), (e) => code(e) === 'ORIGIN_NOT_ALLOWED');
    await assert.rejects(verifyRegistration({ ...v, credentialId: randomBytesOf(16) }), (e) => code(e) === 'CREDENTIAL_MISMATCH');
    // The assertion-shaped authData (no AT flag) presented as a registration.
    const noAt = registration(alg);
    const plain = authData({ flags: 0x05 });
    await assert.rejects(verifyRegistration({ ...noAt, attestationObject: attestationObject('none', new Map(), plain) }), (e) => code(e) === 'MALFORMED_AUTHENTICATOR_DATA');
  });
}

test('unsupported attestation formats and chained packed attestation are refused, not pretended', async () => {
  for (const fmt of ['fido-u2f', 'tpm', 'android-key', 'android-safetynet', 'apple', 'unknown']) {
    await assert.rejects(verifyRegistration(registration(COSE_ALG_ES256, { fmt, attStmt: new Map() })), (e) => code(e) === 'UNSUPPORTED_ATTESTATION_FORMAT', fmt);
  }
  const chained = new Map<string, number | Uint8Array | Uint8Array[]>([['alg', -7], ['sig', randomBytesOf(70)], ['x5c', [randomBytesOf(40)]]]);
  await assert.rejects(verifyRegistration(registration(COSE_ALG_ES256, { fmt: 'packed', attStmt: chained as CborMap })), (e) => code(e) === 'UNSUPPORTED_ATTESTATION_FORMAT');
  // "none" must carry an empty statement.
  await assert.rejects(verifyRegistration(registration(COSE_ALG_ES256, { fmt: 'none', attStmt: new Map([['alg', -7]]) })), (e) => code(e) === 'MALFORMED_ATTESTATION');
  // An attestation object is required by this verifier.
  const v = registration(COSE_ALG_ES256);
  await assert.rejects(
    verifier.verifyRegistration({ response: { credentialId: base64urlEncode(v.credentialId), clientDataJSON: v.clientDataJSON, authenticatorData: v.authenticatorData }, expectedChallenge: v.challenge, expectedOrigins: [ORIGIN], expectedRpId: RP_ID, requireUserVerification: true }),
    (e) => code(e) === 'MALFORMED_ATTESTATION',
  );
  // authenticatorData, when also supplied, must match the attestation object.
  await assert.rejects(
    verifier.verifyRegistration({ response: { credentialId: base64urlEncode(v.credentialId), clientDataJSON: v.clientDataJSON, attestationObject: v.attestationObject, authenticatorData: authData({ flags: 0x05 }) }, expectedChallenge: v.challenge, expectedOrigins: [ORIGIN], expectedRpId: RP_ID, requireUserVerification: true }),
    (e) => code(e) === 'MALFORMED_ATTESTATION',
  );
});

test('unsupported and malformed COSE keys are refused', async () => {
  const v = registration(COSE_ALG_ES256);
  const rs256 = new Map<number, number | Uint8Array>([[1, 3], [3, -257], [-1, randomBytesOf(256)], [-2, new Uint8Array([1, 0, 1])]]);
  await assert.rejects(verifyRegistration({ ...v, attestationObject: attestationObject('none', new Map(), authData({ credentialId: v.credentialId, coseKey: encodeCbor(rs256) })) }), (e) => code(e) === 'UNSUPPORTED_ALGORITHM');
  // EC2 key claiming EdDSA.
  const mixed = new Map(v.key.cose);
  mixed.set(3, -8);
  await assert.rejects(verifyRegistration({ ...v, attestationObject: attestationObject('none', new Map(), authData({ credentialId: v.credentialId, coseKey: encodeCbor(mixed) })) }), (e) => code(e) === 'UNSUPPORTED_ALGORITHM');
  // A point that is not on P-256.
  const offCurve = new Map(v.key.cose);
  offCurve.set(-3, randomBytesOf(32));
  await assert.rejects(verifyRegistration({ ...v, attestationObject: attestationObject('none', new Map(), authData({ credentialId: v.credentialId, coseKey: encodeCbor(offCurve) })) }), (e) => code(e) === 'MALFORMED_AUTHENTICATOR_DATA');
  // Wrong coordinate length.
  const short = new Map(v.key.cose);
  short.set(-2, randomBytesOf(31));
  await assert.rejects(verifyRegistration({ ...v, attestationObject: attestationObject('none', new Map(), authData({ credentialId: v.credentialId, coseKey: encodeCbor(short) })) }), (e) => code(e) === 'MALFORMED_AUTHENTICATOR_DATA');
  // A verifier restricted to EdDSA refuses an ES256 credential.
  const eddsaOnly = new StandardWebAuthnVerifier({ allowedAlgorithms: [COSE_ALG_EDDSA] });
  await assert.rejects(
    eddsaOnly.verifyRegistration({ response: { credentialId: base64urlEncode(v.credentialId), clientDataJSON: v.clientDataJSON, attestationObject: v.attestationObject }, expectedChallenge: v.challenge, expectedOrigins: [ORIGIN], expectedRpId: RP_ID, requireUserVerification: true }),
    (e) => code(e) === 'UNSUPPORTED_ALGORITHM',
  );
  assert.throws(() => new StandardWebAuthnVerifier({ allowedAlgorithms: [-257] }));
});

test('malformed CBOR in the attestation object is reported as such', async () => {
  const v = registration(COSE_ALG_EDDSA);
  const cases: [string, Uint8Array][] = [
    ['truncated', v.attestationObject.slice(0, v.attestationObject.length - 10)],
    ['trailing bytes', concatBytes(v.attestationObject, new Uint8Array([0]))],
    ['indefinite-length map', new Uint8Array([0xbf, 0x63, 0x66, 0x6d, 0x74, 0x64, 0x6e, 0x6f, 0x6e, 0x65, 0xff])],
    ['tag', new Uint8Array([0xc0, 0xa0])],
    ['float', new Uint8Array([0xfa, 0, 0, 0, 0])],
    ['simple value', new Uint8Array([0xf6])],
    ['reserved additional info', new Uint8Array([0x1c])],
    ['array at top level', new Uint8Array([0x80])],
    ['empty input', new Uint8Array(0)],
    ['duplicate keys', new Uint8Array([0xa2, 0x61, 0x61, 0x01, 0x61, 0x61, 0x02])],
    ['non-text member name', new Uint8Array([0xa1, 0x01, 0x01])],
    ['invalid utf-8 text', new Uint8Array([0xa1, 0x62, 0xff, 0xfe, 0x01])],
  ];
  for (const [name, bytes] of cases) {
    await assert.rejects(verifyRegistration({ ...v, attestationObject: bytes }), (e) => code(e) === 'MALFORMED_ATTESTATION', name);
  }
  // Malformed COSE key inside authData.
  const badKey = authData({ credentialId: v.credentialId, coseKey: new Uint8Array([0xa4, 0x01]) });
  await assert.rejects(verifyRegistration({ ...v, attestationObject: attestationObject('none', new Map(), badKey) }), (e) => code(e) === 'MALFORMED_AUTHENTICATOR_DATA');
  // Trailing garbage after the COSE key.
  const trailing = concatBytes(authData({ credentialId: v.credentialId, coseKey: encodeCbor(v.key.cose) }), new Uint8Array([1, 2, 3]));
  await assert.rejects(verifyRegistration({ ...v, attestationObject: attestationObject('none', new Map(), trailing) }), (e) => code(e) === 'MALFORMED_AUTHENTICATOR_DATA');
  // Extensions (ED flag) are framed and ignored when they are a map, refused otherwise.
  const withExt = registration(COSE_ALG_EDDSA, { authData: { flags: 0xc5, extensions: encodeCbor(new Map([['credProtect', 1]])) } });
  assert.equal((await verifyRegistration(withExt)).attestationFormat, 'none');
  const badExt = registration(COSE_ALG_EDDSA, { authData: { flags: 0xc5, extensions: new Uint8Array([0x01]) } });
  await assert.rejects(verifyRegistration(badExt), (e) => code(e) === 'MALFORMED_AUTHENTICATOR_DATA');
});

test('malformed clientDataJSON is rejected', async () => {
  const v = registration(COSE_ALG_EDDSA);
  for (const bad of [utf8Encode('not json'), utf8Encode('[]'), utf8Encode('{"type":"webauthn.create"}'), utf8Encode(JSON.stringify({ type: 'webauthn.create', challenge: base64urlEncode(v.challenge), origin: ORIGIN, crossOrigin: 'yes' }))]) {
    await assert.rejects(verifyRegistration({ ...v, clientDataJSON: bad }), (e) => code(e) === 'MALFORMED_CLIENT_DATA');
  }
  // A non-base64url challenge string is a mismatch, not a crash.
  await assert.rejects(verifyRegistration({ ...v, clientDataJSON: utf8Encode(JSON.stringify({ type: 'webauthn.create', challenge: '***', origin: ORIGIN })) }), (e) => code(e) === 'CHALLENGE_MISMATCH');
  // Assertion presented as registration.
  await assert.rejects(verifyRegistration({ ...v, clientDataJSON: clientData('webauthn.get', v.challenge) }), (e) => code(e) === 'WRONG_CEREMONY_TYPE');
});

test('ES256 DER signatures are parsed strictly', async () => {
  const good = ecdsaP1363ToDer(concatBytes(new Uint8Array(31).fill(0x7f), new Uint8Array([0x01]), new Uint8Array(32).fill(0x80)));
  assert.ok(ecdsaDerToP1363(good, 32));
  const parsed = ecdsaDerToP1363(good, 32)!;
  assert.equal(parsed.length, 64);
  assert.equal(parsed[0], 0x7f);
  assert.equal(parsed[32], 0x80);
  const mutate = (fn: (b: Uint8Array) => void): Uint8Array => { const b = good.slice(); fn(b); return b; };
  assert.equal(ecdsaDerToP1363(mutate((b) => { b[0] = 0x31; }), 32), null, 'not a SEQUENCE');
  assert.equal(ecdsaDerToP1363(mutate((b) => { b[1] = b[1]! + 1; }), 32), null, 'wrong sequence length');
  assert.equal(ecdsaDerToP1363(mutate((b) => { b[2] = 0x03; }), 32), null, 'not an INTEGER');
  assert.equal(ecdsaDerToP1363(concatBytes(good, new Uint8Array([0])), 32), null, 'trailing byte');
  // Negative integer (high bit set without a leading zero).
  const negative = new Uint8Array([0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01]);
  assert.equal(ecdsaDerToP1363(negative, 32), null);
  // Non-minimal integer (leading zero that is not needed).
  const nonMinimal = new Uint8Array([0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01]);
  assert.equal(ecdsaDerToP1363(nonMinimal, 32), null);
  // Too wide for the field.
  const wide = new Uint8Array([0x30, 0x27, 0x02, 0x22, 0x01, ...new Array<number>(33).fill(0x11), 0x02, 0x01, 0x01]);
  assert.equal(ecdsaDerToP1363(wide, 32), null);

  // A raw P1363 signature (as some non-conforming clients send) is refused.
  const v = registration(COSE_ALG_ES256);
  const a = assertion(v, { tamper: (der) => ecdsaDerToP1363(der, 32)! });
  await assert.rejects(verifyAssertion(v, a), (e) => code(e) === 'INVALID_SIGNATURE');
});

test('CBOR encoder writes canonical bytes the decoder reads back', () => {
  const value: CborMap = new Map<number | string, number | string | Uint8Array | CborMap>([[-2, new Uint8Array([1, 2])], ['zz', 'text'], [1, 2], [3, -7], ['a', new Map([[1, 1]])]]);
  const bytes = encodeCbor(value);
  // Canonical order: 1-byte keys (1, 3, -2 as 0x21, 'a' as 0x6161 is 2 bytes) then longer.
  assert.deepEqual(Array.from(bytes.slice(0, 2)), [0xa5, 0x01]);
  const back = decodeCbor(bytes) as CborMap;
  assert.equal(back.get(1), 2);
  assert.equal(back.get(3), -7);
  assert.equal(back.get('zz'), 'text');
  assert.deepEqual(Array.from(back.get(-2) as Uint8Array), [1, 2]);
  assert.equal((back.get('a') as CborMap).get(1), 1);
  assert.deepEqual(Array.from(encodeCbor(23)), [0x17]);
  assert.deepEqual(Array.from(encodeCbor(24)), [0x18, 0x18]);
  assert.deepEqual(Array.from(encodeCbor(256)), [0x19, 0x01, 0x00]);
  assert.deepEqual(Array.from(encodeCbor(-1)), [0x20]);
  assert.equal(decodeCbor(encodeCbor(2 ** 40)), 2 ** 40);
  assert.throws(() => decodeCbor(new Uint8Array([0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff])), (e) => code(e) === 'MALFORMED_CBOR');
});

// ---- ceremony level ---------------------------------------------------------

test('ceremony: ES256 passkey enrols and approves; the stored counter follows the assertion', async () => {
  const lab = makeLab();
  const device = new TestAuthenticator({ seed: 'phone-1', algorithm: 'ES256', attestation: 'packed', aaguid: Uint8Array.from({ length: 16 }, (_, i) => i) });
  const enrolled = await enrollNewAccount(lab, device);
  const credential = await lab.store.transaction((tx) => tx.getCredential(enrolled.credentialId)!);
  assert.equal(credential.algorithm, COSE_ALG_ES256);
  assert.equal(credential.aaguid, '000102030405060708090a0b0c0d0e0f');
  assert.equal(base64urlDecode(credential.publicKey).length, 65);
  const subject = await lab.service.resolveSubject(enrolled.accountId, 'coop-a');
  await approve(lab, device, { accountId: enrolled.accountId, action: ballotFor(subject) });
  await approve(lab, device, { accountId: enrolled.accountId, action: ballotFor(subject) });
  const after = await lab.store.transaction((tx) => tx.getCredential(enrolled.credentialId)!);
  assert.equal(after.signCount, 2);
});

test('ceremony: a counter that does not increase is refused as a clone signal and recorded', async () => {
  const lab = makeLab();
  const device = new TestAuthenticator({ seed: 'phone-1', algorithm: 'ES256' });
  const enrolled = await enrollNewAccount(lab, device);
  const subject = await lab.service.resolveSubject(enrolled.accountId, 'coop-a');
  await approve(lab, device, { accountId: enrolled.accountId, action: ballotFor(subject) });
  await approve(lab, device, { accountId: enrolled.accountId, action: ballotFor(subject) });
  await approve(lab, device, { accountId: enrolled.accountId, action: ballotFor(subject) });
  // A clone that last saw counter 1 presents 2: valid signature, stale counter.
  device.nextSignCount = 2;
  let ceremonyId = '';
  assert.equal(await codeOf(approve(lab, device, { accountId: enrolled.accountId, action: ballotFor(subject), between: (id) => { ceremonyId = id; } })), 'COUNTER_ANOMALY');
  const credential = await lab.store.transaction((tx) => tx.getCredential(enrolled.credentialId)!);
  assert.equal(credential.signCount, 3, 'stored counter is not moved by a refused assertion');
  const ceremony = await lab.store.transaction((tx) => tx.getCeremony(ceremonyId)!);
  assert.equal(ceremony.status, 'failed');
  const anomalies = await lab.store.transaction((tx) => tx.listOutbox({ eventKind: 'credential.counter_anomaly' }));
  assert.equal(anomalies.length, 1);
  assert.equal(anomalies[0]!.payload['storedSignCount'], 3);
  assert.equal(anomalies[0]!.payload['ceremonyId'], ceremonyId);
  const receipts = await lab.store.transaction((tx) => tx.listOutbox({ eventKind: 'receipt.issued' }));
  assert.equal(receipts.length, 3);
  // The genuine device, now ahead again, continues to work.
  device.nextSignCount = 10;
  assert.equal(await codeOf(approve(lab, device, { accountId: enrolled.accountId, action: ballotFor(subject) })), 'OK');
});
