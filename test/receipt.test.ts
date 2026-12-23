import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { canonicalize } from '../src/canonical/jcs.js';
import {
  Ed25519ReceiptSigner,
  ReceiptError,
  checkReceiptStatus,
  decodeReceiptSegments,
  issuerDescriptor,
  issuerKeyId,
  jwkThumbprint,
  signControllerReceipt,
  trustStoreFor,
  trustStoreFromDescriptors,
  verifyControllerReceipt,
  type ControllerReceipt,
} from '../src/core/receipt.js';
import { base64urlDecode, base64urlEncode } from '../src/util/base64url.js';
import { utf8Decode, utf8Encode } from '../src/util/bytes.js';
import { NOW } from './harness.js';

const signer = Ed25519ReceiptSigner.generate('humankey-lab');
const trust = trustStoreFor(signer);

function receipt(overrides: Partial<ControllerReceipt> = {}): ControllerReceipt {
  return {
    profile: 'civic-lab/0.1',
    issuer: 'humankey-lab',
    receiptId: 'rcpt_1',
    subject: 'subj-1',
    polity: 'coop-a',
    request: 'req-007',
    actionDigest: 'REj0n-E3RgmOJVyyAQKB_m89hbUUdzN5rjhkwhJU_rc',
    aud: 'governchain-lab',
    verifiedAt: NOW,
    expiresAt: NOW + 60,
    credentialEpoch: 1,
    userVerified: true,
    ...overrides,
  };
}

function code(fn: () => unknown): string {
  try {
    fn();
    return 'OK';
  } catch (error) {
    if (error instanceof ReceiptError) return error.code;
    throw error;
  }
}

test('kid is the RFC 7638 thumbprint of the OKP JWK', () => {
  assert.equal(signer.publicKey.length, 32);
  const thumbprintInput = `{"crv":"Ed25519","kty":"OKP","x":"${base64urlEncode(signer.publicKey)}"}`;
  assert.equal(signer.kid, base64urlEncode(createHash('sha256').update(utf8Encode(thumbprintInput)).digest()));
  assert.equal(issuerKeyId(signer.publicKey), signer.kid);
  assert.equal(jwkThumbprint(signer.publicKey), signer.kid);
  assert.match(signer.kid, /^[A-Za-z0-9_-]{43}$/);
  assert.throws(() => issuerKeyId(new Uint8Array(31)));
  const descriptor = issuerDescriptor(signer);
  assert.deepEqual(descriptor, { issuer: 'humankey-lab', typ: 'civic-lab/ControllerReceipt+jws', kid: signer.kid, publicKeyJwk: { kty: 'OKP', crv: 'Ed25519', x: base64urlEncode(signer.publicKey) } });
  const fromDescriptor = trustStoreFromDescriptors(descriptor);
  assert.deepEqual(verifyControllerReceipt(signControllerReceipt(receipt(), signer), { trust: fromDescriptor, now: NOW }), receipt());
  assert.throws(() => trustStoreFromDescriptors({ ...descriptor, kid: 'wrong' }), (e: unknown) => (e as { code: string }).code === 'INVALID_SCHEMA');
});

test('non-canonical header or payload bytes are rejected even with a valid signature', () => {
  const sign = (headerJson: string, payloadJson: string) => {
    const h = base64urlEncode(utf8Encode(headerJson));
    const p = base64urlEncode(utf8Encode(payloadJson));
    return `${h}.${p}.${base64urlEncode(signer.sign(utf8Encode(h + '.' + p)))}`;
  };
  const canonicalHeader = `{"alg":"EdDSA","kid":"${signer.kid}","typ":"civic-lab/ControllerReceipt+jws"}`;
  const canonicalPayload = canonicalize(receipt());
  assert.equal(code(() => verifyControllerReceipt(sign(canonicalHeader, canonicalPayload), { trust, now: NOW })), 'OK');
  assert.equal(code(() => verifyControllerReceipt(sign(`{"typ":"civic-lab/ControllerReceipt+jws","alg":"EdDSA","kid":"${signer.kid}"}`, canonicalPayload), { trust, now: NOW })), 'INVALID_JWS');
  assert.equal(code(() => verifyControllerReceipt(sign(canonicalHeader, JSON.stringify(receipt())), { trust, now: NOW })), 'INVALID_JWS');
  assert.equal(code(() => verifyControllerReceipt(sign(canonicalHeader, canonicalPayload.replace('"aud":', ' "aud":')), { trust, now: NOW })), 'INVALID_JWS');
  assert.equal(code(() => verifyControllerReceipt(sign(canonicalHeader, canonicalize({ ...receipt(), subject: 'has space' })), { trust, now: NOW })), 'INVALID_SCHEMA');
  assert.equal(code(() => verifyControllerReceipt(sign(canonicalHeader, canonicalize({ ...receipt(), subject: 'x'.repeat(129) })), { trust, now: NOW })), 'INVALID_SCHEMA');
  assert.equal(code(() => verifyControllerReceipt(sign(`{"alg":"EdDSA","jku":"https://x","kid":"${signer.kid}","typ":"civic-lab/ControllerReceipt+jws"}`, canonicalPayload), { trust, now: NOW })), 'INVALID_JWS');
});

test('compact JWS has the exact protected header and a JCS payload', () => {
  const jws = signControllerReceipt(receipt(), signer);
  const [h, p, s] = jws.split('.') as [string, string, string];
  assert.equal(utf8Decode(base64urlDecode(h)), `{"alg":"EdDSA","kid":"${signer.kid}","typ":"civic-lab/ControllerReceipt+jws"}`);
  assert.equal(utf8Decode(base64urlDecode(p)), '{"actionDigest":"REj0n-E3RgmOJVyyAQKB_m89hbUUdzN5rjhkwhJU_rc","aud":"governchain-lab","credentialEpoch":1,"expiresAt":1800000120,"issuer":"humankey-lab","polity":"coop-a","profile":"civic-lab/0.1","receiptId":"rcpt_1","request":"req-007","subject":"subj-1","userVerified":true,"verifiedAt":1800000060}');
  assert.equal(base64urlDecode(s).length, 64);
  assert.deepEqual(verifyControllerReceipt(jws, { trust, now: NOW }), receipt());
  assert.deepEqual(decodeReceiptSegments(jws).payload, receipt());
});

test('verification rejects tampering, unknown keys and malformed input', () => {
  const jws = signControllerReceipt(receipt(), signer);
  const [h, p, s] = jws.split('.') as [string, string, string];
  const forgedPayload = base64urlEncode(utf8Encode(utf8Decode(base64urlDecode(p)).replace('"credentialEpoch":1', '"credentialEpoch":2')));
  assert.equal(code(() => verifyControllerReceipt(`${h}.${forgedPayload}.${s}`, { trust, now: NOW })), 'INVALID_SIGNATURE');
  const other = Ed25519ReceiptSigner.generate('humankey-lab');
  assert.equal(code(() => verifyControllerReceipt(signControllerReceipt(receipt(), other), { trust, now: NOW })), 'UNKNOWN_KEY');
  const wrongTyp = base64urlEncode(utf8Encode(JSON.stringify({ alg: 'EdDSA', kid: signer.kid, typ: 'JWT' })));
  assert.equal(code(() => verifyControllerReceipt(`${wrongTyp}.${p}.${s}`, { trust, now: NOW })), 'INVALID_JWS');
  const wrongAlg = base64urlEncode(utf8Encode(JSON.stringify({ alg: 'none', kid: signer.kid, typ: 'civic-lab/ControllerReceipt+jws' })));
  assert.equal(code(() => verifyControllerReceipt(`${wrongAlg}.${p}.`, { trust, now: NOW })), 'INVALID_JWS');
  assert.equal(code(() => verifyControllerReceipt('a.b', { trust, now: NOW })), 'INVALID_JWS');
  assert.equal(code(() => verifyControllerReceipt(`${h}.${p}.${s}=`, { trust, now: NOW })), 'INVALID_JWS');
});

test('verification rejects an issuer that does not match the key, and bad payload schemas', () => {
  // Same key, different claimed issuer: the trust store binds the kid to one issuer name.
  const sharedKey = generateKeyPairSync('ed25519').privateKey;
  const honest = new Ed25519ReceiptSigner('humankey-lab', sharedKey);
  const impostor = new Ed25519ReceiptSigner('someone-else', sharedKey);
  assert.equal(code(() => verifyControllerReceipt(signControllerReceipt(receipt({ issuer: 'someone-else' }), impostor), { trust: trustStoreFor(honest), now: NOW })), 'WRONG_ISSUER');
  assert.equal(code(() => signControllerReceipt(receipt({ issuer: 'someone-else' }), signer)), 'WRONG_ISSUER');
  const sign = (payload: unknown) => {
    const header = base64urlEncode(utf8Encode(`{"alg":"EdDSA","kid":"${signer.kid}","typ":"civic-lab/ControllerReceipt+jws"}`));
    const body = base64urlEncode(utf8Encode(JSON.stringify(payload)));
    return `${header}.${body}.${base64urlEncode(signer.sign(utf8Encode(header + '.' + body)))}`;
  };
  assert.equal(code(() => verifyControllerReceipt(sign({ ...receipt(), userVerified: false }), { trust, now: NOW })), 'INVALID_SCHEMA');
  assert.equal(code(() => verifyControllerReceipt(sign({ ...receipt(), extra: 1 }), { trust, now: NOW })), 'INVALID_SCHEMA');
  const { subject: _s, ...missing } = receipt();
  assert.equal(code(() => verifyControllerReceipt(sign(missing), { trust, now: NOW })), 'INVALID_SCHEMA');
  assert.equal(code(() => verifyControllerReceipt(sign({ ...receipt(), credentialEpoch: '1' }), { trust, now: NOW })), 'INVALID_SCHEMA');
  assert.equal(code(() => verifyControllerReceipt(sign({ ...receipt(), profile: 'civic-lab/0.2' }), { trust, now: NOW })), 'INVALID_SCHEMA');
});

test('verification enforces the time window and expectations', () => {
  const jws = signControllerReceipt(receipt(), signer);
  assert.equal(code(() => verifyControllerReceipt(jws, { trust, now: NOW - 1 })), 'NOT_YET_VALID');
  assert.equal(code(() => verifyControllerReceipt(jws, { trust, now: NOW + 60 })), 'EXPIRED');
  assert.equal(code(() => verifyControllerReceipt(jws, { trust, now: NOW + 59 })), 'OK');
  assert.equal(code(() => verifyControllerReceipt(jws, { trust, now: NOW, expect: { aud: 'other' } })), 'WRONG_SCOPE');
  assert.equal(code(() => verifyControllerReceipt(jws, { trust, now: NOW, expect: { polity: 'coop-b' } })), 'WRONG_SCOPE');
  assert.equal(code(() => verifyControllerReceipt(jws, { trust, now: NOW, expect: { request: 'req-008' } })), 'BINDING_MISMATCH');
  assert.equal(code(() => verifyControllerReceipt(jws, { trust, now: NOW, expect: { actionDigest: 'x' } })), 'BINDING_MISMATCH');
  assert.equal(code(() => verifyControllerReceipt(jws, { trust, now: NOW, expect: { subject: 'someone' } })), 'BINDING_MISMATCH');
});

test('status check rejects a superseded epoch or inactive subject as REVOKED', () => {
  assert.equal(code(() => checkReceiptStatus(receipt(), { epoch: 1, active: true })), 'OK');
  assert.equal(code(() => checkReceiptStatus(receipt(), { epoch: 2, active: true })), 'REVOKED');
  assert.equal(code(() => checkReceiptStatus(receipt(), { epoch: 1, active: false })), 'REVOKED');
});
