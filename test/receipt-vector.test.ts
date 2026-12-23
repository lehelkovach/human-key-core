import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { canonicalize } from '../src/canonical/jcs.js';
import { actionDigest } from '../src/canonical/digest.js';
import {
  Ed25519ReceiptSigner,
  decodeReceiptSegments,
  issuerDescriptor,
  jwkThumbprint,
  signControllerReceipt,
  trustStoreFromDescriptors,
  verifyControllerReceipt,
  type ControllerReceipt,
  type IssuerDescriptor,
} from '../src/core/receipt.js';
import { base64urlEncode } from '../src/util/base64url.js';

interface ReceiptVector {
  privateKeySeedHex: string;
  publicKeyRawBase64url: string;
  publicKeyJwk: { kty: string; crv: string; x: string };
  kid: string;
  thumbprintInput: string;
  issuerDescriptor: IssuerDescriptor;
  action: Record<string, unknown>;
  actionDigest: string;
  now: number;
  protectedHeader: Record<string, unknown>;
  protectedHeaderCanonical: string;
  receipt: ControllerReceipt;
  payloadCanonical: string;
  jws: string;
}

const vector = JSON.parse(readFileSync(join(import.meta.dirname, '..', '..', 'test', 'vectors', 'controller_receipt_example.json'), 'utf8')) as ReceiptVector;

function hexToBytes(hex: string): Uint8Array {
  return new Uint8Array(hex.match(/../g)!.map((h) => parseInt(h, 16)));
}

test('controller_receipt_example.json is reproduced from the seed', () => {
  const signer = Ed25519ReceiptSigner.fromSeed('humankey-lab', hexToBytes(vector.privateKeySeedHex));
  assert.equal(base64urlEncode(signer.publicKey), vector.publicKeyRawBase64url);
  assert.deepEqual(issuerDescriptor(signer).publicKeyJwk, vector.publicKeyJwk);
  assert.equal(vector.thumbprintInput, `{"crv":"Ed25519","kty":"OKP","x":"${vector.publicKeyJwk.x}"}`);
  assert.equal(jwkThumbprint(signer.publicKey), vector.kid);
  assert.equal(signer.kid, vector.kid);
  assert.deepEqual(issuerDescriptor(signer), vector.issuerDescriptor);
  assert.equal(actionDigest(vector.action), vector.actionDigest);
  assert.equal(vector.receipt.actionDigest, vector.actionDigest);
  assert.equal(canonicalize(vector.receipt), vector.payloadCanonical);
  assert.equal(canonicalize(vector.protectedHeader), vector.protectedHeaderCanonical);
  assert.deepEqual(vector.protectedHeader, { alg: 'EdDSA', kid: vector.kid, typ: 'civic-lab/ControllerReceipt+jws' });
  // Ed25519 is deterministic: the same seed and bytes give the same compact JWS.
  assert.equal(signControllerReceipt(vector.receipt, signer), vector.jws);
  assert.deepEqual(decodeReceiptSegments(vector.jws), { header: vector.protectedHeader, payload: vector.receipt });
  const verified = verifyControllerReceipt(vector.jws, {
    trust: trustStoreFromDescriptors(vector.issuerDescriptor),
    now: vector.now,
    expect: { aud: 'governchain-lab', polity: 'coop-a', request: 'req-007', actionDigest: vector.actionDigest, subject: 'member-b' },
  });
  assert.deepEqual(verified, vector.receipt);
  assert.ok(vector.receipt.expiresAt <= (vector.action['expiresAt'] as number));
});
