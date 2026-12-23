import test from 'node:test';
import assert from 'node:assert/strict';
import { canonicalize, actionDigest, ACTION_DIGEST_PREFIX, CanonicalizationError } from '../src/canonical/index.js';
import { base64urlDecode, base64urlEncode } from '../src/util/base64url.js';
import { loadVectors } from './vectors.js';

const vectors = loadVectors();

test('vector file matches the profile constants', () => {
  assert.equal(vectors.profile, 'civic-lab/0.1');
  assert.equal(vectors.digestPrefix, ACTION_DIGEST_PREFIX);
  assert.equal(vectors.vectors.length, 2);
});

for (const vector of vectors.vectors) {
  test(`JCS canonical form reproduces vector ${vector.name}`, () => {
    assert.equal(canonicalize(vector.action), vector.canonical);
  });
  test(`actionDigest reproduces vector ${vector.name}`, () => {
    assert.equal(actionDigest(vector.action), vector.actionDigest);
  });
  test(`actionDigest of ${vector.name} is sensitive to key order only in input, not output`, () => {
    const reversed = Object.fromEntries(Object.entries(vector.action).reverse());
    assert.equal(actionDigest(reversed), vector.actionDigest);
  });
}

test('changing one field changes the digest', () => {
  const action = { ...vectors.vectors[0]!.action, choice: 'no' };
  assert.notEqual(actionDigest(action), vectors.vectors[0]!.actionDigest);
});

test('JCS sorts keys by UTF-16 code units and escapes strings per RFC 8785', () => {
  assert.equal(canonicalize({ b: 1, a: 2, 'a\u0000': 3, A: 4 }), '{"A":4,"a":2,"a\\u0000":3,"b":1}');
  assert.equal(canonicalize({ '\u20ac': 1, '\ud83d\ude00': 2, 'z': 3 }), '{"z":3,"\u20ac":1,"\ud83d\ude00":2}');
  assert.equal(canonicalize('tab\t"quote"\\ \u001f\n'), '"tab\\t\\"quote\\"\\\\ \\u001f\\n"');
  assert.equal(canonicalize([true, false, 0, -0, 1234567890, ['x']]), '[true,false,0,0,1234567890,["x"]]');
  assert.equal(canonicalize({}), '{}');
  assert.equal(canonicalize([]), '[]');
});

test('JCS subset rejects values outside the profile', () => {
  for (const bad of [null, undefined, 1.5, NaN, Infinity, 2 ** 53, 10n, () => 1, new Date(0), Symbol('s')]) {
    assert.throws(() => canonicalize(bad), CanonicalizationError);
  }
  assert.throws(() => canonicalize({ ok: 1, nested: { bad: null } }), (error: unknown) => {
    return error instanceof CanonicalizationError && error.path === '.nested.bad';
  });
  assert.throws(() => canonicalize([1, [2, 1.5]]), (error: unknown) => {
    return error instanceof CanonicalizationError && error.path === '[1][1]';
  });
});

test('base64url round trips and rejects padding or non-canonical input', () => {
  for (const length of [0, 1, 2, 3, 4, 31, 32, 33, 64]) {
    const bytes = new Uint8Array(length).map((_, i) => (i * 73 + length) & 255);
    const text = base64urlEncode(bytes);
    assert.ok(!text.includes('='));
    assert.deepEqual(Array.from(base64urlDecode(text)), Array.from(bytes));
  }
  assert.equal(base64urlEncode(new Uint8Array([251, 255, 191])), '-_-_');
  assert.throws(() => base64urlDecode('AA=='));
  assert.throws(() => base64urlDecode('A'));
  assert.throws(() => base64urlDecode('AB'));
  assert.throws(() => base64urlDecode('A+'));
});
