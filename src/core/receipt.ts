// ControllerReceipt (INTEGRATION-PROFILE §Contract fixture): HumanKey -> KeyChain.
//
// Wire format: compact JWS (RFC 7515), matched byte for byte by the KeyChain
// verifier (key-chain-network: keychain/jws.py, keychain/civic_lab.py).
//   protected header = JCS({"alg":"EdDSA","kid":<kid>,"typ":"civic-lab/ControllerReceipt+jws"})
//                      and nothing else (no jku, jwk, x5u or other members)
//   payload          = JCS(receipt)  (RFC 8785 canonical bytes; the verifier re-canonicalizes)
//   signature        = Ed25519 over ASCII(BASE64URL(header) || '.' || BASE64URL(payload))
//   kid              = RFC 7638 JWK thumbprint of the signer's OKP JWK:
//                      base64url(SHA-256(UTF-8('{"crv":"Ed25519","kty":"OKP","x":"<base64url(raw pk)>"}')))
//   base64url        = RFC 4648 §5, no padding, canonical trailing bits
// Identifiers in the receipt are nonempty printable ASCII of at most 128
// characters; times are integer Unix seconds. The receipt carries only the
// per-polity subject. No account id, credential id or authenticator material
// ever appears in it.

import { generateKeyPairSync, sign, type KeyObject } from 'node:crypto';
import { ed25519PrivateKeyFromSeed, ed25519Verify } from '../authenticators/ed25519-verifier.js';
import { canonicalize } from '../canonical/jcs.js';
import { base64urlDecode, base64urlEncode } from '../util/base64url.js';
import { bytesEqual, sha256, utf8Decode, utf8Encode } from '../util/bytes.js';
import { HumanKeyError } from './errors.js';
import { PROFILE } from './records.js';

export const RECEIPT_JWS_TYP = 'civic-lab/ControllerReceipt+jws';
export const RECEIPT_JWS_ALG = 'EdDSA';

export interface ControllerReceipt {
  profile: typeof PROFILE;
  issuer: string;
  receiptId: string;
  subject: string;
  polity: string;
  request: string;
  actionDigest: string;
  aud: string;
  verifiedAt: number;
  expiresAt: number;
  credentialEpoch: number;
  userVerified: true;
}

export interface ReceiptJwsHeader {
  alg: typeof RECEIPT_JWS_ALG;
  typ: typeof RECEIPT_JWS_TYP;
  kid: string;
}

export type ReceiptErrorCode =
  | 'INVALID_JWS'
  | 'UNKNOWN_KEY'
  | 'INVALID_SIGNATURE'
  | 'INVALID_SCHEMA'
  | 'WRONG_ISSUER'
  | 'NOT_YET_VALID'
  | 'EXPIRED'
  | 'WRONG_SCOPE'
  | 'BINDING_MISMATCH'
  | 'REVOKED';

export class ReceiptError extends HumanKeyError<ReceiptErrorCode> {}

export interface Ed25519PublicJwk {
  kty: 'OKP';
  crv: 'Ed25519';
  x: string;
}

export function publicKeyJwk(rawPublicKey: Uint8Array): Ed25519PublicJwk {
  if (rawPublicKey.length !== 32) throw new Error('Ed25519 public key must be 32 bytes');
  return { kty: 'OKP', crv: 'Ed25519', x: base64urlEncode(rawPublicKey) };
}

/** RFC 7638 JWK thumbprint of the OKP JWK: required members crv, kty, x in lexicographic order, no whitespace. */
export function jwkThumbprint(rawPublicKey: Uint8Array): string {
  const jwk = publicKeyJwk(rawPublicKey);
  return base64urlEncode(sha256(utf8Encode(canonicalize({ crv: jwk.crv, kty: jwk.kty, x: jwk.x }))));
}

/** The receipt `kid`: the RFC 7638 thumbprint of the signer's public JWK. */
export function issuerKeyId(rawPublicKey: Uint8Array): string {
  return jwkThumbprint(rawPublicKey);
}

/** What a verifier loads into its trusted-issuer registry, keyed by (issuer, typ, kid). */
export interface IssuerDescriptor {
  issuer: string;
  typ: typeof RECEIPT_JWS_TYP;
  kid: string;
  publicKeyJwk: Ed25519PublicJwk;
}

export function issuerDescriptor(signer: Pick<ReceiptSigner, 'issuer' | 'publicKey'>): IssuerDescriptor {
  return { issuer: signer.issuer, typ: RECEIPT_JWS_TYP, kid: jwkThumbprint(signer.publicKey), publicKeyJwk: publicKeyJwk(signer.publicKey) };
}

/** Signs receipts. Holds the private key; only `publicKey` and `kid` may leave the process. */
export interface ReceiptSigner {
  readonly issuer: string;
  readonly kid: string;
  readonly publicKey: Uint8Array;
  sign(data: Uint8Array): Uint8Array;
}

export class Ed25519ReceiptSigner implements ReceiptSigner {
  readonly issuer: string;
  readonly kid: string;
  readonly publicKey: Uint8Array;
  private readonly privateKey: KeyObject;

  constructor(issuer: string, privateKey: KeyObject) {
    if (privateKey.type !== 'private') throw new Error('a private key is required');
    this.issuer = issuer;
    this.privateKey = privateKey;
    const jwk = privateKey.export({ format: 'jwk' });
    if (jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' || !jwk.x) throw new Error('an Ed25519 private key is required');
    this.publicKey = base64urlDecode(jwk.x);
    this.kid = issuerKeyId(this.publicKey);
  }

  static generate(issuer: string): Ed25519ReceiptSigner {
    return new Ed25519ReceiptSigner(issuer, generateKeyPairSync('ed25519').privateKey);
  }

  /** Deterministic signer from a 32-byte seed. For shared fixtures only; production keys come from a key store. */
  static fromSeed(issuer: string, seed: Uint8Array): Ed25519ReceiptSigner {
    return new Ed25519ReceiptSigner(issuer, ed25519PrivateKeyFromSeed(seed));
  }

  sign(data: Uint8Array): Uint8Array {
    return sign(null, data, this.privateKey);
  }
}

export function signControllerReceipt(receipt: ControllerReceipt, signer: ReceiptSigner): string {
  if (receipt.issuer !== signer.issuer) throw new ReceiptError('WRONG_ISSUER', 'receipt issuer does not match the signer');
  const header: ReceiptJwsHeader = { alg: RECEIPT_JWS_ALG, typ: RECEIPT_JWS_TYP, kid: signer.kid };
  const signingInput = base64urlEncode(utf8Encode(canonicalize(header))) + '.' + base64urlEncode(utf8Encode(canonicalize(receipt)));
  const signature = signer.sign(utf8Encode(signingInput));
  return signingInput + '.' + base64urlEncode(signature);
}

export interface TrustedIssuerKey {
  issuer: string;
  publicKey: Uint8Array;
}

/** kid -> issuer key. Configured out of band; never fetched from the receipt. */
export type ReceiptTrustStore = ReadonlyMap<string, TrustedIssuerKey>;

export function trustStoreFor(...signers: ReceiptSigner[]): ReceiptTrustStore {
  return new Map(signers.map((s) => [s.kid, { issuer: s.issuer, publicKey: s.publicKey }]));
}

/** Builds a trust store from issuer descriptors, checking each kid against its JWK. */
export function trustStoreFromDescriptors(...descriptors: IssuerDescriptor[]): ReceiptTrustStore {
  const entries: [string, TrustedIssuerKey][] = [];
  for (const d of descriptors) {
    if (d.typ !== RECEIPT_JWS_TYP || d.publicKeyJwk.kty !== 'OKP' || d.publicKeyJwk.crv !== 'Ed25519') throw new ReceiptError('INVALID_SCHEMA', 'unsupported issuer descriptor');
    const publicKey = base64urlDecode(d.publicKeyJwk.x);
    if (jwkThumbprint(publicKey) !== d.kid) throw new ReceiptError('INVALID_SCHEMA', 'issuer descriptor kid does not match its key');
    entries.push([d.kid, { issuer: d.issuer, publicKey }]);
  }
  return new Map(entries);
}

export interface ReceiptExpectations {
  aud?: string;
  polity?: string;
  request?: string;
  actionDigest?: string;
  subject?: string;
}

export interface VerifyReceiptOptions {
  trust: ReceiptTrustStore;
  now: number;
  expect?: ReceiptExpectations;
}

/**
 * Verifies a compact JWS ControllerReceipt: exact header, known key, Ed25519
 * signature, strict payload schema, validity at `now`, and any expectations
 * (aud/polity -> WRONG_SCOPE, request/actionDigest/subject -> BINDING_MISMATCH).
 * Revocation (epoch/active) is a separate check against status(); see
 * `checkReceiptStatus`.
 */
export function verifyControllerReceipt(jws: string, options: VerifyReceiptOptions): ControllerReceipt {
  const parts = jws.split('.');
  if (parts.length !== 3 || parts.some((p) => p.length === 0)) throw new ReceiptError('INVALID_JWS', 'expected three non-empty JWS segments');
  const [h, p, s] = parts as [string, string, string];
  const headerBytes = decodeSegment(h, 'header');
  const header = parseJson(headerBytes, 'header');
  if (!isRecord(header) || header['alg'] !== RECEIPT_JWS_ALG || header['typ'] !== RECEIPT_JWS_TYP || typeof header['kid'] !== 'string' || Object.keys(header).length !== 3) {
    throw new ReceiptError('INVALID_JWS', 'unexpected protected header');
  }
  if (!bytesEqual(headerBytes, utf8Encode(canonicalize(header)))) throw new ReceiptError('INVALID_JWS', 'protected header is not canonical JSON');
  const key = options.trust.get(header['kid']);
  if (!key) throw new ReceiptError('UNKNOWN_KEY', 'receipt signed by an unknown key');
  let signature: Uint8Array;
  try {
    signature = base64urlDecode(s);
  } catch {
    throw new ReceiptError('INVALID_JWS', 'malformed signature segment');
  }
  if (!ed25519Verify(key.publicKey, utf8Encode(h + '.' + p), signature)) {
    throw new ReceiptError('INVALID_SIGNATURE', 'receipt signature does not verify');
  }
  const payloadBytes = decodeSegment(p, 'payload');
  const receipt = parseReceiptPayload(parseJson(payloadBytes, 'payload'));
  if (!bytesEqual(payloadBytes, utf8Encode(canonicalize(receipt)))) throw new ReceiptError('INVALID_JWS', 'payload is not canonical JSON');
  if (receipt.issuer !== key.issuer) throw new ReceiptError('WRONG_ISSUER', 'receipt issuer does not match the signing key');
  if (options.now < receipt.verifiedAt) throw new ReceiptError('NOT_YET_VALID', 'receipt verifiedAt is in the future');
  if (options.now >= receipt.expiresAt) throw new ReceiptError('EXPIRED', 'receipt has expired');
  const expect = options.expect ?? {};
  if (expect.aud !== undefined && expect.aud !== receipt.aud) throw new ReceiptError('WRONG_SCOPE', 'audience mismatch');
  if (expect.polity !== undefined && expect.polity !== receipt.polity) throw new ReceiptError('WRONG_SCOPE', 'polity mismatch');
  if (expect.request !== undefined && expect.request !== receipt.request) throw new ReceiptError('BINDING_MISMATCH', 'request mismatch');
  if (expect.actionDigest !== undefined && expect.actionDigest !== receipt.actionDigest) throw new ReceiptError('BINDING_MISMATCH', 'action digest mismatch');
  if (expect.subject !== undefined && expect.subject !== receipt.subject) throw new ReceiptError('BINDING_MISMATCH', 'subject mismatch');
  return receipt;
}

/** The verifier's revocation check: the receipt's epoch must be the subject's current epoch and the subject active. */
export function checkReceiptStatus(receipt: ControllerReceipt, status: { epoch: number; active: boolean }): void {
  if (!status.active) throw new ReceiptError('REVOKED', 'subject is not active');
  if (status.epoch !== receipt.credentialEpoch) throw new ReceiptError('REVOKED', 'receipt was issued under a superseded credential epoch');
}

const RECEIPT_IDENTIFIER = /^[\x21-\x7e]{1,128}$/;

const RECEIPT_KEYS = ['profile', 'issuer', 'receiptId', 'subject', 'polity', 'request', 'actionDigest', 'aud', 'verifiedAt', 'expiresAt', 'credentialEpoch', 'userVerified'] as const;

export function parseReceiptPayload(payload: unknown): ControllerReceipt {
  if (!isRecord(payload)) throw new ReceiptError('INVALID_SCHEMA', 'receipt payload is not an object');
  const keys = Object.keys(payload);
  if (keys.length !== RECEIPT_KEYS.length || RECEIPT_KEYS.some((k) => !(k in payload))) {
    throw new ReceiptError('INVALID_SCHEMA', 'receipt payload has unexpected or missing properties');
  }
  if (payload['profile'] !== PROFILE) throw new ReceiptError('INVALID_SCHEMA', 'unsupported profile');
  if (payload['userVerified'] !== true) throw new ReceiptError('INVALID_SCHEMA', 'userVerified must be true');
  for (const k of ['issuer', 'receiptId', 'subject', 'polity', 'request', 'actionDigest', 'aud'] as const) {
    const v = payload[k];
    if (typeof v !== 'string' || !RECEIPT_IDENTIFIER.test(v)) throw new ReceiptError('INVALID_SCHEMA', `receipt ${k} must be printable ASCII of 1-128 characters`);
  }
  for (const k of ['verifiedAt', 'expiresAt', 'credentialEpoch'] as const) {
    const v = payload[k];
    if (typeof v !== 'number' || !Number.isSafeInteger(v) || v < 0) throw new ReceiptError('INVALID_SCHEMA', `receipt ${k} must be a non-negative integer`);
  }
  const r = payload as unknown as ControllerReceipt;
  if (r.expiresAt <= r.verifiedAt) throw new ReceiptError('INVALID_SCHEMA', 'receipt expiresAt must be after verifiedAt');
  return {
    profile: PROFILE,
    issuer: r.issuer,
    receiptId: r.receiptId,
    subject: r.subject,
    polity: r.polity,
    request: r.request,
    actionDigest: r.actionDigest,
    aud: r.aud,
    verifiedAt: r.verifiedAt,
    expiresAt: r.expiresAt,
    credentialEpoch: r.credentialEpoch,
    userVerified: true,
  };
}

/** Decodes a JWS segment for inspection (header or payload). Does not verify anything. */
export function decodeReceiptSegments(jws: string): { header: unknown; payload: unknown } {
  const parts = jws.split('.');
  if (parts.length !== 3) throw new ReceiptError('INVALID_JWS', 'expected three JWS segments');
  return { header: parseJson(decodeSegment(parts[0]!, 'header'), 'header'), payload: parseJson(decodeSegment(parts[1]!, 'payload'), 'payload') };
}

function decodeSegment(segment: string, what: string): Uint8Array {
  try {
    return base64urlDecode(segment);
  } catch {
    throw new ReceiptError('INVALID_JWS', `malformed ${what} segment`);
  }
}

function parseJson(bytes: Uint8Array, what: string): unknown {
  try {
    return JSON.parse(utf8Decode(bytes));
  } catch {
    throw new ReceiptError('INVALID_JWS', `malformed ${what} segment`);
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
