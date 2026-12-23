// Parses the JSON serialization of a PublicKeyCredential (WebAuthn Level 3
// §5.1, what `credential.toJSON()` and the demo page produce) into the byte
// shapes the verifier takes. Strict: known members only, base64url strings,
// rawId equal to id, type "public-key".

import type { AssertionResponse, RegistrationResponse } from '../authenticators/types.js';
import { base64urlDecode } from '../util/base64url.js';
import { badRequest } from './errors.js';
import { expectShape, expectString, isObject, type JsonObject } from './json.js';

const BASE64URL = /^[A-Za-z0-9_-]*$/;

function bytes(value: unknown, what: string, maxLength = 16 * 1024): Uint8Array {
  if (typeof value !== 'string' || value.length > maxLength || !BASE64URL.test(value)) throw badRequest(`${what} must be a base64url string`);
  try {
    return base64urlDecode(value);
  } catch {
    throw badRequest(`${what} must be a base64url string`);
  }
}

function credentialEnvelope(value: unknown): { id: string; response: JsonObject } {
  const cred = expectShape(value, { required: ['id', 'response'], optional: ['rawId', 'type', 'authenticatorAttachment', 'clientExtensionResults'] }, 'credential');
  const id = expectString(cred['id'], 'credential.id', 2048);
  if (!BASE64URL.test(id)) throw badRequest('credential.id must be base64url');
  if (cred['rawId'] !== undefined && cred['rawId'] !== id) throw badRequest('credential.rawId must equal credential.id');
  if (cred['type'] !== undefined && cred['type'] !== 'public-key') throw badRequest('credential.type must be "public-key"');
  if (cred['authenticatorAttachment'] !== undefined && cred['authenticatorAttachment'] !== 'platform' && cred['authenticatorAttachment'] !== 'cross-platform') {
    throw badRequest('credential.authenticatorAttachment is not a known value');
  }
  if (cred['clientExtensionResults'] !== undefined && !isObject(cred['clientExtensionResults'])) throw badRequest('credential.clientExtensionResults must be an object');
  if (!isObject(cred['response'])) throw badRequest('credential.response must be an object');
  return { id, response: cred['response'] };
}

export function parseRegistrationCredential(value: unknown): RegistrationResponse {
  const { id, response } = credentialEnvelope(value);
  expectShape(response, { required: ['clientDataJSON', 'attestationObject'], optional: ['transports', 'authenticatorData', 'publicKey', 'publicKeyAlgorithm'] }, 'credential.response');
  const out: RegistrationResponse = {
    credentialId: id,
    clientDataJSON: bytes(response['clientDataJSON'], 'credential.response.clientDataJSON'),
    attestationObject: bytes(response['attestationObject'], 'credential.response.attestationObject'),
  };
  if (response['authenticatorData'] !== undefined) out.authenticatorData = bytes(response['authenticatorData'], 'credential.response.authenticatorData');
  if (response['transports'] !== undefined) {
    const transports = response['transports'];
    if (!Array.isArray(transports) || transports.length > 8 || !transports.every((t) => typeof t === 'string' && /^[a-z-]{1,32}$/.test(t))) {
      throw badRequest('credential.response.transports must be a list of transport names');
    }
    out.transports = transports as string[];
  }
  // publicKey and publicKeyAlgorithm are browser conveniences; the verifier derives both from the attestation object.
  if (response['publicKey'] !== undefined) bytes(response['publicKey'], 'credential.response.publicKey');
  if (response['publicKeyAlgorithm'] !== undefined && !Number.isInteger(response['publicKeyAlgorithm'])) throw badRequest('credential.response.publicKeyAlgorithm must be an integer');
  return out;
}

export function parseAssertionCredential(value: unknown): AssertionResponse {
  const { id, response } = credentialEnvelope(value);
  expectShape(response, { required: ['clientDataJSON', 'authenticatorData', 'signature'], optional: ['userHandle'] }, 'credential.response');
  const userHandle = response['userHandle'];
  return {
    credentialId: id,
    clientDataJSON: bytes(response['clientDataJSON'], 'credential.response.clientDataJSON'),
    authenticatorData: bytes(response['authenticatorData'], 'credential.response.authenticatorData'),
    signature: bytes(response['signature'], 'credential.response.signature', 1024),
    userHandle: userHandle === undefined || userHandle === null ? null : bytes(userHandle, 'credential.response.userHandle', 128),
  };
}
