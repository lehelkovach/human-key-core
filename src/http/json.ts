// Request body handling and strict JSON validation. Every route declares the
// exact keys it accepts; anything else is a 400. Wrong media type is a 415
// and an oversized body a 413, before any parsing happens.

import type { IncomingMessage } from 'node:http';
import { utf8Decode } from '../util/bytes.js';
import { HttpError, badRequest } from './errors.js';

export const DEFAULT_MAX_BODY_BYTES = 64 * 1024;

export type JsonObject = Record<string, unknown>;

export function requireJsonContentType(req: IncomingMessage): void {
  const raw = req.headers['content-type'];
  const value = (Array.isArray(raw) ? raw[0] : raw) ?? '';
  const [type, ...params] = value.split(';').map((p) => p.trim().toLowerCase());
  if (type !== 'application/json') throw new HttpError(415, 'UNSUPPORTED_MEDIA_TYPE', 'Content-Type must be application/json');
  for (const p of params) {
    if (p !== '' && p !== 'charset=utf-8') throw new HttpError(415, 'UNSUPPORTED_MEDIA_TYPE', 'unsupported Content-Type parameter');
  }
}

export async function readBody(req: IncomingMessage, maxBytes: number): Promise<Uint8Array> {
  const declared = req.headers['content-length'];
  if (typeof declared === 'string' && (!/^\d+$/.test(declared) || Number(declared) > maxBytes)) {
    throw new HttpError(413, 'PAYLOAD_TOO_LARGE', `body exceeds ${maxBytes} bytes`);
  }
  const chunks: Uint8Array[] = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > maxBytes) throw new HttpError(413, 'PAYLOAD_TOO_LARGE', `body exceeds ${maxBytes} bytes`);
    chunks.push(chunk);
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.length;
  }
  return out;
}

/** Reads and parses a JSON object body; arrays, scalars and invalid UTF-8 are rejected. */
export async function readJsonObject(req: IncomingMessage, maxBytes: number): Promise<JsonObject> {
  requireJsonContentType(req);
  const bytes = await readBody(req, maxBytes);
  let text: string;
  try {
    text = utf8Decode(bytes);
  } catch {
    throw badRequest('body is not valid UTF-8', 'MALFORMED_JSON');
  }
  if (text.trim() === '') return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw badRequest('body is not valid JSON', 'MALFORMED_JSON');
  }
  if (!isObject(parsed)) throw badRequest('body must be a JSON object', 'MALFORMED_JSON');
  return parsed;
}

export function isObject(value: unknown): value is JsonObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export interface Shape {
  required?: readonly string[];
  optional?: readonly string[];
}

/** Rejects unknown or missing keys. Returns the same object, narrowed. */
export function expectShape(value: unknown, shape: Shape, what = 'body'): JsonObject {
  if (!isObject(value)) throw badRequest(`${what} must be a JSON object`);
  const required = shape.required ?? [];
  const optional = shape.optional ?? [];
  for (const key of required) {
    if (!(key in value) || value[key] === undefined) throw badRequest(`${what}.${key} is required`);
  }
  for (const key of Object.keys(value)) {
    if (!required.includes(key) && !optional.includes(key)) throw badRequest(`${what}.${key} is not an accepted member`);
  }
  return value;
}

const IDENTIFIER = /^[\x21-\x7e]{1,256}$/;

/** A nonempty printable-ASCII string of at most 256 characters (ids, references, polities). */
export function expectIdentifier(value: unknown, what: string): string {
  if (typeof value !== 'string' || !IDENTIFIER.test(value)) throw badRequest(`${what} must be a nonempty printable ASCII string of at most 256 characters`);
  return value;
}

export function expectString(value: unknown, what: string, maxLength = 4096): string {
  if (typeof value !== 'string' || value.length === 0 || value.length > maxLength) throw badRequest(`${what} must be a string of 1 to ${maxLength} characters`);
  return value;
}

export function expectBoolean(value: unknown, what: string): boolean {
  if (typeof value !== 'boolean') throw badRequest(`${what} must be a boolean`);
  return value;
}

export function expectEnum<T extends string>(value: unknown, what: string, allowed: readonly T[]): T {
  if (typeof value !== 'string' || !allowed.includes(value as T)) throw badRequest(`${what} must be one of ${allowed.join(', ')}`);
  return value as T;
}

export function optional<T>(value: unknown, fn: (v: unknown) => T): T | undefined {
  return value === undefined ? undefined : fn(value);
}
