// Bearer tokens for the two machine clients: verifiers (status lookups) and
// operators (the relying service and the recovery desk). Configured as a list
// of `id=token` or bare `token` entries; matched in constant time.

import { bytesEqual, utf8Encode } from '../util/bytes.js';
import type { IncomingMessage } from 'node:http';

export interface TokenEntry {
  id: string;
  token: string;
}

export const MIN_TOKEN_LENGTH = 16;

/** Parses "svc-a=TOKEN,svc-b=TOKEN" or "TOKEN,TOKEN" into entries. Bare tokens get ids token-1, token-2, ... */
export function parseTokenList(text: string | undefined, what: string): TokenEntry[] {
  if (!text || text.trim() === '') return [];
  const entries: TokenEntry[] = [];
  const ids = new Set<string>();
  text.split(',').forEach((part, index) => {
    const trimmed = part.trim();
    if (trimmed === '') return;
    const eq = trimmed.indexOf('=');
    const id = eq === -1 ? `token-${index + 1}` : trimmed.slice(0, eq).trim();
    const token = eq === -1 ? trimmed : trimmed.slice(eq + 1).trim();
    if (!/^[A-Za-z0-9._-]{1,64}$/.test(id)) throw new Error(`${what}: invalid token id "${id}"`);
    if (token.length < MIN_TOKEN_LENGTH || !/^[\x21-\x7e]+$/.test(token)) throw new Error(`${what}: tokens must be at least ${MIN_TOKEN_LENGTH} printable ASCII characters`);
    if (ids.has(id)) throw new Error(`${what}: duplicate token id "${id}"`);
    ids.add(id);
    entries.push({ id, token });
  });
  return entries;
}

export class TokenSet {
  private readonly entries: { id: string; token: Uint8Array }[];
  constructor(entries: TokenEntry[]) {
    this.entries = entries.map((e) => ({ id: e.id, token: utf8Encode(e.token) }));
  }
  get size(): number {
    return this.entries.length;
  }
  ids(): string[] {
    return this.entries.map((e) => e.id);
  }
  /** Returns the id of the matching entry, or null. Every entry is compared so timing does not reveal which one matched. */
  match(presented: string): string | null {
    const bytes = utf8Encode(presented);
    let found: string | null = null;
    for (const e of this.entries) {
      if (bytesEqual(e.token, bytes)) found = e.id;
    }
    return found;
  }
}

export function bearerToken(req: IncomingMessage): string | null {
  const raw = req.headers['authorization'];
  const value = Array.isArray(raw) ? raw[0] : raw;
  if (!value) return null;
  const m = /^Bearer\s+([\x21-\x7e]+)\s*$/.exec(value);
  return m ? m[1]! : null;
}
