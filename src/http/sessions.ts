// Opaque sessions. A session starts anonymous when a client asks for
// enrollment or sign-in options and becomes authenticated for an account when
// the ceremony finishes. The token travels either as an HttpOnly
// SameSite=Strict cookie (browsers) or as a bearer token (other clients). The
// store is in memory: restarting the server signs everyone out.

import type { IncomingMessage } from 'node:http';
import type { Clock } from '../core/clock.js';
import { base64urlEncode } from '../util/base64url.js';
import { randomBytesOf } from '../util/bytes.js';
import type { RandomSource } from '../util/ids.js';
import { bearerToken } from './tokens.js';

export const SESSION_COOKIE = 'humankey-session';

export interface Session {
  token: string;
  accountId: string | null;
  createdAt: number;
  expiresAt: number;
  /** How the token reached the server on this request; set by resolve(). */
  via: 'cookie' | 'bearer' | 'new';
}

export interface SessionStoreOptions {
  clock: Clock;
  /** Lifetime of an anonymous session (waiting for a ceremony to finish). Default 600 s. */
  anonymousTtlSeconds?: number;
  /** Lifetime of an authenticated session. Default 43200 s (12 h). */
  authenticatedTtlSeconds?: number;
  random?: RandomSource;
}

export class SessionStore {
  private readonly sessions = new Map<string, Session>();
  private readonly clock: Clock;
  private readonly anonymousTtl: number;
  private readonly authenticatedTtl: number;
  private readonly random: RandomSource;

  constructor(options: SessionStoreOptions) {
    this.clock = options.clock;
    this.anonymousTtl = options.anonymousTtlSeconds ?? 600;
    this.authenticatedTtl = options.authenticatedTtlSeconds ?? 43200;
    this.random = options.random ?? randomBytesOf;
  }

  create(): Session {
    this.sweep();
    const now = this.clock.now();
    const session: Session = { token: 'hks_' + base64urlEncode(this.random(32)), accountId: null, createdAt: now, expiresAt: now + this.anonymousTtl, via: 'new' };
    this.sessions.set(session.token, session);
    return { ...session };
  }

  /** Looks up the session named by the request, bearer first, then cookie. Expired sessions read as absent. */
  resolve(req: IncomingMessage): Session | null {
    const bearer = bearerToken(req);
    if (bearer && bearer.startsWith('hks_')) return this.get(bearer, 'bearer');
    const cookie = cookieValue(req, SESSION_COOKIE);
    if (cookie) return this.get(cookie, 'cookie');
    return null;
  }

  get(token: string, via: Session['via'] = 'bearer'): Session | null {
    const session = this.sessions.get(token);
    if (!session) return null;
    if (session.expiresAt <= this.clock.now()) {
      this.sessions.delete(token);
      return null;
    }
    return { ...session, via };
  }

  /** Binds the session to an account and extends it to the authenticated lifetime. */
  authenticate(token: string, accountId: string): Session {
    const session = this.sessions.get(token);
    if (!session) throw new Error('unknown session');
    session.accountId = accountId;
    session.expiresAt = this.clock.now() + this.authenticatedTtl;
    return { ...session };
  }

  revoke(token: string): void {
    this.sessions.delete(token);
  }

  /** Signs out every session of an account (used after recovery rotates its credentials). */
  revokeAccount(accountId: string): number {
    let n = 0;
    for (const [token, session] of this.sessions) {
      if (session.accountId === accountId) {
        this.sessions.delete(token);
        n += 1;
      }
    }
    return n;
  }

  private sweep(): void {
    if (this.sessions.size < 1000) return;
    const now = this.clock.now();
    for (const [token, session] of this.sessions) if (session.expiresAt <= now) this.sessions.delete(token);
  }
}

export function cookieValue(req: IncomingMessage, name: string): string | null {
  const raw = req.headers['cookie'];
  const header = Array.isArray(raw) ? raw.join('; ') : raw;
  if (!header) return null;
  for (const part of header.split(';')) {
    const eq = part.indexOf('=');
    if (eq === -1) continue;
    if (part.slice(0, eq).trim() === name) return part.slice(eq + 1).trim();
  }
  return null;
}

export function sessionCookie(token: string, options: { secure: boolean; maxAgeSeconds: number }): string {
  const parts = [`${SESSION_COOKIE}=${token}`, 'Path=/', 'HttpOnly', 'SameSite=Strict', `Max-Age=${options.maxAgeSeconds}`];
  if (options.secure) parts.push('Secure');
  return parts.join('; ');
}

export function clearSessionCookie(options: { secure: boolean }): string {
  const parts = [`${SESSION_COOKIE}=`, 'Path=/', 'HttpOnly', 'SameSite=Strict', 'Max-Age=0'];
  if (options.secure) parts.push('Secure');
  return parts.join('; ');
}
