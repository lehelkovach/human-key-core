// The HTTP surface over node:http (BUILD-HANDOFF §Proposed interfaces and
// ceremony). JSON only. Every route declares the exact body it accepts; a
// wrong media type is 415, an unexpected member 400, an oversized body 413.
//
// Three kinds of caller:
//   - browsers and devices: enrollment, sign-in, approval, their own subject
//     per polity, cancelling a recovery case they can see; identified by an
//     opaque session (HttpOnly SameSite=Strict cookie or bearer token) that
//     a finished ceremony binds to an account;
//   - verifiers (KeyChain): GET /v1/status/:polity/:subject with a verifier
//     bearer token; nothing else;
//   - operators (the relying service, the recovery desk): registering
//     immutable actions, reading and deciding recovery cases, with an
//     operator bearer token.
// The recovery channel itself (open, appeal) is unauthenticated, rate limited
// and answers generically.
//
// Cross-site requests cannot succeed: the cookie is SameSite=Strict, every
// state change needs Content-Type: application/json (so no HTML form can send
// it), and when a cookie identifies the session the Origin header must be
// present and on the allowlist.

import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { WebAuthnVerifier } from '../authenticators/types.js';
import { StandardWebAuthnVerifier } from '../authenticators/webauthn/verifier.js';
import { SystemClock, type Clock } from '../core/clock.js';
import { CeremonyService, InMemoryRequestStore, type EnrollmentAuthorization, type RelyingPartyConfig, type RequestStore } from '../core/ceremony.js';
import { HumanKeyError } from '../core/errors.js';
import { ReceiptError, checkReceiptStatus, issuerDescriptor, trustStoreFor, verifyControllerReceipt, type ReceiptExpectations, type ReceiptSigner } from '../core/receipt.js';
import { parseActionAt } from '../core/records.js';
import { RecoveryService } from '../core/recovery.js';
import type { RecoveryCaseRecord, Store } from '../core/store.js';
import { StatusService } from '../status.js';
import { utf8Encode } from '../util/bytes.js';
import { parseAssertionCredential, parseRegistrationCredential } from './credential-json.js';
import { HttpError, badRequest, toHttpError } from './errors.js';
import { DEFAULT_MAX_BODY_BYTES, expectBoolean, expectEnum, expectIdentifier, expectShape, expectString, isObject, optional, readJsonObject, type JsonObject } from './json.js';
import { RateLimiter } from './rate-limit.js';
import { SessionStore, clearSessionCookie, sessionCookie, type Session } from './sessions.js';
import { TokenSet, bearerToken, type TokenEntry } from './tokens.js';

export interface HumanKeyServerOptions {
  rp: RelyingPartyConfig & { rpName?: string };
  signer: ReceiptSigner;
  store: Store;
  clock?: Clock;
  verifier?: WebAuthnVerifier;
  /** The trusted request store. Defaults to an in-memory store that operators fill through PUT /v1/requests/:ref. */
  requests?: RequestStore & { set?(requestRef: string, action: unknown): void };
  verifierTokens?: TokenEntry[];
  operatorTokens?: TokenEntry[];
  recoveryHoldSeconds?: number;
  sessionTtlSeconds?: number;
  /** COSE algorithms offered at enrollment, in order of preference. Default EdDSA then ES256. */
  algorithms?: readonly number[];
  maxBodyBytes?: number;
  /** Recovery channel: calls per remote address per window. Default 5 per 900 s. */
  recoveryRateLimit?: { limit: number; windowSeconds: number };
  /** Extra routes (the demo page). */
  extraRoutes?: Route[];
  log?: (line: string) => void;
}

export interface RouteContext {
  req: IncomingMessage;
  res: ServerResponse;
  url: URL;
  params: Record<string, string>;
  /** The caller's session, if the request named a live one. */
  session: Session | null;
  /** Whether the request's Origin is on the allowlist (absent Origin counts as not allowed for cookie sessions). */
  body(): Promise<JsonObject>;
  app: HumanKeyApp;
}

export interface RouteResult {
  status: number;
  body?: unknown;
  headers?: Record<string, string>;
  /** Raw body with its own content type (static files). */
  raw?: { contentType: string; bytes: Uint8Array };
}

export interface Route {
  method: 'GET' | 'POST' | 'PUT';
  /** Path pattern; `:name` segments bind params. */
  pattern: string;
  handler: (ctx: RouteContext) => Promise<RouteResult> | RouteResult;
}

/** The assembled services, exposed so tests and extra routes can reach them. */
export interface HumanKeyApp {
  rp: RelyingPartyConfig & { rpName: string };
  clock: Clock;
  store: Store;
  signer: ReceiptSigner;
  ceremonies: CeremonyService;
  recovery: RecoveryService;
  status: StatusService;
  requests: RequestStore & { set?(requestRef: string, action: unknown): void };
  sessions: SessionStore;
  verifierTokens: TokenSet;
  operatorTokens: TokenSet;
  secureCookies: boolean;
  sessionTtlSeconds: number;
  requireAuthenticated(ctx: RouteContext): Session;
  requireOperator(ctx: RouteContext): string;
  issueSession(ctx: RouteContext): Session;
  sessionHeaders(session: Session): Record<string, string>;
}

export interface HumanKeyServer {
  server: Server;
  app: HumanKeyApp;
  listen(port: number, host?: string): Promise<{ port: number; host: string }>;
  close(): Promise<void>;
}

const VERIFIER_ID_PREFIX = 'verifier:';

export function createHumanKeyServer(options: HumanKeyServerOptions): HumanKeyServer {
  const clock = options.clock ?? new SystemClock();
  const requests = options.requests ?? new InMemoryRequestStore();
  const rp = { rpId: options.rp.rpId, allowedOrigins: options.rp.allowedOrigins, rpName: options.rp.rpName ?? 'HumanKey' };
  const verifierTokens = new TokenSet(options.verifierTokens ?? []);
  const operatorTokens = new TokenSet(options.operatorTokens ?? []);
  const sessionTtlSeconds = options.sessionTtlSeconds ?? 43200;
  const sessions = new SessionStore({ clock, authenticatedTtlSeconds: sessionTtlSeconds });
  const ceremonies = new CeremonyService({
    store: options.store,
    clock,
    verifier: options.verifier ?? new StandardWebAuthnVerifier(),
    signer: options.signer,
    requests,
    rp,
    ...(options.algorithms ? { algorithms: options.algorithms } : {}),
  });
  const recovery = new RecoveryService({ store: options.store, clock, holdSeconds: options.recoveryHoldSeconds ?? 86400 });
  const status = new StatusService({ store: options.store, authorizedVerifiers: verifierTokens.ids().map((id) => VERIFIER_ID_PREFIX + id) });
  const secureCookies = rp.allowedOrigins.some((o) => o.startsWith('https:'));
  const maxBodyBytes = options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
  const recoveryLimiter = new RateLimiter({ clock, limit: options.recoveryRateLimit?.limit ?? 5, windowSeconds: options.recoveryRateLimit?.windowSeconds ?? 900 });
  const log = options.log ?? ((line: string) => console.log(line));

  const app: HumanKeyApp = {
    rp,
    clock,
    store: options.store,
    signer: options.signer,
    ceremonies,
    recovery,
    status,
    requests,
    sessions,
    verifierTokens,
    operatorTokens,
    secureCookies,
    sessionTtlSeconds,
    requireAuthenticated(ctx) {
      if (!ctx.session || ctx.session.accountId === null) throw new HttpError(401, 'AUTHENTICATION_REQUIRED', 'an authenticated session is required');
      return ctx.session;
    },
    requireOperator(ctx) {
      const token = bearerToken(ctx.req);
      const id = token ? operatorTokens.match(token) : null;
      if (id === null) throw new HttpError(403, 'OPERATOR_TOKEN_REQUIRED', 'a valid operator token is required');
      return id;
    },
    issueSession(ctx) {
      if (ctx.session && ctx.session.accountId === null) return ctx.session;
      return sessions.create();
    },
    sessionHeaders(session) {
      const maxAge = Math.max(0, session.expiresAt - clock.now());
      return { 'Set-Cookie': sessionCookie(session.token, { secure: secureCookies, maxAgeSeconds: maxAge }) };
    },
  };

  const routes: Route[] = [...coreRoutes(recoveryLimiter), ...(options.extraRoutes ?? [])];

  const server = createServer((req, res) => {
    const started = Date.now();
    handle(req, res, routes, app, maxBodyBytes)
      .catch((error: unknown) => {
        const httpError = toHttpError(error);
        if (httpError.status >= 500) log(`error ${describe(error)}`);
        return { status: httpError.status, body: { error: httpError.code, message: httpError.message } } satisfies RouteResult;
      })
      .then((result) => {
        send(res, result);
        log(`${req.method ?? '-'} ${pathOnly(req.url)} ${result.status} ${Date.now() - started}ms`);
      });
  });

  return {
    server,
    app,
    listen(port, host = '127.0.0.1') {
      return new Promise((resolve, reject) => {
        server.on('error', reject);
        server.listen(port, host, () => {
          const address = server.address();
          if (!address || typeof address === 'string') return reject(new Error('server has no TCP address'));
          resolve({ port: address.port, host });
        });
      });
    },
    close() {
      return new Promise((resolve, reject) => {
        server.closeAllConnections();
        server.close((error) => (error ? reject(error) : resolve()));
      });
    },
  };
}

// ---- dispatch -----------------------------------------------------------------

async function handle(req: IncomingMessage, res: ServerResponse, routes: Route[], app: HumanKeyApp, maxBodyBytes: number): Promise<RouteResult> {
  const method = req.method ?? 'GET';
  const url = new URL(req.url ?? '/', 'http://placeholder.invalid');
  let pathMatched = false;
  for (const route of routes) {
    const params = matchPattern(route.pattern, url.pathname);
    if (!params) continue;
    pathMatched = true;
    if (route.method !== method) continue;
    const session = app.sessions.resolve(req);
    if (method !== 'GET') enforceOrigin(req, app, session);
    let parsed: JsonObject | null = null;
    const ctx: RouteContext = {
      req,
      res,
      url,
      params,
      session,
      app,
      async body() {
        if (method === 'GET') return {};
        if (parsed === null) parsed = await readJsonObject(req, maxBodyBytes);
        return parsed;
      },
    };
    return route.handler(ctx);
  }
  if (pathMatched) throw new HttpError(405, 'METHOD_NOT_ALLOWED', 'method not allowed for this path');
  throw new HttpError(404, 'NOT_FOUND', 'no such route');
}

function matchPattern(pattern: string, pathname: string): Record<string, string> | null {
  const p = pattern.split('/');
  const u = pathname.split('/');
  if (p.length !== u.length) return null;
  const params: Record<string, string> = {};
  for (let i = 0; i < p.length; i++) {
    const seg = p[i]!;
    const actual = u[i]!;
    if (seg.startsWith(':')) {
      if (actual === '') return null;
      let decoded: string;
      try {
        decoded = decodeURIComponent(actual);
      } catch {
        return null;
      }
      if (!/^[\x21-\x7e]{1,256}$/.test(decoded) || decoded.includes('/')) return null;
      params[seg.slice(1)] = decoded;
    } else if (seg !== actual) {
      return null;
    }
  }
  return params;
}

/** Origin policy for state-changing requests. */
function enforceOrigin(req: IncomingMessage, app: HumanKeyApp, session: Session | null): void {
  const raw = req.headers['origin'];
  const origin = Array.isArray(raw) ? raw[0] : raw;
  if (origin !== undefined && origin !== 'null' && !app.rp.allowedOrigins.includes(origin)) {
    throw new HttpError(403, 'ORIGIN_NOT_ALLOWED', 'request origin is not allowed');
  }
  if (origin === 'null') throw new HttpError(403, 'ORIGIN_NOT_ALLOWED', 'opaque origins are not allowed');
  if (session && session.via === 'cookie' && origin === undefined) {
    throw new HttpError(403, 'ORIGIN_REQUIRED', 'cookie sessions must send an Origin header');
  }
}

function send(res: ServerResponse, result: RouteResult): void {
  if (res.headersSent) return;
  res.statusCode = result.status;
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  for (const [name, value] of Object.entries(result.headers ?? {})) res.setHeader(name, value);
  if (result.raw) {
    res.setHeader('Content-Type', result.raw.contentType);
    res.end(result.raw.bytes);
    return;
  }
  if (result.body === undefined) {
    res.end();
    return;
  }
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.end(utf8Encode(JSON.stringify(result.body)));
}

function pathOnly(url: string | undefined): string {
  if (!url) return '-';
  const q = url.indexOf('?');
  return q === -1 ? url : url.slice(0, q);
}

function describe(error: unknown): string {
  if (error instanceof HumanKeyError) return `${error.name} ${error.code}`;
  if (error instanceof Error) return `${error.name}: ${error.message}`;
  return 'unknown error';
}

// ---- routes -------------------------------------------------------------------

function coreRoutes(recoveryLimiter: RateLimiter): Route[] {
  return [
    {
      method: 'GET',
      pattern: '/.well-known/humankey/issuer.json',
      handler: ({ app }) => ({ status: 200, body: issuerDescriptor(app.signer), headers: { 'Cache-Control': 'public, max-age=300' } }),
    },

    // ---- verifier ----
    {
      method: 'GET',
      pattern: '/v1/status/:polity/:subject',
      async handler({ req, params, app }) {
        const token = bearerToken(req);
        const id = token ? app.verifierTokens.match(token) : null;
        if (id === null) throw new HttpError(403, 'VERIFIER_TOKEN_REQUIRED', 'a valid verifier token is required');
        const result = await app.status.status(VERIFIER_ID_PREFIX + id, params['subject']!, params['polity']!);
        return { status: 200, body: result };
      },
    },

    // ---- session ----
    {
      method: 'GET',
      pattern: '/v1/session',
      handler: ({ session }) => ({
        status: 200,
        body: session ? { authenticated: session.accountId !== null, accountId: session.accountId, expiresAt: session.expiresAt } : { authenticated: false, accountId: null, expiresAt: null },
      }),
    },
    {
      method: 'POST',
      pattern: '/v1/session/options',
      async handler(ctx) {
        expectShape(await ctx.body(), {});
        const session = ctx.app.issueSession(ctx);
        const options = await ctx.app.ceremonies.signInOptions({ session: session.token });
        return { status: 200, body: { ...options, session: session.token }, headers: ctx.app.sessionHeaders(session) };
      },
    },
    {
      method: 'POST',
      pattern: '/v1/session/finish',
      async handler(ctx) {
        const body = expectShape(await ctx.body(), { required: ['ceremonyId', 'credential'] });
        const session = requireSession(ctx);
        const result = await ctx.app.ceremonies.signInFinish({ ceremonyId: expectIdentifier(body['ceremonyId'], 'ceremonyId'), session: session.token, response: parseAssertionCredential(body['credential']) });
        const authenticated = ctx.app.sessions.authenticate(session.token, result.accountId);
        return { status: 200, body: { ...result, session: authenticated.token, expiresAt: authenticated.expiresAt }, headers: ctx.app.sessionHeaders(authenticated) };
      },
    },
    {
      method: 'POST',
      pattern: '/v1/session/logout',
      async handler(ctx) {
        expectShape(await ctx.body(), {});
        if (ctx.session) ctx.app.sessions.revoke(ctx.session.token);
        return { status: 204, headers: { 'Set-Cookie': clearSessionCookie({ secure: ctx.app.secureCookies }) } };
      },
    },

    // ---- enrollment ----
    {
      method: 'POST',
      pattern: '/v1/enrollment/options',
      async handler(ctx) {
        const body = expectShape(await ctx.body(), { optional: ['mode', 'caseId', 'accountId'] });
        const mode = optional(body['mode'], (v) => expectEnum(v, 'mode', ['new-account', 'add-device', 'recovery'] as const)) ?? 'new-account';
        let session: Session;
        let account: { accountId: string; authorization: EnrollmentAuthorization } | undefined;
        switch (mode) {
          case 'new-account': {
            if (body['caseId'] !== undefined || body['accountId'] !== undefined) throw badRequest('caseId and accountId are only accepted with mode "recovery"');
            if (ctx.session && ctx.session.accountId !== null) throw new HttpError(409, 'ALREADY_AUTHENTICATED', 'log out before enrolling a new account');
            session = ctx.app.issueSession(ctx);
            break;
          }
          case 'add-device': {
            if (body['caseId'] !== undefined || body['accountId'] !== undefined) throw badRequest('caseId and accountId are only accepted with mode "recovery"');
            session = ctx.app.requireAuthenticated(ctx);
            account = { accountId: session.accountId!, authorization: { kind: 'authenticated-session' } };
            break;
          }
          case 'recovery': {
            const caseId = expectIdentifier(body['caseId'], 'caseId');
            const accountId = expectIdentifier(body['accountId'], 'accountId');
            if (ctx.session && ctx.session.accountId !== null) throw new HttpError(409, 'ALREADY_AUTHENTICATED', 'log out before enrolling through a recovery case');
            session = ctx.app.issueSession(ctx);
            account = { accountId, authorization: { kind: 'recovery-case', caseId } };
            break;
          }
        }
        const options = await ctx.app.ceremonies.enrollmentOptions({ session: session.token, ...(account ? { account } : {}) });
        const publicKey = {
          ...options.publicKey,
          rp: { id: options.publicKey.rp.id, name: ctx.app.rp.rpName },
          // The user entry carries no personal data: the handle is random and the labels are generic.
          user: { id: options.publicKey.user.id, name: `${ctx.app.rp.rpName} passkey`, displayName: `${ctx.app.rp.rpName} passkey` },
        };
        return { status: 200, body: { ceremonyId: options.ceremonyId, mode, publicKey, session: session.token }, headers: ctx.app.sessionHeaders(session) };
      },
    },
    {
      method: 'POST',
      pattern: '/v1/enrollment/finish',
      async handler(ctx) {
        const body = expectShape(await ctx.body(), { required: ['ceremonyId', 'credential'] });
        const session = requireSession(ctx);
        const result = await ctx.app.ceremonies.enrollmentFinish({ ceremonyId: expectIdentifier(body['ceremonyId'], 'ceremonyId'), session: session.token, response: parseRegistrationCredential(body['credential']) });
        const authenticated = ctx.app.sessions.authenticate(session.token, result.accountId);
        return { status: 201, body: { ...result, session: authenticated.token, expiresAt: authenticated.expiresAt }, headers: ctx.app.sessionHeaders(authenticated) };
      },
    },
    { method: 'POST', pattern: '/v1/enrollment/cancel', handler: cancelCeremony },

    // ---- approval ----
    {
      method: 'POST',
      pattern: '/v1/approval/options',
      async handler(ctx) {
        const body = expectShape(await ctx.body(), { required: ['requestRef'], optional: ['purpose'] });
        const session = ctx.app.requireAuthenticated(ctx);
        const purpose = optional(body['purpose'], (v) => expectIdentifier(v, 'purpose'));
        const options = await ctx.app.ceremonies.approvalOptions({ session: session.token, accountId: session.accountId!, requestRef: expectIdentifier(body['requestRef'], 'requestRef'), ...(purpose !== undefined ? { purpose } : {}) });
        return { status: 200, body: options };
      },
    },
    {
      method: 'POST',
      pattern: '/v1/approval/finish',
      async handler(ctx) {
        const body = expectShape(await ctx.body(), { required: ['ceremonyId', 'credential'], optional: ['purpose'] });
        const session = ctx.app.requireAuthenticated(ctx);
        const purpose = optional(body['purpose'], (v) => expectIdentifier(v, 'purpose'));
        const result = await ctx.app.ceremonies.approvalFinish({
          ceremonyId: expectIdentifier(body['ceremonyId'], 'ceremonyId'),
          session: session.token,
          response: parseAssertionCredential(body['credential']),
          ...(purpose !== undefined ? { purpose } : {}),
        });
        return { status: 200, body: result };
      },
    },
    { method: 'POST', pattern: '/v1/approval/cancel', handler: cancelCeremony },

    // ---- subjects ----
    {
      method: 'POST',
      pattern: '/v1/subjects',
      async handler(ctx) {
        const body = expectShape(await ctx.body(), { required: ['polity'] });
        const session = ctx.app.requireAuthenticated(ctx);
        const polity = expectIdentifier(body['polity'], 'polity');
        const subject = await ctx.app.ceremonies.resolveSubject(session.accountId!, polity);
        return { status: 200, body: { polity, subject } };
      },
    },

    // ---- receipts ----
    {
      method: 'POST',
      pattern: '/v1/receipts/verify',
      async handler(ctx) {
        const body = expectShape(await ctx.body(), { required: ['jws'], optional: ['expect'] });
        const jws = expectString(body['jws'], 'jws', 8192);
        const expect = parseExpectations(body['expect']);
        try {
          const receipt = verifyControllerReceipt(jws, { trust: trustStoreFor(ctx.app.signer), now: ctx.app.clock.now(), ...(expect ? { expect } : {}) });
          const current = await ctx.app.store.transaction((tx) => {
            const binding = tx.getBindingBySubject(receipt.polity, receipt.subject);
            const account = binding ? tx.getAccount(binding.accountId) : undefined;
            return account ? { epoch: account.credentialEpoch, active: account.status === 'active' } : null;
          });
          if (!current) throw new ReceiptError('REVOKED', 'subject is unknown to this issuer');
          checkReceiptStatus(receipt, current);
          return { status: 200, body: { valid: true, receipt } };
        } catch (error) {
          if (error instanceof ReceiptError) return { status: 200, body: { valid: false, error: error.code, message: error.message } };
          throw error;
        }
      },
    },

    // ---- recovery: the person's channel (generic replies) ----
    {
      method: 'POST',
      pattern: '/v1/recovery',
      async handler(ctx) {
        const body = expectShape(await ctx.body(), { required: ['accountId', 'lostAllAuthenticators'], optional: ['channel'] });
        const accountId = expectIdentifier(body['accountId'], 'accountId');
        const lostAllAuthenticators = expectBoolean(body['lostAllAuthenticators'], 'lostAllAuthenticators');
        const channel = optional(body['channel'], (v) => expectIdentifier(v, 'channel')) ?? 'http';
        if (!recoveryLimiter.allow(remoteKey(ctx.req))) throw new HttpError(429, 'RATE_LIMITED', 'too many recovery requests; try again later');
        try {
          await ctx.app.recovery.open({ accountId, channel: `http:${channel}`, lostAllAuthenticators });
        } catch (error) {
          // Generic reply: whether the account exists or already has a case is not revealed here.
          if (!(error instanceof HumanKeyError)) throw error;
        }
        return { status: 202, body: { status: 'accepted', message: 'If this account exists, a recovery case has been opened and every registered device has been alerted.' } };
      },
    },
    {
      method: 'POST',
      pattern: '/v1/recovery/cases/:caseId/appeal',
      async handler(ctx) {
        const body = expectShape(await ctx.body(), { required: ['appealRef'] });
        const appealRef = expectIdentifier(body['appealRef'], 'appealRef');
        if (!recoveryLimiter.allow(remoteKey(ctx.req))) throw new HttpError(429, 'RATE_LIMITED', 'too many recovery requests; try again later');
        try {
          await ctx.app.recovery.appeal({ caseId: ctx.params['caseId']!, appealRef });
        } catch (error) {
          if (!(error instanceof HumanKeyError)) throw error;
        }
        return { status: 202, body: { status: 'accepted' } };
      },
    },
    {
      method: 'POST',
      pattern: '/v1/recovery/cases/:caseId/cancel',
      async handler(ctx) {
        expectShape(await ctx.body(), {});
        const caseId = ctx.params['caseId']!;
        const operator = bearerToken(ctx.req) && ctx.app.operatorTokens.match(bearerToken(ctx.req)!);
        let cancelledBy: 'owner' | 'reviewer';
        if (operator) {
          cancelledBy = 'reviewer';
        } else {
          const session = ctx.app.requireAuthenticated(ctx);
          const found = await ctx.app.store.transaction((tx) => tx.getRecoveryCase(caseId));
          if (!found || found.accountId !== session.accountId) throw new HttpError(404, 'CASE_NOT_FOUND', 'unknown recovery case');
          cancelledBy = 'owner';
        }
        const result = await ctx.app.recovery.cancel({ caseId, cancelledBy });
        return { status: 200, body: publicCase(result) };
      },
    },

    // ---- recovery: operators ----
    {
      method: 'GET',
      pattern: '/v1/recovery/cases',
      async handler(ctx) {
        ctx.app.requireOperator(ctx);
        for (const key of ctx.url.searchParams.keys()) if (key !== 'accountId') throw badRequest(`unexpected query parameter ${key}`);
        const accountId = expectIdentifier(ctx.url.searchParams.get('accountId'), 'accountId');
        const cases = await ctx.app.store.transaction((tx) => tx.listRecoveryCases(accountId));
        return { status: 200, body: { cases: cases.map(publicCase) } };
      },
    },
    {
      method: 'GET',
      pattern: '/v1/recovery/cases/:caseId',
      async handler(ctx) {
        ctx.app.requireOperator(ctx);
        const found = await ctx.app.store.transaction((tx) => tx.getRecoveryCase(ctx.params['caseId']!));
        if (!found) throw new HttpError(404, 'CASE_NOT_FOUND', 'unknown recovery case');
        return { status: 200, body: publicCase(found) };
      },
    },
    {
      method: 'POST',
      pattern: '/v1/recovery/cases/:caseId/review',
      async handler(ctx) {
        const body = expectShape(await ctx.body(), { required: ['decision', 'decisionRef'], optional: ['reviewer'] });
        const operator = ctx.app.requireOperator(ctx);
        const result = await ctx.app.recovery.review({
          caseId: ctx.params['caseId']!,
          reviewer: optional(body['reviewer'], (v) => expectIdentifier(v, 'reviewer')) ?? operator,
          decision: expectEnum(body['decision'], 'decision', ['approve', 'deny'] as const),
          decisionRef: expectIdentifier(body['decisionRef'], 'decisionRef'),
        });
        return { status: 200, body: publicCase(result) };
      },
    },
    {
      method: 'POST',
      pattern: '/v1/recovery/cases/:caseId/complete',
      async handler(ctx) {
        expectShape(await ctx.body(), {});
        ctx.app.requireOperator(ctx);
        const result = await ctx.app.recovery.complete({ caseId: ctx.params['caseId']! });
        const signedOut = ctx.app.sessions.revokeAccount(result.accountId);
        return { status: 200, body: { ...result, sessionsRevoked: signedOut } };
      },
    },

    // ---- trusted request store (operators) ----
    {
      method: 'PUT',
      pattern: '/v1/requests/:requestRef',
      async handler(ctx) {
        const action = await ctx.body();
        ctx.app.requireOperator(ctx);
        if (!ctx.app.requests.set) throw new HttpError(501, 'READ_ONLY_REQUEST_STORE', 'the request store is not writable through this service');
        const parsed = parseActionAt(action, ctx.app.clock.now());
        if (parsed.request !== ctx.params['requestRef']) throw badRequest('action.request must equal the path reference', 'BINDING_MISMATCH');
        ctx.app.requests.set(parsed.request, action);
        return { status: 204 };
      },
    },
  ];
}

async function cancelCeremony(ctx: RouteContext): Promise<RouteResult> {
  const body = expectShape(await ctx.body(), { required: ['ceremonyId'] });
  const session = requireSession(ctx);
  await ctx.app.ceremonies.cancel({ ceremonyId: expectIdentifier(body['ceremonyId'], 'ceremonyId'), session: session.token });
  return { status: 204 };
}

function requireSession(ctx: RouteContext): Session {
  if (!ctx.session) throw new HttpError(401, 'SESSION_REQUIRED', 'a session cookie or bearer token from the options call is required');
  return ctx.session;
}

function remoteKey(req: IncomingMessage): string {
  return req.socket.remoteAddress ?? 'unknown';
}

function parseExpectations(value: unknown): ReceiptExpectations | undefined {
  if (value === undefined) return undefined;
  if (!isObject(value)) throw badRequest('expect must be an object');
  const shape = expectShape(value, { optional: ['aud', 'polity', 'request', 'actionDigest', 'subject'] }, 'expect');
  const out: ReceiptExpectations = {};
  for (const key of ['aud', 'polity', 'request', 'actionDigest', 'subject'] as const) {
    const v = shape[key];
    if (v !== undefined) out[key] = expectIdentifier(v, `expect.${key}`);
  }
  return out;
}

/** What leaves the service about a recovery case: the record minus nothing secret, but shaped explicitly. */
function publicCase(c: RecoveryCaseRecord): Record<string, unknown> {
  return {
    caseId: c.caseId,
    accountId: c.accountId,
    state: c.state,
    holdUntil: c.holdUntil,
    requiresReview: c.requiresReview,
    lostAllAuthenticators: c.lostAllAuthenticators,
    reviewer: c.reviewer,
    decisionRef: c.decisionRef,
    appealRef: c.appealRef,
    channel: c.channel,
    openedAt: c.openedAt,
    completedEpoch: c.completedEpoch,
  };
}
