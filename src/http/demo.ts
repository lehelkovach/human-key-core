// The browser demo: a static page at GET / plus one development route that
// stands in for the relying service, POST /v1/demo/ballot, which registers
// the shared profile's sample ballot.cast for the caller's own subject in
// polity "coop-a" so the page has something real to approve. Disable with
// HUMANKEY_DEMO=0 in any deployment that is not a demonstration.

import { existsSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { newId } from '../util/ids.js';
import { utf8Encode } from '../util/bytes.js';
import { HttpError } from './errors.js';
import { expectShape } from './json.js';
import type { Route, RouteResult } from './server.js';

/** The ballot-cast-positive vector's static fields (test/vectors/civic_lab_v0_1.json); request, subject and times are set per call. */
const SAMPLE_BALLOT = {
  profile: 'civic-lab/0.1',
  aud: 'governchain-lab',
  polity: 'coop-a',
  action: 'ballot.cast',
  actorKind: 'human',
  motion: 'meeting-day@2',
  charter: 'charter@1',
  franchise: 'roster@4',
  deliberation: 'reasons@9',
  choice: 'yes',
} as const;

const CSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

const STATIC: Record<string, { file: string; contentType: string }> = {
  '/': { file: 'index.html', contentType: 'text/html; charset=utf-8' },
  '/demo.js': { file: 'demo.js', contentType: 'text/javascript; charset=utf-8' },
  '/demo.css': { file: 'demo.css', contentType: 'text/css; charset=utf-8' },
};

/** web/ sits beside src/ in the source tree; compiled code runs from dist/src/http. */
export function webRoot(): string {
  const candidates = [resolve(import.meta.dirname, '..', '..', '..', 'web'), resolve(import.meta.dirname, '..', '..', 'web')];
  for (const c of candidates) if (existsSync(join(c, 'index.html'))) return c;
  throw new Error('web/ directory not found next to the package');
}

export function demoRoutes(options: { webRoot?: string } = {}): Route[] {
  const root = options.webRoot ?? webRoot();
  const cache = new Map<string, Uint8Array>();
  const serve = (path: string): RouteResult => {
    const entry = STATIC[path]!;
    let bytes = cache.get(path);
    if (!bytes) {
      bytes = utf8Encode(readFileSync(join(root, entry.file), 'utf8'));
      cache.set(path, bytes);
    }
    return { status: 200, raw: { contentType: entry.contentType, bytes }, headers: { 'Content-Security-Policy': CSP, 'Cache-Control': 'no-cache' } };
  };
  return [
    ...Object.keys(STATIC).map((path): Route => ({ method: 'GET', pattern: path, handler: () => serve(path) })),
    {
      method: 'POST',
      pattern: '/v1/demo/ballot',
      async handler(ctx) {
        expectShape(await ctx.body(), {});
        const session = ctx.app.requireAuthenticated(ctx);
        if (!ctx.app.requests.set) throw new HttpError(501, 'READ_ONLY_REQUEST_STORE', 'the demo needs a writable request store');
        const subject = await ctx.app.ceremonies.resolveSubject(session.accountId!, SAMPLE_BALLOT.polity);
        const now = ctx.app.clock.now();
        const action = { ...SAMPLE_BALLOT, request: newId('req-demo'), subject, issuedAt: now, expiresAt: now + 90 };
        ctx.app.requests.set(action.request, action);
        return { status: 201, body: { requestRef: action.request, action } };
      },
    },
  ];
}
