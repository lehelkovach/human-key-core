// A small node:http client for the HTTP tests and the browser test harness:
// JSON in, JSON out, with the headers the server cares about.

import { request } from 'node:http';
import { utf8Decode, utf8Encode } from '../src/util/bytes.js';

export interface CallOptions {
  body?: unknown;
  /** Raw body bytes, sent as-is (for malformed-body tests). */
  rawBody?: Uint8Array;
  headers?: Record<string, string>;
  bearer?: string;
  cookie?: string;
  origin?: string;
  contentType?: string | null;
}

export interface CallResult {
  status: number;
  headers: Record<string, string | string[] | undefined>;
  text: string;
  json: unknown;
}

export function client(port: number, host = '127.0.0.1') {
  return async function call(method: string, path: string, options: CallOptions = {}): Promise<CallResult> {
    const headers: Record<string, string> = { ...(options.headers ?? {}) };
    let payload: Uint8Array | null = null;
    if (options.rawBody) payload = options.rawBody;
    else if (options.body !== undefined) payload = utf8Encode(JSON.stringify(options.body));
    if (payload) {
      if (options.contentType !== null) headers['Content-Type'] = options.contentType ?? 'application/json';
      headers['Content-Length'] = String(payload.length);
    } else if (method !== 'GET' && options.contentType !== null) {
      headers['Content-Type'] = options.contentType ?? 'application/json';
      headers['Content-Length'] = '0';
    }
    if (options.bearer) headers['Authorization'] = `Bearer ${options.bearer}`;
    if (options.cookie) headers['Cookie'] = options.cookie;
    if (options.origin) headers['Origin'] = options.origin;
    return new Promise<CallResult>((resolve, reject) => {
      const req = request({ hostname: host, port, path, method, headers }, (res) => {
        (async () => {
          const chunks: Uint8Array[] = [];
          for await (const chunk of res) chunks.push(chunk);
          let total = 0;
          for (const c of chunks) total += c.length;
          const bytes = new Uint8Array(total);
          let offset = 0;
          for (const c of chunks) {
            bytes.set(c, offset);
            offset += c.length;
          }
          const text = utf8Decode(bytes);
          let json: unknown = undefined;
          try {
            json = text ? JSON.parse(text) : undefined;
          } catch {
            json = undefined;
          }
          resolve({ status: res.statusCode ?? 0, headers: res.headers, text, json });
        })().catch(reject);
      });
      req.on('error', reject);
      if (payload) req.write(payload);
      req.end();
    });
  };
}

export type Call = ReturnType<typeof client>;

/** Extracts the humankey-session cookie pair from a Set-Cookie header. */
export function sessionCookieOf(result: CallResult): string | null {
  const raw = result.headers['set-cookie'];
  const list = Array.isArray(raw) ? raw : raw ? [raw] : [];
  for (const c of list) {
    const m = /^humankey-session=([^;]*)/.exec(c);
    if (m) return `humankey-session=${m[1]!}`;
  }
  return null;
}
