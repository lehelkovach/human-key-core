// Minimal ambient declarations for the Node.js APIs this package uses.
//
// The package has a single development dependency (typescript), so the
// community `@types/node` package is not available. These declarations cover
// exactly the surface used by src/, test/ and demo/. If the dependency policy
// changes, delete this file and add `@types/node` instead.

interface ImportMeta {
  readonly url: string;
  readonly dirname: string;
  readonly filename: string;
}

declare class TextEncoder {
  encode(input?: string): Uint8Array;
}

declare class TextDecoder {
  constructor(label?: string, options?: { fatal?: boolean; ignoreBOM?: boolean });
  decode(input?: Uint8Array): string;
}

declare function structuredClone<T>(value: T): T;

declare const console: {
  log(...data: unknown[]): void;
  warn(...data: unknown[]): void;
  error(...data: unknown[]): void;
};

declare const process: {
  exitCode: number | undefined;
  argv: string[];
  env: Record<string, string | undefined>;
  on(event: 'SIGINT' | 'SIGTERM', listener: () => void): void;
  exit(code?: number): never;
};

declare module 'node:crypto' {
  export interface JsonWebKey {
    kty?: string;
    crv?: string;
    x?: string;
    y?: string;
    d?: string;
  }
  export interface KeyObject {
    readonly type: 'private' | 'public' | 'secret';
    export(options: { format: 'jwk' }): JsonWebKey;
    export(options: { format: 'der'; type: 'pkcs8' | 'spki' }): Uint8Array;
  }
  export interface Hash {
    update(data: Uint8Array | string): Hash;
    digest(): Uint8Array;
  }
  export interface Hmac {
    update(data: Uint8Array | string): Hmac;
    digest(): Uint8Array;
  }
  /** Key plus signature-encoding options for ECDSA. */
  export interface SignKeyInput {
    key: KeyObject;
    dsaEncoding?: 'der' | 'ieee-p1363';
  }
  export interface ECDH {
    setPrivateKey(key: Uint8Array): void;
    getPublicKey(): Uint8Array;
  }
  export function createECDH(curve: 'prime256v1'): ECDH;
  export function createHash(algorithm: 'sha256'): Hash;
  export function createHmac(algorithm: 'sha256', key: Uint8Array): Hmac;
  export function randomBytes(size: number): Uint8Array;
  export function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean;
  export function generateKeyPairSync(type: 'ed25519'): { publicKey: KeyObject; privateKey: KeyObject };
  export function generateKeyPairSync(type: 'ec', options: { namedCurve: 'P-256' }): { publicKey: KeyObject; privateKey: KeyObject };
  export function createPrivateKey(key: { key: Uint8Array; format: 'der'; type: 'pkcs8' } | { key: JsonWebKey; format: 'jwk' }): KeyObject;
  export function createPublicKey(key: { key: Uint8Array; format: 'der'; type: 'spki' } | { key: JsonWebKey; format: 'jwk' } | KeyObject): KeyObject;
  export function sign(algorithm: 'sha256' | null, data: Uint8Array, key: KeyObject | SignKeyInput): Uint8Array;
  export function verify(algorithm: 'sha256' | null, data: Uint8Array, key: KeyObject | SignKeyInput, signature: Uint8Array): boolean;
}

declare module 'node:fs' {
  export function readFileSync(path: string, encoding: 'utf8'): string;
  export function existsSync(path: string): boolean;
}

declare module 'node:path' {
  export function join(...parts: string[]): string;
  export function resolve(...parts: string[]): string;
}

declare module 'node:test' {
  export interface TestContext {
    readonly name: string;
  }
  export type TestFn = (t: TestContext) => void | Promise<void>;
  export function test(name: string, fn: TestFn): Promise<void>;
  export function describe(name: string, fn: () => void): void;
  export function it(name: string, fn: TestFn): void;
  export default test;
}

declare module 'node:assert/strict' {
  interface Assert {
    (value: unknown, message?: string): asserts value;
    ok(value: unknown, message?: string): asserts value;
    equal<T>(actual: unknown, expected: T, message?: string): asserts actual is T;
    notEqual(actual: unknown, expected: unknown, message?: string): void;
    deepEqual<T>(actual: unknown, expected: T, message?: string): asserts actual is T;
    notDeepEqual(actual: unknown, expected: unknown, message?: string): void;
    match(value: string, regex: RegExp, message?: string): void;
    doesNotMatch(value: string, regex: RegExp, message?: string): void;
    fail(message?: string): never;
    throws(fn: () => unknown, expected?: RegExp | ((error: unknown) => boolean) | object, message?: string): void;
    rejects(
      promise: Promise<unknown> | (() => Promise<unknown>),
      expected?: RegExp | ((error: unknown) => boolean) | object,
      message?: string,
    ): Promise<void>;
  }
  const assert: Assert;
  export default assert;
}

declare function setTimeout(callback: (...args: never[]) => void, delayMs?: number): unknown;

declare class URLSearchParams {
  get(name: string): string | null;
  has(name: string): boolean;
  keys(): IterableIterator<string>;
}

declare class URL {
  constructor(input: string, base?: string);
  readonly hostname: string;
  readonly origin: string;
  readonly protocol: string;
  readonly pathname: string;
  readonly search: string;
  readonly searchParams: URLSearchParams;
}

declare function clearTimeout(handle: unknown): void;

declare module 'node:http' {
  export interface IncomingHttpHeaders {
    [name: string]: string | string[] | undefined;
  }
  export class IncomingMessage {
    readonly method?: string;
    readonly url?: string;
    readonly headers: IncomingHttpHeaders;
    readonly statusCode?: number;
    readonly socket: { remoteAddress?: string };
    [Symbol.asyncIterator](): AsyncIterableIterator<Uint8Array>;
    on(event: 'error', listener: (error: Error) => void): this;
    destroy(error?: Error): void;
  }
  export class ServerResponse {
    statusCode: number;
    readonly headersSent: boolean;
    setHeader(name: string, value: string | string[]): void;
    end(data?: Uint8Array | string): void;
  }
  export interface AddressInfo {
    address: string;
    port: number;
    family: string;
  }
  export class Server {
    listen(port: number, host: string, callback?: () => void): this;
    close(callback?: (error?: Error) => void): this;
    closeAllConnections(): void;
    address(): AddressInfo | string | null;
    on(event: 'error', listener: (error: Error) => void): this;
  }
  export function createServer(handler: (req: IncomingMessage, res: ServerResponse) => void): Server;
  export interface RequestOptions {
    hostname: string;
    port: number;
    path: string;
    method: string;
    headers?: Record<string, string>;
  }
  export class ClientRequest {
    write(chunk: Uint8Array | string): boolean;
    end(): void;
    on(event: 'error', listener: (error: Error) => void): this;
  }
  export function request(options: RequestOptions, callback: (res: IncomingMessage) => void): ClientRequest;
}
