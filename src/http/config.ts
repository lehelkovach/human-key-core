// Server configuration from the environment. Fixture values (seeds, tokens)
// never have defaults; the process refuses to start without a signing key
// unless told, loudly, to use an ephemeral one.

import { rpIdMatchesOrigin } from '../authenticators/webauthn-bytes.js';
import { parseTokenList, type TokenEntry } from './tokens.js';

export interface ServerConfig {
  rpId: string;
  rpName: string;
  origins: string[];
  issuer: string;
  /** 32-byte Ed25519 seed, or null to generate an ephemeral key (dev only). */
  signingSeed: Uint8Array | null;
  port: number;
  host: string;
  verifierTokens: TokenEntry[];
  operatorTokens: TokenEntry[];
  recoveryHoldSeconds: number;
  sessionTtlSeconds: number;
  /** Serve the browser demo page and its dev-only ballot route. */
  demo: boolean;
}

export type Env = Record<string, string | undefined>;

export const ENV_VARS = [
  'HUMANKEY_RP_ID',
  'HUMANKEY_RP_NAME',
  'HUMANKEY_ORIGINS',
  'HUMANKEY_ISSUER',
  'HUMANKEY_SIGNING_SEED_HEX',
  'HUMANKEY_EPHEMERAL_KEY',
  'HUMANKEY_PORT',
  'HUMANKEY_HOST',
  'HUMANKEY_VERIFIER_TOKENS',
  'HUMANKEY_OPERATOR_TOKENS',
  'HUMANKEY_RECOVERY_HOLD_SECONDS',
  'HUMANKEY_SESSION_TTL_SECONDS',
  'HUMANKEY_DEMO',
] as const;

export class ConfigError extends Error {}

export function configFromEnv(env: Env): ServerConfig {
  const rpId = required(env, 'HUMANKEY_RP_ID');
  if (!/^[a-z0-9.-]+$/i.test(rpId)) throw new ConfigError('HUMANKEY_RP_ID must be a host name');
  const origins = required(env, 'HUMANKEY_ORIGINS')
    .split(',')
    .map((o) => o.trim())
    .filter((o) => o !== '');
  if (origins.length === 0) throw new ConfigError('HUMANKEY_ORIGINS must list at least one origin');
  for (const origin of origins) {
    let parsed: URL;
    try {
      parsed = new URL(origin);
    } catch {
      throw new ConfigError(`HUMANKEY_ORIGINS: "${origin}" is not a URL`);
    }
    if (parsed.origin !== origin) throw new ConfigError(`HUMANKEY_ORIGINS: "${origin}" must be exactly scheme://host[:port]`);
    if (parsed.protocol !== 'https:' && parsed.hostname !== 'localhost') throw new ConfigError(`HUMANKEY_ORIGINS: "${origin}" must use https (http is allowed for localhost only)`);
    if (!rpIdMatchesOrigin(rpId, origin)) throw new ConfigError(`HUMANKEY_ORIGINS: "${origin}" is not within RP ID "${rpId}"`);
  }
  const issuer = required(env, 'HUMANKEY_ISSUER');
  if (!/^[\x21-\x7e]{1,128}$/.test(issuer)) throw new ConfigError('HUMANKEY_ISSUER must be 1-128 printable ASCII characters');

  const seedHex = env['HUMANKEY_SIGNING_SEED_HEX'];
  let signingSeed: Uint8Array | null = null;
  if (seedHex !== undefined && seedHex !== '') {
    if (!/^[0-9a-fA-F]{64}$/.test(seedHex)) throw new ConfigError('HUMANKEY_SIGNING_SEED_HEX must be 64 hex characters (32 bytes)');
    signingSeed = Uint8Array.from({ length: 32 }, (_, i) => parseInt(seedHex.slice(i * 2, i * 2 + 2), 16));
  } else if (env['HUMANKEY_EPHEMERAL_KEY'] !== '1') {
    throw new ConfigError('HUMANKEY_SIGNING_SEED_HEX is not set. Set it (development only; production keys come from a key store), or set HUMANKEY_EPHEMERAL_KEY=1 to run with a throwaway key whose receipts nobody can verify after a restart.');
  }

  return {
    rpId,
    rpName: env['HUMANKEY_RP_NAME']?.trim() || 'HumanKey',
    origins,
    issuer,
    signingSeed,
    port: integer(env, 'HUMANKEY_PORT', 8787, 0, 65535),
    host: env['HUMANKEY_HOST']?.trim() || '127.0.0.1',
    verifierTokens: parseTokenList(env['HUMANKEY_VERIFIER_TOKENS'], 'HUMANKEY_VERIFIER_TOKENS'),
    operatorTokens: parseTokenList(env['HUMANKEY_OPERATOR_TOKENS'], 'HUMANKEY_OPERATOR_TOKENS'),
    recoveryHoldSeconds: integer(env, 'HUMANKEY_RECOVERY_HOLD_SECONDS', 86400, 0, 365 * 86400),
    sessionTtlSeconds: integer(env, 'HUMANKEY_SESSION_TTL_SECONDS', 43200, 60, 30 * 86400),
    demo: (env['HUMANKEY_DEMO'] ?? '1') === '1',
  };
}

function required(env: Env, name: string): string {
  const value = env[name]?.trim();
  if (!value) throw new ConfigError(`${name} is required`);
  return value;
}

function integer(env: Env, name: string, fallback: number, min: number, max: number): number {
  const raw = env[name]?.trim();
  if (!raw) return fallback;
  if (!/^\d+$/.test(raw)) throw new ConfigError(`${name} must be an integer`);
  const n = Number(raw);
  if (n < min || n > max) throw new ConfigError(`${name} must be between ${min} and ${max}`);
  return n;
}
