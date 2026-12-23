// npm run serve: configure from the environment and listen.

import { Ed25519ReceiptSigner } from '../core/receipt.js';
import { InMemoryStore } from '../core/store.js';
import { ConfigError, configFromEnv } from './config.js';
import { demoRoutes } from './demo.js';
import { createHumanKeyServer } from './server.js';

async function main(): Promise<void> {
  let config;
  try {
    config = configFromEnv(process.env);
  } catch (error) {
    if (error instanceof ConfigError || error instanceof Error) {
      console.error(`humankey: configuration error: ${error.message}`);
      console.error('humankey: see .env.example and docs/HTTP-API.md');
      process.exit(2);
    }
    throw error;
  }
  const signer = config.signingSeed ? Ed25519ReceiptSigner.fromSeed(config.issuer, config.signingSeed) : Ed25519ReceiptSigner.generate(config.issuer);
  if (!config.signingSeed) {
    console.warn('humankey: WARNING: HUMANKEY_EPHEMERAL_KEY=1: the receipt signing key is random and lives only in this process.');
    console.warn('humankey: WARNING: receipts issued now cannot be verified after a restart. Never run a real polity this way.');
  }
  if (config.verifierTokens.length === 0) console.warn('humankey: no HUMANKEY_VERIFIER_TOKENS: GET /v1/status is unreachable');
  if (config.operatorTokens.length === 0) console.warn('humankey: no HUMANKEY_OPERATOR_TOKENS: PUT /v1/requests and recovery review are unreachable');
  if (config.demo) console.warn('humankey: demo page and POST /v1/demo/ballot are enabled (HUMANKEY_DEMO=0 to disable)');

  const humankey = createHumanKeyServer({
    rp: { rpId: config.rpId, allowedOrigins: config.origins, rpName: config.rpName },
    signer,
    store: new InMemoryStore(),
    verifierTokens: config.verifierTokens,
    operatorTokens: config.operatorTokens,
    recoveryHoldSeconds: config.recoveryHoldSeconds,
    sessionTtlSeconds: config.sessionTtlSeconds,
    extraRoutes: config.demo ? demoRoutes() : [],
  });
  const { port, host } = await humankey.listen(config.port, config.host);
  console.log(`humankey: listening on http://${host}:${port} for RP ID ${config.rpId}, origins ${config.origins.join(' ')}`);
  console.log(`humankey: issuer ${config.issuer}, kid ${signer.kid}; descriptor at /.well-known/humankey/issuer.json`);
  console.warn('humankey: the store is in memory; nothing survives a restart');
  const shutdown = (): void => {
    console.log('humankey: shutting down');
    humankey.close().then(() => process.exit(0), () => process.exit(1));
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

main().catch((error: unknown) => {
  console.error(error);
  process.exit(1);
});
