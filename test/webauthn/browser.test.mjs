// Real passkey path: headless Chromium (Playwright, resolved from the global
// install) with a CDP virtual authenticator drives the demo page against an
// in-process HumanKey server. Run with `npm run test:webauthn`. Skips with a
// reason when Playwright cannot be resolved, so `npm test` stays
// dependency-free and this file never fails for want of a browser.

import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { execSync } from 'node:child_process';
import { createHumanKeyServer } from '../../dist/src/http/server.js';
import { demoRoutes } from '../../dist/src/http/demo.js';
import { Ed25519ReceiptSigner, trustStoreFor, verifyControllerReceipt, checkReceiptStatus } from '../../dist/src/core/receipt.js';
import { InMemoryStore } from '../../dist/src/core/store.js';

const require = createRequire(import.meta.url);

function resolvePlaywright() {
  const attempts = [];
  const tryPath = (label, resolver) => {
    try {
      const resolved = resolver();
      return { module: require(resolved), from: resolved };
    } catch (error) {
      attempts.push(`${label}: ${error && error.message ? error.message.split('\n')[0] : error}`);
      return null;
    }
  };
  const direct = tryPath('require("playwright")', () => require.resolve('playwright'));
  if (direct) return direct;
  const roots = [];
  try { roots.push(execSync('npm root -g', { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim()); } catch { /* no npm */ }
  for (const r of (process.env.NODE_PATH || '').split(':')) if (r) roots.push(r);
  roots.push('/opt/node-tools/node_modules', '/usr/local/lib/node_modules', '/usr/lib/node_modules');
  for (const root of roots) {
    const found = tryPath(root, () => require.resolve('playwright', { paths: [root] }));
    if (found) return found;
  }
  return { module: null, reason: attempts.join('; ') };
}

const playwright = resolvePlaywright();
const skip = playwright.module ? false : `playwright is not installed globally (${playwright.reason})`;

const RP_ID = 'localhost';

async function startServer(algorithms) {
  const signer = Ed25519ReceiptSigner.generate('humankey-lab');
  const probe = createHumanKeyServer({ rp: { rpId: RP_ID, allowedOrigins: ['http://localhost:1'] }, signer, store: new InMemoryStore(), log: () => {} });
  const { port } = await probe.listen(0);
  await probe.close();
  const origin = `http://localhost:${port}`;
  const logs = [];
  const server = createHumanKeyServer({
    rp: { rpId: RP_ID, allowedOrigins: [origin], rpName: 'HumanKey demo' },
    signer,
    store: new InMemoryStore(),
    verifierTokens: [{ id: 'keychain', token: 'verifier-token-0123456789' }],
    ...(algorithms ? { algorithms } : {}),
    extraRoutes: demoRoutes(),
    log: (line) => logs.push(line),
  });
  await server.listen(port);
  return { server, signer, origin, logs };
}

/** Runs the whole demo flow once. `algorithms` restricts what the server offers (null = default: EdDSA then ES256). */
async function runFlow(t, algorithms, expectedAlgorithm) {
  const { chromium } = playwright.module;
  console.log(`playwright resolved from ${playwright.from}`);
  let browser;
  try {
    browser = await chromium.launch();
  } catch (error) {
    t.skip(`chromium.launch() failed: ${error.message.split('\n')[0]}`);
    return;
  }
  console.log(`chromium ${browser.version()}`);
  const lab = await startServer(algorithms);
  const pageErrors = [];
  try {
    const context = await browser.newContext();
    const page = await context.newPage();
    page.on('pageerror', (e) => pageErrors.push(String(e)));
    // The intentional replay below answers 409, which Chromium reports as a resource error; anything else is a failure.
    page.on('console', (m) => { if (m.type() === 'error' && !/status of 409/.test(m.text())) pageErrors.push(m.text()); });
    const cdp = await context.newCDPSession(page);
    await cdp.send('WebAuthn.enable');
    const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
      options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
    });
    console.log(`virtual authenticator ${authenticatorId} (ctap2, internal, resident keys, UV)`);

    await page.goto(lab.origin + '/');
    await page.waitForSelector('#session-state[data-state="anonymous"]');
    const csp = (await page.evaluate(() => fetch('/').then((r) => r.headers.get('content-security-policy'))));
    assert.match(csp, /script-src 'self'/);

    // Enrol.
    await page.click('#enroll');
    await page.waitForSelector('#session-state[data-state="authenticated"]', { timeout: 15000 });
    const enrolled = JSON.parse(await page.textContent('#session-result')).enrolled;
    assert.match(enrolled.accountId, /^acct_/);
    assert.equal(enrolled.credentialEpoch, 1);
    console.log(`enrolled account ${enrolled.accountId}, credential ${enrolled.credentialId}`);
    const credentials = await cdp.send('WebAuthn.getCredentials', { authenticatorId });
    assert.equal(credentials.credentials.length, 1);
    assert.equal(credentials.credentials[0].rpId, RP_ID);
    assert.equal(credentials.credentials[0].isResidentCredential, true);
    const stored = await lab.server.app.store.transaction((tx) => tx.getCredential(enrolled.credentialId));
    assert.ok(stored, 'credential stored');
    // Chromium's virtual authenticator honours the first offered algorithm it supports.
    assert.equal(stored.algorithm, expectedAlgorithm, `credential algorithm ${stored.algorithm}`);
    assert.equal(stored.publicKey.length, stored.algorithm === -8 ? 43 : 87, 'raw key length in base64url (32-byte Ed25519 or 65-byte P-256 point)');
    console.log(`stored algorithm ${stored.algorithm}, aaguid ${stored.aaguid}, signCount ${stored.signCount}`);

    // Approve the sample ballot.
    await page.click('#approve');
    await page.waitForSelector('#receipt-jws[data-ready="true"]', { timeout: 15000 });
    assert.equal(await page.textContent('#display-choice'), 'yes');
    assert.equal(await page.textContent('#display-motion'), 'meeting-day@2');
    const jws = (await page.textContent('#receipt-jws')).trim();
    const receipt = JSON.parse(await page.textContent('#receipt-payload'));
    assert.match(jws, /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);
    console.log(`receipt ${receipt.receiptId} for subject ${receipt.subject} in ${receipt.polity}, request ${receipt.request}`);

    // Verify in Node against the issuer key, plus the status check, as KeyChain would.
    const verified = verifyControllerReceipt(jws, { trust: trustStoreFor(lab.signer), now: Math.floor(Date.now() / 1000), expect: { aud: 'governchain-lab', polity: 'coop-a', request: receipt.request } });
    assert.equal(verified.subject, receipt.subject);
    assert.equal(verified.userVerified, true);
    const status = await lab.server.app.status.status('verifier:keychain', receipt.subject, 'coop-a');
    checkReceiptStatus(verified, status);
    assert.deepEqual(status, { epoch: 1, active: true });
    assert.ok(!jws.includes(enrolled.accountId) && !jws.includes(enrolled.credentialId));
    console.log('receipt verifies in node and the status check passes');

    // The page's own verify button goes through POST /v1/receipts/verify.
    await page.click('#verify');
    await page.waitForSelector('#verify-result[data-valid]', { timeout: 10000 });
    assert.equal(await page.getAttribute('#verify-result', 'data-valid'), 'true', await page.textContent('#verify-result'));
    console.log('POST /v1/receipts/verify: valid');

    // Replaying the finished ceremony with the same assertion fails.
    await page.click('#replay');
    await page.waitForSelector('#replay-result[data-status]', { timeout: 10000 });
    const replay = JSON.parse(await page.textContent('#replay-result'));
    assert.equal(replay.status, 409);
    assert.equal(replay.body.error, 'CEREMONY_CONSUMED');
    console.log(`replay of the finished ceremony: ${replay.status} ${replay.body.error}`);

    // The counter moved and a second approval works with a fresh ceremony.
    const afterOne = await lab.server.app.store.transaction((tx) => tx.getCredential(enrolled.credentialId));
    assert.ok(afterOne.signCount >= 1, `counter advanced (${afterOne.signCount})`);
    await page.click('#approve');
    await page.waitForFunction((prev) => document.querySelector('#receipt-payload').textContent !== prev, await page.textContent('#receipt-payload'), { timeout: 15000 });
    const second = JSON.parse(await page.textContent('#receipt-payload'));
    assert.notEqual(second.receiptId, receipt.receiptId);
    assert.equal(second.subject, receipt.subject);
    const afterTwo = await lab.server.app.store.transaction((tx) => tx.getCredential(enrolled.credentialId));
    assert.ok(afterTwo.signCount > afterOne.signCount, `counter advanced again (${afterOne.signCount} -> ${afterTwo.signCount})`);
    console.log(`second approval ${second.receiptId}; sign counter ${afterOne.signCount} -> ${afterTwo.signCount}`);

    // Log out and sign back in with the resident credential.
    await page.click('#logout');
    await page.waitForSelector('#session-state[data-state="anonymous"]');
    await page.click('#signin');
    await page.waitForSelector('#session-state[data-state="authenticated"]', { timeout: 15000 });
    const signedIn = JSON.parse(await page.textContent('#session-result')).signedIn;
    assert.equal(signedIn.accountId, enrolled.accountId);
    console.log('sign-in with the discoverable credential re-established the session');

    assert.deepEqual(pageErrors, [], 'no page errors');
    assert.ok(lab.logs.some((l) => l.startsWith('POST /v1/approval/finish 200')));
    assert.ok(lab.logs.some((l) => l.startsWith('POST /v1/approval/finish 409')));
    await context.close();
  } finally {
    await browser.close();
    await lab.server.close();
  }
}

test('browser: EdDSA passkey (default offer) enrols, approves the sample ballot, verifies, and cannot replay', { skip }, (t) => runFlow(t, null, -8));

test('browser: ES256 passkey (what platform authenticators produce) runs the same flow', { skip }, (t) => runFlow(t, [-7], -7));
