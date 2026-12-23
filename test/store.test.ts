import test from 'node:test';
import assert from 'node:assert/strict';
import { InMemoryStore, StoreError, type AccountRecord } from '../src/core/store.js';

function account(id: string): AccountRecord {
  return { accountId: id, status: 'active', credentialEpoch: 1, createdAt: 1800000000, userHandle: 'uh-' + id };
}

test('enforces unique bindings on (account, polity) and (polity, subject)', async () => {
  const store = new InMemoryStore();
  await store.transaction((tx) => {
    tx.insertAccount(account('a1'));
    tx.insertAccount(account('a2'));
    tx.insertBinding({ accountId: 'a1', polity: 'coop-a', subject: 's1', createdAt: 1 });
    assert.throws(() => tx.insertBinding({ accountId: 'a1', polity: 'coop-a', subject: 's9', createdAt: 1 }), (e: unknown) => e instanceof StoreError && e.code === 'DUPLICATE_KEY');
    assert.throws(() => tx.insertBinding({ accountId: 'a2', polity: 'coop-a', subject: 's1', createdAt: 1 }), (e: unknown) => e instanceof StoreError && e.code === 'DUPLICATE_KEY');
    tx.insertBinding({ accountId: 'a2', polity: 'coop-b', subject: 's1', createdAt: 1 }); // same subject, other polity is fine
    assert.equal(tx.getBindingBySubject('coop-a', 's1')?.accountId, 'a1');
    assert.equal(tx.getBindingBySubject('coop-b', 's1')?.accountId, 'a2');
    assert.equal(tx.getBinding('a1', 'coop-b'), undefined);
  });
});

test('never recycles account ids', async () => {
  const store = new InMemoryStore();
  await store.transaction((tx) => {
    tx.insertAccount(account('a1'));
    tx.updateAccount('a1', { status: 'closed' });
  });
  await assert.rejects(
    store.transaction((tx) => tx.insertAccount(account('a1'))),
    (e: unknown) => e instanceof StoreError && e.code === 'ACCOUNT_ID_REUSED',
  );
});

test('a throwing transaction rolls back every write', async () => {
  const store = new InMemoryStore();
  await store.transaction((tx) => tx.insertAccount(account('a1')));
  await assert.rejects(
    store.transaction((tx) => {
      tx.insertAccount(account('a2'));
      tx.updateAccount('a1', { credentialEpoch: 2 });
      tx.insertOutboxEvent({ eventId: 'e1', accountId: 'a1', epoch: 2, eventKind: 'credential.revoked', payload: {}, deliveryState: 'pending', createdAt: 1, deliveredAt: null });
      throw new Error('boom');
    }),
    /boom/,
  );
  await store.transaction((tx) => {
    assert.equal(tx.getAccount('a2'), undefined);
    assert.equal(tx.getAccount('a1')?.credentialEpoch, 1);
    assert.equal(tx.listOutbox().length, 0);
  });
});

test('concurrent transactions are serialized (read-modify-write is safe)', async () => {
  const store = new InMemoryStore();
  await store.transaction((tx) => tx.insertAccount(account('a1')));
  await Promise.all(
    Array.from({ length: 25 }, () =>
      store.transaction(async (tx) => {
        const current = tx.getAccount('a1')!;
        await new Promise((resolve) => setTimeout(resolve, 1));
        tx.updateAccount('a1', { credentialEpoch: current.credentialEpoch + 1 });
      }),
    ),
  );
  await store.transaction((tx) => assert.equal(tx.getAccount('a1')?.credentialEpoch, 26));
});

test('returned records are copies; mutating them does not change the store', async () => {
  const store = new InMemoryStore();
  await store.transaction((tx) => tx.insertAccount(account('a1')));
  await store.transaction((tx) => {
    const a = tx.getAccount('a1')!;
    a.credentialEpoch = 99;
  });
  await store.transaction((tx) => assert.equal(tx.getAccount('a1')?.credentialEpoch, 1));
});

test('a transaction handle cannot be used after it commits', async () => {
  const store = new InMemoryStore();
  let leaked: Parameters<Parameters<typeof store.transaction>[0]>[0] | undefined;
  await store.transaction((tx) => {
    leaked = tx;
  });
  assert.throws(() => leaked!.insertAccount(account('a1')), /no longer open/);
});

test('outbox delivery is idempotent and ordered', async () => {
  const store = new InMemoryStore();
  await store.transaction((tx) => {
    tx.insertAccount(account('a1'));
    tx.insertOutboxEvent({ eventId: 'e1', accountId: 'a1', epoch: 1, eventKind: 'recovery.opened', payload: { caseId: 'c1' }, deliveryState: 'pending', createdAt: 1, deliveredAt: null });
    tx.insertOutboxEvent({ eventId: 'e2', accountId: 'a1', epoch: 1, eventKind: 'recovery.alert', payload: {}, deliveryState: 'pending', createdAt: 2, deliveredAt: null });
    assert.throws(() => tx.insertOutboxEvent({ eventId: 'e1', accountId: 'a1', epoch: 1, eventKind: 'recovery.alert', payload: {}, deliveryState: 'pending', createdAt: 3, deliveredAt: null }), StoreError);
    assert.equal(tx.markDelivered('e1', 10), true);
    assert.equal(tx.markDelivered('e1', 11), false);
    assert.deepEqual(tx.listOutbox().map((e) => e.eventId), ['e1', 'e2']);
    assert.deepEqual(tx.listOutbox({ deliveryState: 'pending' }).map((e) => e.eventId), ['e2']);
    assert.equal(tx.getOutboxEvent('e1')?.deliveredAt, 10);
  });
});

test('credentials and ceremonies require an existing account and unique ids', async () => {
  const store = new InMemoryStore();
  await store.transaction((tx) => {
    assert.throws(
      () => tx.insertCredential({ credentialId: 'c1', accountId: 'nope', publicKey: 'pk', algorithm: -8, aaguid: null, signCount: 0, backupEligible: false, backupState: false, status: 'active', epoch: 1, createdAt: 1, revokedAt: null }),
      (e: unknown) => e instanceof StoreError && e.code === 'NOT_FOUND',
    );
    tx.insertAccount(account('a1'));
    const cred = { credentialId: 'c1', accountId: 'a1', publicKey: 'pk', algorithm: -8, aaguid: null, signCount: 0, backupEligible: false, backupState: false, status: 'active' as const, epoch: 1, createdAt: 1, revokedAt: null };
    tx.insertCredential(cred);
    assert.throws(() => tx.insertCredential({ ...cred, accountId: 'a1' }), (e: unknown) => e instanceof StoreError && e.code === 'DUPLICATE_KEY');
    assert.equal(tx.listCredentials('a1').length, 1);
    const ceremony = { ceremonyId: 'cer1', kind: 'approval' as const, accountId: 'a1', request: 'req-1', purpose: 'p', session: 's', challenge: 'ch', actionDigest: 'd', subject: 'sub', polity: 'coop-a', epoch: 1, userHandle: null, expiresAt: 100, consumedAt: null, status: 'pending' as const, createdAt: 1 };
    tx.insertCeremony(ceremony);
    assert.throws(() => tx.insertCeremony(ceremony), StoreError);
    assert.equal(tx.listCeremonies({ accountId: 'a1', status: 'pending' }).length, 1);
    tx.updateCeremony('cer1', { status: 'closed', consumedAt: 5 });
    assert.equal(tx.listCeremonies({ accountId: 'a1', status: 'pending' }).length, 0);
  });
});
