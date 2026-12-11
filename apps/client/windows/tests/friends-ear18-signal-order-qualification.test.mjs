import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import test from 'node:test';
import signal from '../electron/dm-signal-binding.cjs';
import storageModule from '../electron/dm-transactional-state.cjs';
import { buildVerifiedOrdinaryPreKeyBundle } from '../electron/friends-signal-prekey-bundle.cjs';
import { prepareFriendsSignalPreKey } from '../electron/friends-signal-prekey-pool.cjs';

const signalPath = process.env.PAWTALK_TEST_LIBSIGNAL_PACKAGE;
const nativePath = process.env.PAWTALK_TEST_DM_STORAGE_NATIVE;
const { createDMSignalBinding, provisionDMSignalIdentity } = signal;
const { DMTransactionalState } = storageModule;
const id = digit => digit.repeat(64);

test('EAR-18: second unconfirmed PreKey arrives before first on libsignal 0.108.7',
  { skip: !signalPath }, async t => {
    const api = createRequire(import.meta.url)(resolve(signalPath));
    const addon = nativePath ? createRequire(import.meta.url)(resolve(nativePath)) : null;
    const directory = addon ? await mkdtemp(join(tmpdir(), 'pawtalk-ear18-order-')) : null;
    const stores = [];
    const databaseKeys = [];
    t.after(async () => {
      for (const store of stores) await store.close();
      for (const key of databaseKeys) key.fill(0);
      if (directory) await rm(directory, { recursive: true, force: true, maxRetries: 3 });
    });
    const now = Date.now();
    const route = { origin: 'https://relay.pawtalk.net', relayId: id('a'), generationId: id('b'), tlsFingerprint: id('c') };
    async function device(profile, marker, registrationId) {
      const identity = { profileId: id(profile), deviceId: id(marker), registrationId };
      const key = api.PrivateKey.generate();
      const databaseKey = addon ? randomBytes(32) : null;
      const database = directory ? join(directory, profile + '.db') : null;
      let committed = new Map(), pending;
      const memory = {
        begin() { pending = new Map(committed); },
        get(name) { return pending.has(name) ? Buffer.from(pending.get(name)) : null; },
        put(name, value, insertOnly) {
          if (insertOnly) assert.equal(pending.has(name), false);
          pending.set(name, Buffer.from(value));
        },
        remove(name) { pending.delete(name); },
        commit() { committed = pending; },
        rollback() { pending = undefined; },
        close() {},
      };
      const store = new DMTransactionalState(addon ? addon.open(database, databaseKey, 'initialize') : memory,
        identity.profileId);
      stores.push(store);
      if (databaseKey) databaseKeys.push(databaseKey);
      await store.transaction(tx => provisionDMSignalIdentity(tx, identity, key));
      return { identity, key, store, database, databaseKey };
    }
    const sender = await device('1', '2', 40);
    const recipient = await device('3', '4', 41);
    const prekey = await prepareFriendsSignalPreKey({ api, storage: recipient.store, ...recipient.identity, route,
      authorityId: id('d'), rosterHead: id('e'), nowMs: now, expiresAtMs: now + 30_000,
      requireCurrent: () => true, slot: 0 });
    const bundle = buildVerifiedOrdinaryPreKeyBundle(api, prekey.fields, recipient.key.getPublicKey()).bundle;
    const bind = (local, peer) => createDMSignalBinding({ api, local: local.identity,
      peer: { ...peer.identity, publicKey: peer.key.getPublicKey() } });
    const address = envelopeId => ({ senderProfileId: sender.identity.profileId, senderDeviceId: sender.identity.deviceId,
      recipientProfileId: recipient.identity.profileId, recipientDeviceId: recipient.identity.deviceId, envelopeId });
    const first = await sender.store.transaction(async tx => {
      const session = bind(sender, recipient)(tx);
      await session.prepareSession(bundle);
      return session.encryptMessage(address(id('5')), Buffer.from('request'));
    });
    const second = await sender.store.transaction(tx => bind(sender, recipient)(tx)
      .encryptMessage(address(id('6')), Buffer.from('withdraw')));
    assert.deepEqual([first[0], second[0]], [api.CiphertextMessageType.PreKey, api.CiphertextMessageType.PreKey]);
    const open = (wire, envelopeId) => recipient.store.transaction(tx => bind(recipient, sender)(tx)
      .decryptMessage(address(envelopeId), wire));
    assert.equal((await open(second, id('6'))).toString(), 'withdraw');
    const name = recipient.identity.profileId + '.' + recipient.identity.deviceId;
    async function checkSpent() {
      await recipient.store.transaction(async tx => {
        for (const [namespace, prekeyId] of [['prekey-ec', bundle.preKeyId()],
          ['prekey-pq', bundle.kyberPreKeyId()]]) {
          const key = name + ':' + prekeyId;
          assert.equal(await tx.getState(namespace, key), null);
          const spent = await tx.getState(namespace + '-spent', key);
          assert.deepEqual(spent, Buffer.of(1));
        }
      });
    }
    await checkSpent();
    if (addon) {
      await recipient.store.close();
      recipient.store = new DMTransactionalState(addon.open(recipient.database, recipient.databaseKey, 'open'),
        recipient.identity.profileId);
      stores.push(recipient.store);
      await checkSpent();
    }
    assert.equal((await open(first, id('5'))).toString(), 'request');
    await checkSpent();
    await assert.rejects(open(first, id('5')));
    await assert.rejects(open(second, id('6')));
  });
