import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import test from 'node:test';
import consent from '../electron/friends-persistent-own-device-content-consent.cjs';

const id = value => createHash('sha256').update(value).digest('hex');
const keyed = ['device-a', 'device-b'].map(name => ({ deviceId: id(name), pair: generateKeyPairSync('ed25519') }))
  .sort((left, right) => left.deviceId.localeCompare(right.deviceId));
const keys = keyed.map(value => value.pair);
const deviceIds = keyed.map(value => value.deviceId);
const deviceKeys = keys.map((pair, index) => ({ deviceId: deviceIds[index],
  deviceKey: pair.publicKey.export({ format: 'jwk' }).x }));
const terms = Object.freeze({ profileId: id('profile'), deviceIds, relayId: id('relay'), generationId: id('generation'),
  origin: 'https://relay.example', tlsFingerprint: id('certificate'), rosterHead: id('roster'),
  transportDigest: id('separate-host-approved-pair'), permissionRevisions: [4, 4], category: 'thumbnail',
  peerId: id('friend'), episodeId: id('episode'), nonce: randomBytes(32).toString('hex'), expiresAtMs: 2000 });
const digest = consent.persistentOwnDeviceContentConsentDigest(terms);
const votes = keys.map((pair, index) => ({ deviceId: deviceIds[index], signature: sign(null,
  consent.persistentOwnDeviceContentVoteFrame(digest, deviceIds[index]), pair.privateKey).toString('base64url') }));

function store() {
  const states = new Map();
  return { states, async transaction(work, fence) {
    if (fence && !fence()) return null;
    const tx = { async readInboxActivityHead() { return null; },
      async getState(space, key) { const data = states.get(`${space}.${key}`); return data ? Buffer.from(data) : null; },
      async putState(space, key, value) { states.set(`${space}.${key}`, Buffer.from(value)); } };
    const result = await work(tx);
    return fence && !fence() ? null : result;
  } };
}

test('requires both exact current roster signatures and does not inherit transport consent', async () => {
  const storage = store();
  const args = { storage, localDeviceId: deviceIds[0], terms, votes, deviceKeys, nowMs: 1000,
    requireCurrent: () => true };
  assert.equal(await storage.transaction(tx => consent.persistentOwnDeviceContentAuthorizedInTransaction(tx, args)), false);
  assert.equal(await consent.activatePersistentOwnDeviceContentConsent({ ...args, votes: [votes[0]] }), null);
  assert.equal(await consent.activatePersistentOwnDeviceContentConsent({ ...args,
    votes: [votes[0], { ...votes[1], signature: votes[0].signature }] }), null);
  assert.equal(storage.states.size, 0);
  assert.equal((await consent.activatePersistentOwnDeviceContentConsent(args))?.status, 'active');
  assert.equal(await storage.transaction(tx => consent.persistentOwnDeviceContentAuthorizedInTransaction(tx, args)), true);
  for (const change of [{ category: 'text-history' }, { peerId: id('other-friend') },
    { episodeId: id('other-episode') }, { relayId: id('other-relay') }, { generationId: id('other-generation') },
    { tlsFingerprint: id('other-cert') }, { rosterHead: id('new-roster') },
    { transportDigest: id('new-pair') }, { permissionRevisions: [5, 5] }]) {
    assert.equal(await storage.transaction(tx => consent.persistentOwnDeviceContentAuthorizedInTransaction(tx,
      { ...args, terms: { ...terms, ...change } })), false);
  }
  assert.equal(await storage.transaction(tx => consent.persistentOwnDeviceContentAuthorizedInTransaction(tx,
    { ...args, requireCurrent: () => false })), false);
  assert.equal(await storage.transaction(tx => consent.persistentOwnDeviceContentAuthorizedInTransaction(tx,
    { ...args, nowMs: terms.expiresAtMs })), false);
});

test('revocation survives restart and cannot be reversed by an old pair of votes', async () => {
  const storage = store();
  const args = { storage, localDeviceId: deviceIds[1], terms, votes, deviceKeys, nowMs: 1000,
    requireCurrent: () => true };
  assert.equal((await consent.activatePersistentOwnDeviceContentConsent(args))?.status, 'active');
  assert.equal((await consent.revokePersistentOwnDeviceContentConsent({ ...args, expectedDigest: digest }))?.status, 'revoked');
  assert.equal(await storage.transaction(tx => consent.persistentOwnDeviceContentAuthorizedInTransaction(tx, args)), false);
  assert.equal(await consent.activatePersistentOwnDeviceContentConsent(args), null);
  assert.equal(storage.states.size, 1);
});
