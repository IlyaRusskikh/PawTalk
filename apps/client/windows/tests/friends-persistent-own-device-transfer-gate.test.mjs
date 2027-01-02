import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import test from 'node:test';
import consent from '../electron/friends-persistent-own-device-content-consent.cjs';
import transfer from '../electron/friends-persistent-own-device-transfer-gate.cjs';

const id = value => createHash('sha256').update(value).digest('hex');
const keyed = ['a', 'b'].map(label => ({ deviceId: id(label), pair: generateKeyPairSync('ed25519') }))
  .sort((a, b) => a.deviceId.localeCompare(b.deviceId));
const terms = { profileId: id('profile'), deviceIds: keyed.map(value => value.deviceId), relayId: id('relay'),
  generationId: id('generation'), origin: 'https://relay.example', tlsFingerprint: id('pin'),
  rosterHead: id('roster'), transportDigest: id('operator-pair'), permissionRevisions: [1, 1],
  category: 'text-history', peerId: id('peer'), episodeId: id('episode'), nonce: id('nonce'), expiresAtMs: 2000 };
const digest = consent.persistentOwnDeviceContentConsentDigest(terms);
const votes = keyed.map(value => ({ deviceId: value.deviceId, signature: sign(null,
  consent.persistentOwnDeviceContentVoteFrame(digest, value.deviceId), value.pair.privateKey).toString('base64url') }));
const deviceKeys = keyed.map(value => ({ deviceId: value.deviceId,
  deviceKey: value.pair.publicKey.export({ format: 'jwk' }).x }));

test('persistent transfer approval opens only under both current content votes and exact scope', async () => {
  const states = new Map();
  const storage = { async transaction(work, fence) {
    const tx = { async readInboxActivityHead() {}, async getState(space, key) { const data = states.get(`${space}.${key}`);
      return data ? Buffer.from(data) : null; }, async putState(space, key, bytes) {
      states.set(`${space}.${key}`, Buffer.from(bytes)); } };
    return fence && !fence() ? null : work(tx);
  } };
  const scope = { storage, localDeviceId: terms.deviceIds[0], terms, nowMs: 1000, requireCurrent: () => true };
  assert.equal(await storage.transaction(tx => transfer.readPersistentOwnTransferApprovalFromTransaction(tx, scope)), null);
  await consent.activatePersistentOwnDeviceContentConsent({ ...scope, votes, deviceKeys });
  const approved = await storage.transaction(tx => transfer.readPersistentOwnTransferApprovalFromTransaction(tx, scope));
  assert.equal(approved.consentDigest, digest);
  assert.equal(approved.peerDeviceId, terms.deviceIds[1]);
  assert.equal(await storage.transaction(tx => transfer.readPersistentOwnTransferApprovalFromTransaction(tx,
    { ...scope, terms: { ...terms, episodeId: id('other-episode') } })), null);
  assert.equal(await storage.transaction(tx => transfer.readPersistentOwnTransferApprovalFromTransaction(tx,
    { ...scope, requireCurrent: () => false })), null);
  await consent.revokePersistentOwnDeviceContentConsent({ ...scope, expectedDigest: digest });
  assert.equal(await storage.transaction(tx => transfer.readPersistentOwnTransferApprovalFromTransaction(tx, scope)), null);
});
