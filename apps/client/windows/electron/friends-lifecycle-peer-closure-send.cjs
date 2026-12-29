'use strict';

const { createHash } = require('node:crypto');
const { createDMSignalBinding } = require('./dm-signal-binding.cjs');
const { readFriendsSignalIdentity } = require('./friends-signal-local-setup.cjs');
const { readPinnedSignalKey } = require('./friends-native-direct-inbox.cjs');
const { readSignedLifecycleClosuresFromTransaction, entryDigest } = require('./friends-lifecycle-journal.cjs');
const { verifyLocalLifecycleClosureFromTransaction } = require('./friends-lifecycle-local-closure-proof.cjs');
const { listPendingPeerClosuresFromTransaction, preparePeerClosureFromTransaction,
  markPeerClosureSubmittedFromTransaction } = require('./friends-lifecycle-peer-closure-outbox.cjs');

const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const unavailable = Object.freeze({ status: 'pending' });

function createLifecyclePeerClosureSender({ api, consent, lifecycleControl, clock = Date.now }) {
  if (!api || typeof consent?.openClosureControlMailbox !== 'function' ||
      typeof lifecycleControl?.readLocalRosterProof !== 'function') throw new TypeError('Trusted peer closure sender required');
  const active = new Set();
  async function send({ storage, profileId, signal, requireCurrent }) {
    if (!storage?.transaction || !hex(profileId) || typeof requireCurrent !== 'function') return unavailable;
    const live = () => !signal?.aborted && requireCurrent() === true;
    if (!live() || active.has(profileId)) return unavailable;
    active.add(profileId);
    let submitted = 0;
    try {
      const candidates = await storage.transaction(tx => listPendingPeerClosuresFromTransaction(tx,
        { profileId, nowMs: clock() }));
      if (!candidates || !live()) return unavailable;
      for (const candidate of candidates) {
        if (!live()) break;
        const { peerId, peerDeviceId, deviceId, consentDigest, route, ticket } = candidate;
        let currentRosterProof;
        try { currentRosterProof = await lifecycleControl.readLocalRosterProof({
          profileId, deviceId, nowMs: clock(), requireCurrent: live }); }
        catch { continue; }
        if (!currentRosterProof || !live()) continue;
        let expected = candidate;
        const verifyStored = async tx => {
          if (!live()) return false;
          const rows = await listPendingPeerClosuresFromTransaction(tx, { profileId, nowMs: clock() });
          const row = rows?.find(item => item.ticket === ticket && item.consentDigest === consentDigest &&
            item.peerId === peerId && item.peerDeviceId === peerDeviceId && item.deviceId === deviceId);
          if (!row || row.localRosterHead !== expected.localRosterHead || row.entryDigest !== expected.entryDigest ||
              row.ciphertext !== expected.ciphertext || row.packetExpiresAtMs !== expected.packetExpiresAtMs) return false;
          const entries = await readSignedLifecycleClosuresFromTransaction(tx, { profileId, deviceId, peerId });
          const entry = entries?.at(-1);
          return Boolean(entry && entryDigest(entry) === row.entryDigest &&
            await verifyLocalLifecycleClosureFromTransaction(tx, { storage, profileId, peerId, deviceId,
              episodeId: row.episodeId, evidence: { kind: 'closure', entry }, currentRosterProof,
              nowMs: clock(), requireCurrent: live }));
        };
        let lease;
        try {
          lease = await consent.openClosureControlMailbox({ storage, profileId, deviceId, route,
            signal, requireCurrent: live, verifyStored });
          if (!lease || lease.rosterHead !== candidate.localRosterHead || !lease.requireCurrent()) continue;
          const publicKey = readPinnedSignalKey(api, candidate.peerSignalPin);
          if (!publicKey) continue;
          const prepared = await lease.withCurrent(current => storage.transaction(async tx => {
            if (!current() || !live()) return null;
            return preparePeerClosureFromTransaction(tx, { storage, profileId, peerId, deviceId,
              peerDeviceId, consentDigest, currentRosterProof, nowMs: clock(), requireCurrent: current,
              encrypt: async (held, row, plaintext) => {
                const local = await readFriendsSignalIdentity(api, held, { profileId, deviceId });
                if (!local || !current()) return null;
                const address = { senderProfileId: profileId, senderDeviceId: deviceId,
                  recipientProfileId: peerId, recipientDeviceId: peerDeviceId, envelopeId: row.ticket };
                return createDMSignalBinding({ api,
                  local: { profileId, deviceId, registrationId: local.registrationId },
                  peer: { profileId: peerId, deviceId: peerDeviceId, publicKey } })(held)
                  .encryptMessage(address, plaintext, { requireWhisper: true });
              } });
          }));
          if (!prepared || prepared.packetExpiresAtMs <= clock() || !lease.requireCurrent()) continue;
          expected = prepared;
          const ciphertext = Buffer.from(prepared.ciphertext, 'base64');
          try {
            await lease.mailbox.submitClosureControl({ recipientId: peerId, recipientDeviceId: peerDeviceId,
              consentDigest, ticket, expiresAtMs: prepared.packetExpiresAtMs, ciphertext },
            { signal, withSend: lease.withStored });
          } finally { ciphertext.fill(0); }
          const digest = createHash('sha256').update(Buffer.from(prepared.ciphertext, 'base64')).digest('hex');
          const saved = await lease.withCurrent(current => storage.transaction(async tx =>
            current() && live() && await verifyStored(tx) && await markPeerClosureSubmittedFromTransaction(tx,
              { profileId, ticket, ciphertextDigest: digest })));
          if (saved) submitted++;
        } catch { /* Exact prepared ciphertext remains available for retry. */ }
        finally { lease?.release(); }
      }
      return { status: submitted === candidates.length ? 'submitted' : 'pending', submitted };
    } finally { active.delete(profileId); }
  }
  return Object.freeze({ send });
}

module.exports = { createLifecyclePeerClosureSender };
