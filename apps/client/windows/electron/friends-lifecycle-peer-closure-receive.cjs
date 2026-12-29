'use strict';

const { createHash } = require('node:crypto');
const { createDMSignalBinding } = require('./dm-signal-binding.cjs');
const { readFriendsSignalIdentity } = require('./friends-signal-local-setup.cjs');
const { readPinnedSignalKey } = require('./friends-native-direct-inbox.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { acceptedFriendsEpisode } = require('./friends-accepted-episode.cjs');
const { consentBindsAcceptedEpisode } = require('./friends-lifecycle-peer-closure-outbox.cjs');
const { listFriendsDirectRoutesFromTransaction, readFriendsDirectRouteFromTransaction } =
  require('./friends-consent-revocations.cjs');
const { readLifecycleAuthorsFromTransaction, recordSignedLifecycleClosureFromTransaction } =
  require('./friends-lifecycle-freshness.cjs');

const receiptSpace = 'friends-peer-closure-rcpt-v1';
const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const key = (profileId, senderId, senderDeviceId, ticket) => [profileId, senderId, senderDeviceId, ticket].join('.');
const sameRoute = (left, right) => left?.relayId === right?.relayId && left?.generationId === right?.generationId &&
  left?.origin === right?.origin && left?.tlsFingerprint === right?.tlsFingerprint;

async function readReceipt(tx, input) {
  const raw = await tx.getState(receiptSpace, key(input.profileId, input.senderId, input.senderDeviceId, input.ticket));
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || raw.length < 2 || raw.length > 256) return false;
    const record = JSON.parse(raw.toString('utf8'));
    return JSON.stringify(record) === raw.toString('utf8') && record?.version === 1 &&
      record.digest === input.digest && record.episodeId === input.episodeId && record.ticket === input.ticket &&
      Object.keys(record).length === 4 ? record : false;
  } catch { return false; }
  finally { raw.fill(0); }
}

// Keep Signal session advancement, author watermark and application receipt in
// one protected writer. Any rejection after decryption throws and rolls back
// the ratchet, leaving the exact Relay ciphertext retryable.
async function applyEncryptedPeerClosureFromTransaction(tx, { decryptMessage, address, ciphertext,
  scope, digest, ticket, senderDeviceId, requireCurrent }) {
  if (typeof decryptMessage !== 'function' || typeof requireCurrent !== 'function' ||
      !Buffer.isBuffer(ciphertext) || !hex(digest) || !hex(ticket) ||
      !hex(scope?.profileId) || !hex(scope?.peerId) || !hex(scope?.episodeId) ||
      !hex(senderDeviceId) || requireCurrent() !== true) return false;
  let plaintext;
  try {
    plaintext = await decryptMessage(address, ciphertext, { requireExistingSession: true });
    if (!Buffer.isBuffer(plaintext) || plaintext.length > 3072)
      throw new Error('Invalid lifecycle closure plaintext');
    const wire = JSON.parse(plaintext.toString('utf8'));
    if (wire?.kind !== 'friends-lifecycle-evidence' || Object.keys(wire).length !== 3 ||
        wire.episodeId !== scope.episodeId || wire.evidence?.kind !== 'closure' ||
        Object.keys(wire.evidence).length !== 2 || requireCurrent() !== true)
      throw new Error('Invalid lifecycle closure evidence');
    if (!await recordSignedLifecycleClosureFromTransaction(tx, { scope, entry: wire.evidence.entry }) ||
        requireCurrent() !== true) throw new Error('Lifecycle closure evidence lost authority');
    const bytes = Buffer.from(JSON.stringify({ version: 1, digest, episodeId: scope.episodeId, ticket }));
    try { await tx.insertState(receiptSpace, key(scope.profileId, scope.peerId, senderDeviceId, ticket), bytes); }
    finally { bytes.fill(0); }
    return true;
  } finally { plaintext?.fill(0); }
}

function createLifecyclePeerClosureReceiver({ api, consent, clock = Date.now }) {
  if (!api || typeof consent?.openClosureControlMailbox !== 'function') throw new TypeError('Trusted peer closure receiver required');
  const active = new Set();
  async function receive({ storage, profileId, deviceId, signal, requireCurrent }) {
    if (!storage?.transaction || ![profileId, deviceId].every(hex) || typeof requireCurrent !== 'function') return { status: 'pending' };
    const live = () => !signal?.aborted && requireCurrent() === true;
    if (!live() || active.has(profileId)) return { status: 'pending' };
    active.add(profileId);
    let imported = 0;
    try {
      const routes = await storage.transaction(tx => listFriendsDirectRoutesFromTransaction(tx,
        { localProfileId: profileId, nowMs: clock() }));
      if (!live()) return { status: 'pending' };
      for (const candidate of routes.filter(item => item.active && item.direct?.context?.localDeviceId === deviceId)) {
        if (!live()) break;
        const { peerId, peerDeviceId } = { peerId: candidate.peerProfileId, peerDeviceId: candidate.peerDeviceId };
        const pairAtOpen = await new FriendsPairStore({ storage, localProfileId: profileId })
          .readPair(profileId, peerId);
        const episodeId = acceptedFriendsEpisode(pairAtOpen?.pair, profileId, peerId);
        if (!hex(episodeId) || !consentBindsAcceptedEpisode(pairAtOpen.pair, candidate.direct.context,
          profileId, peerId, episodeId)) continue;
        const scope = { profileId, peerId, episodeId };
        const verifyStored = async tx => {
          if (!live()) return false;
          const current = await readFriendsDirectRouteFromTransaction(tx, { localProfileId: profileId,
            digest: candidate.digest, nowMs: clock() });
          if (!current?.active || current.active.expiresAtMs <= clock() ||
              current.peerProfileId !== peerId || current.peerDeviceId !== peerDeviceId ||
              current.localDeviceId !== deviceId || !sameRoute(current.route, candidate.route) ||
              current.direct.binding !== candidate.direct.binding ||
              !consentBindsAcceptedEpisode(pairAtOpen.pair, current.direct.context,
                profileId, peerId, scope.episodeId)) return false;
          const pair = await new FriendsPairStore({ storage, localProfileId: profileId })
            .readPairFromTransaction(tx, profileId, peerId);
          const ledger = await readLifecycleAuthorsFromTransaction(tx, scope);
          return consentBindsAcceptedEpisode(pair?.pair, current.direct.context,
            profileId, peerId, scope.episodeId) &&
            ledger?.rosterHead === current.direct.authority.peerRosterHead && live();
        };
        let lease;
        try {
          lease = await consent.openClosureControlMailbox({ storage, profileId, deviceId, route: candidate.route,
            signal, requireCurrent: live, verifyStored });
          if (!lease) continue;
          const pending = await lease.mailbox.pendingClosureControl({ signal, withSend: lease.withStored });
          for (const item of pending.filter(row => row.senderId === peerId && row.senderDeviceId === peerDeviceId &&
              row.consentDigest === candidate.digest)) {
            if (!lease.requireCurrent() || item.expiresAtMs <= clock()) continue;
            const lookup = { senderId: peerId, senderDeviceId: peerDeviceId,
              consentDigest: candidate.digest, ticket: item.ticket };
            const packet = await lease.mailbox.fetchClosureControl(lookup, { signal, withSend: lease.withStored });
            if (packet.expiresAtMs !== item.expiresAtMs || !lease.requireCurrent()) continue;
            const digest = createHash('sha256').update(packet.ciphertext).digest('hex');
            const address = { senderProfileId: peerId, senderDeviceId: peerDeviceId,
              recipientProfileId: profileId, recipientDeviceId: deviceId, envelopeId: item.ticket };
            const applied = await lease.withCurrent(current => storage.transaction(async tx => {
              if (!current() || !await verifyStored(tx)) return false;
              const receiptInput = { profileId, senderId: peerId, senderDeviceId: peerDeviceId,
                ticket: item.ticket, digest, episodeId: scope.episodeId };
              const prior = await readReceipt(tx, receiptInput);
              if (prior === false) return false;
              if (prior) return true;
              if (packet.ciphertext[0] !== api.CiphertextMessageType.Whisper) return false;
              const publicKey = readPinnedSignalKey(api, candidate.direct.pin);
              const local = await readFriendsSignalIdentity(api, tx, { profileId, deviceId });
              if (!publicKey || !local || !current()) return false;
              const binding = createDMSignalBinding({ api, local: { profileId, deviceId,
                registrationId: local.registrationId }, peer: { profileId: peerId, deviceId: peerDeviceId, publicKey } })(tx);
              return applyEncryptedPeerClosureFromTransaction(tx, { decryptMessage: binding.decryptMessage.bind(binding),
                address, ciphertext: packet.ciphertext, scope, digest, ticket: item.ticket,
                senderDeviceId: peerDeviceId, requireCurrent: current });
            }));
            if (!applied) continue;
            // Relay ACK settles only this ciphertext. The protected receipt
            // and author watermark were committed before the transport call.
            await lease.mailbox.ackClosureControl(lookup, digest, { signal, withSend: lease.withStored });
            imported++;
          }
        } catch { /* Missing ledger, Signal state or authority stays pending. */ }
        finally { lease?.release(); }
      }
      return { status: imported ? 'imported' : 'pending', imported };
    } finally { active.delete(profileId); }
  }
  return Object.freeze({ receive });
}

module.exports = { createLifecyclePeerClosureReceiver, applyEncryptedPeerClosureFromTransaction };
