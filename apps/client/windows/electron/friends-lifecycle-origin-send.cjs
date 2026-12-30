'use strict';

const { randomBytes } = require('node:crypto');
const { createDMSignalBinding } = require('./dm-signal-binding.cjs');
const { readFriendsSignalIdentity } = require('./friends-signal-local-setup.cjs');
const { readPinnedSignalKey } = require('./friends-native-direct-inbox.cjs');
const { nativeInteractiveScope } = require('./friends-native-interactive-scope.cjs');
const { readLifecycleOriginFromTransaction } = require('./friends-lifecycle-freshness.cjs');
const { acceptedFriendsEpisode } = require('./friends-accepted-episode.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { submitStagedRelayDMInteractive } = require('./dm-relay-interactive-outbox-worker.cjs');
const { outgoingAcceptanceKey, removeOutgoingAcceptance } = require('./dm-outgoing-history.cjs');

const space = 'friends-lifecycle-origin-send-v1';
const ttlMs = 5 * 60_000;
const maxCiphertextBytes = 48 * 1024;
const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const key = ({ localProfileId, localDeviceId, peerProfileId, peerDeviceId }) =>
  [localProfileId, localDeviceId, peerProfileId, peerDeviceId].join('.');
const unavailable = Object.freeze({ status: 'unavailable' });

async function read(tx, permission) {
  const raw = await tx.getState(space, key(permission));
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || !raw.length || raw.length > 70 * 1024) throw new Error('Invalid origin outbox');
    const value = JSON.parse(raw.toString('utf8'));
    const { address } = value;
    const ciphertext = Buffer.from(value.ciphertext ?? '', 'base64');
    if (JSON.stringify(value) !== raw.toString('utf8') || value.version !== 1 ||
        ![value.episodeId, address?.envelopeId, address?.senderProfileId, address?.senderDeviceId,
          address?.recipientProfileId, address?.recipientDeviceId].every(hex) ||
        address.senderProfileId !== permission.localProfileId || address.senderDeviceId !== permission.localDeviceId ||
        address.recipientProfileId !== permission.peerProfileId || address.recipientDeviceId !== permission.peerDeviceId ||
        !positive(value.expiresAtMs) || !positive(value.observedAtMs) ||
        value.observedAtMs >= value.expiresAtMs || typeof value.accepted !== 'boolean' ||
        ciphertext.length < 2 || ciphertext.length > maxCiphertextBytes ||
        ciphertext.toString('base64') !== value.ciphertext) throw new Error('Invalid origin outbox');
    return value;
  } finally { raw.fill(0); }
}

async function write(tx, permission, packet) {
  const bytes = Buffer.from(JSON.stringify(packet));
  try { await tx.putState(space, key(permission), bytes); }
  finally { bytes.fill(0); }
}

async function currentEpisode(tx, storage, permission) {
  const { localProfileId, peerProfileId } = permission;
  const pair = await new FriendsPairStore({ storage, localProfileId })
    .readPairFromTransaction(tx, localProfileId, peerProfileId);
  return acceptedFriendsEpisode(pair?.pair, localProfileId, peerProfileId);
}

function createLifecycleOriginSender({ api, clock = Date.now }) {
  if (!Number.isSafeInteger(api?.CiphertextMessageType?.Whisper) || typeof clock !== 'function') throw new TypeError('Signal required');
  const submitting = new Set();
  async function send({ storage, lease, signal: abort, requireCurrent }) {
    const binding = nativeInteractiveScope(lease, true);
    const permission = binding?.permission;
    if (!permission || typeof lease?.verifyPair !== 'function' || typeof lease?.withCurrent !== 'function' ||
        typeof requireCurrent !== 'function' || !storage?.transaction) return unavailable;
    const slot = key(permission);
    if (submitting.has(slot)) return { status: 'queued' };
    submitting.add(slot);
    const live = () => !abort?.aborted && requireCurrent() === true && lease.requireCurrent() === true;
    try {
      if (!live()) return unavailable;
      const { localProfileId: profileId, localDeviceId: deviceId, peerProfileId: peerId, peerDeviceId } = permission;
      const publicKey = readPinnedSignalKey(api, lease.pin);
      if (!publicKey) return unavailable;
      let candidate = await lease.withCurrent(() => storage.transaction(async tx => {
        if (!live() || await lease.verifyPair(tx) !== true) return null;
        const episodeId = await currentEpisode(tx, storage, permission);
        if (!episodeId) return null;
        const origin = await readLifecycleOriginFromTransaction(tx,
          { profileId: peerId, peerId: profileId, episodeId });
        if (!origin) return null;
        const previous = await read(tx, permission);
        return { episodeId, origin, previous };
      }));
      if (!candidate) return unavailable;
      let { episodeId, previous } = candidate;
      const now = clock();
      if (!positive(now) || !live() || !positive(lease.expiresAtMs) || previous?.observedAtMs > now) return unavailable;
      if (previous?.episodeId === episodeId && previous.expiresAtMs > now) {
        if (previous.accepted) return { status: 'submitted' };
      } else {
        // The Relay may retain ordinary DM ciphertext for less time than the
        // friendship route itself. Keep this exact packet inside its advertised
        // message window; older Relays get a conservative one-minute ceiling.
        const messageDeadlineMs = Number.isSafeInteger(lease.messageDeadlineMs)
          ? lease.messageDeadlineMs : now + 60_000;
        const expiresAtMs = Math.min(now + ttlMs, lease.expiresAtMs, messageDeadlineMs);
        if (expiresAtMs <= now) return unavailable;
        const address = { envelopeId: randomBytes(32).toString('hex'), senderProfileId: profileId,
          senderDeviceId: deviceId, recipientProfileId: peerId, recipientDeviceId: peerDeviceId };
        const staged = await lease.withCurrent(() => storage.transaction(async tx => {
          if (!live() || await lease.verifyPair(tx) !== true ||
              await currentEpisode(tx, storage, permission) !== episodeId) return null;
          const origin = await readLifecycleOriginFromTransaction(tx,
            { profileId: peerId, peerId: profileId, episodeId });
          if (!origin || JSON.stringify(origin) !== JSON.stringify(candidate.origin)) return null;
          const current = await read(tx, permission);
          if (current?.address.envelopeId !== previous?.address.envelopeId) return null;
          const local = await readFriendsSignalIdentity(api, tx, { profileId, deviceId });
          if (!local) return null;
          const encrypt = createDMSignalBinding({ api,
            local: { profileId, deviceId, registrationId: local.registrationId },
            peer: { profileId: peerId, deviceId: peerDeviceId, publicKey } })(tx);
          const plaintext = Buffer.from(JSON.stringify({ kind: 'friends-lifecycle-origin', packet: origin }));
          let ciphertext;
          try {
            if (plaintext.length > 32 * 1024 || !live()) return null;
            ciphertext = await encrypt.encryptMessage(address, plaintext, { requireWhisper: true });
            if (ciphertext[0] !== api.CiphertextMessageType.Whisper ||
                ciphertext.length > maxCiphertextBytes || !live()) return null;
            if (current) await removeOutgoingAcceptance(tx, outgoingAcceptanceKey(current.address));
            const packet = { version: 1, episodeId, address, observedAtMs: now, expiresAtMs,
              accepted: false, ciphertext: ciphertext.toString('base64') };
            await write(tx, permission, packet);
            return packet;
          } finally { plaintext.fill(0); ciphertext?.fill(0); }
        }, () => { if (!live() || clock() >= expiresAtMs) throw new Error('Origin route expired'); }));
        if (!staged) return unavailable;
        previous = staged;
      }
      const { address, expiresAtMs } = previous;
      const readPrepared = async (tx, requested) => {
        if (!live() || await lease.verifyPair(tx) !== true ||
            await currentEpisode(tx, storage, permission) !== episodeId) return null;
        const origin = await readLifecycleOriginFromTransaction(tx,
          { profileId: peerId, peerId: profileId, episodeId });
        if (!origin || JSON.stringify(origin) !== JSON.stringify(candidate.origin)) return null;
        const current = await read(tx, permission);
        return current && !current.accepted && current.address.envelopeId === requested.envelopeId &&
          current.episodeId === episodeId && current.expiresAtMs === expiresAtMs
          ? { expiresAtMs, ciphertext: Buffer.from(current.ciphertext, 'base64'), receiptDigest: null } : null;
      };
      const result = await submitStagedRelayDMInteractive({ storage, outbox: { readPrepared },
        route: { address, routeRevision: binding.routeRevision,
          relayId: permission.route.relayId, generationId: permission.route.generationId,
          mailbox: lease.mailbox, requireCurrent: live, withCurrent: lease.withCurrent, readPrepared },
        address, expiresAtMs, signal: abort, mayProceed: live, now: clock });
      if (result.status !== 'relay-accepted') return result.status === 'retry' ? { status: 'queued' } : unavailable;
      const saved = await lease.withCurrent(() => storage.transaction(async tx => {
        const current = await read(tx, permission);
        if (!current || current.address.envelopeId !== address.envelopeId || !live() ||
            await lease.verifyPair(tx) !== true) return false;
        await write(tx, permission, { ...current, accepted: true });
        await removeOutgoingAcceptance(tx, outgoingAcceptanceKey(address));
        return true;
      }));
      return saved ? { status: 'submitted' } : unavailable;
    } finally { submitting.delete(slot); }
  }
  return Object.freeze({ send });
}

module.exports = { createLifecycleOriginSender };
