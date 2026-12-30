'use strict';

const { randomBytes } = require('node:crypto');
const { createDMSignalBinding } = require('./dm-signal-binding.cjs');
const { readFriendsSignalIdentity } = require('./friends-signal-local-setup.cjs');
const { readPinnedSignalKey } = require('./friends-native-direct-inbox.cjs');
const { nativeInteractiveScope } = require('./friends-native-interactive-scope.cjs');
const { readLifecycleAuthorsFromTransaction } = require('./friends-lifecycle-freshness.cjs');
const { submitStagedRelayDMInteractive } = require('./dm-relay-interactive-outbox-worker.cjs');
const { outgoingAcceptanceKey, removeOutgoingAcceptance } = require('./dm-outgoing-history.cjs');

const space = 'friends-lifecycle-challenge-v1';
const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const unavailable = Object.freeze({ status: 'unavailable' });
const slot = permission => [permission.localProfileId, permission.localDeviceId,
  permission.peerProfileId, permission.peerDeviceId].join('.');

async function read(tx, permission) {
  const raw = await tx.getState(space, slot(permission));
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || raw.length < 2 || raw.length > 16 * 1024) throw new Error('Invalid challenge outbox');
    const value = JSON.parse(raw.toString('utf8'));
    const address = value?.address;
    const bytes = Buffer.from(value?.ciphertext ?? '', 'base64');
    if (JSON.stringify(value) !== raw.toString('utf8') || value.version !== 1 ||
        ![value.challengeId, value.episodeId, address?.envelopeId].every(hex) ||
        address.senderProfileId !== permission.localProfileId || address.senderDeviceId !== permission.localDeviceId ||
        address.recipientProfileId !== permission.peerProfileId || address.recipientDeviceId !== permission.peerDeviceId ||
        !positive(value.observedAtMs) || !positive(value.expiresAtMs) ||
        value.observedAtMs >= value.expiresAtMs || typeof value.accepted !== 'boolean' ||
        bytes.length < 2 || bytes.length > 8 * 1024 || bytes.toString('base64') !== value.ciphertext ||
        Object.keys(value).length !== 8) throw new Error('Invalid challenge outbox');
    return value;
  } finally { raw.fill(0); }
}

async function write(tx, permission, packet) {
  const bytes = Buffer.from(JSON.stringify(packet));
  try { await tx.putState(space, slot(permission), bytes); }
  finally { bytes.fill(0); }
}

function createLifecycleChallengeSender({ api, clock = Date.now }) {
  const submitting = new Set();
  async function send({ storage, lease, freshness, challenge, scope, signal, requireCurrent }) {
    const binding = nativeInteractiveScope(lease, true);
    const permission = binding?.permission;
    if (!permission || !challenge?.current?.() || !hex(challenge.rosterHead) ||
        typeof lease?.verifyPair !== 'function' || typeof lease?.withCurrent !== 'function' ||
        typeof requireCurrent !== 'function' || typeof freshness?.bindRoster !== 'function') return unavailable;
    const entry = slot(permission);
    if (submitting.has(entry)) return { status: 'queued' };
    submitting.add(entry);
    const live = () => !signal?.aborted && requireCurrent() === true && lease.requireCurrent() === true && challenge.current();
    try {
      const { localProfileId: profileId, localDeviceId: deviceId, peerProfileId: peerId, peerDeviceId } = permission;
      if (profileId !== scope.profileId || peerId !== scope.peerId || !live()) return unavailable;
      const publicKey = readPinnedSignalKey(api, lease.pin);
      if (!publicKey) return unavailable;
      const now = clock();
      const messageDeadlineMs = Number.isSafeInteger(lease.messageDeadlineMs)
        ? lease.messageDeadlineMs : now + 60_000;
      const expiresAtMs = Math.min(challenge.startedAtMs + 60_000, lease.expiresAtMs, messageDeadlineMs);
      if (!positive(now) || now < challenge.startedAtMs || !positive(expiresAtMs) || expiresAtMs <= now) return unavailable;
      let prepared = await lease.withCurrent(() => storage.transaction(async tx => {
        if (!live() || await lease.verifyPair(tx) !== true) return null;
        const bound = await freshness.bindRoster(tx, challenge, scope);
        if (!bound || bound.rosterHead !== challenge.rosterHead) return null;
        const ledger = await readLifecycleAuthorsFromTransaction(tx, scope);
        if (!ledger || !ledger.authors.some(author => author.deviceId === peerDeviceId && !author.retired)) return null;
        const previous = await read(tx, permission);
        if (previous?.observedAtMs > now) return null;
        if (previous?.challengeId === challenge.id && previous.expiresAtMs > now) return previous;
        // An accepted packet is already durable at the Relay. Keep an
        // unaccepted packet for exact retry, but allow the next operation to
        // use this bounded per-pair slot without waiting for its TTL.
        if (previous && !previous.accepted && previous.expiresAtMs > now) return null;
        const address = { envelopeId: randomBytes(32).toString('hex'), senderProfileId: profileId,
          senderDeviceId: deviceId, recipientProfileId: peerId, recipientDeviceId: peerDeviceId };
        const wire = { kind: 'friends-lifecycle-challenge', challenge: { version: 1,
          scope: { profileId: scope.profileId, peerId: scope.peerId, episodeId: scope.episodeId },
          id: challenge.id, rosterHead: challenge.rosterHead, contextDigest: challenge.contextDigest,
          issuedAtMs: challenge.startedAtMs, expiresAtMs, category: scope.category,
          operationId: scope.operationId, senderDeviceId: scope.senderDeviceId,
          recipientDeviceId: scope.recipientDeviceId, role: scope.role, route: scope.route } };
        const plaintext = Buffer.from(JSON.stringify(wire));
        let ciphertext;
        try {
          const local = await readFriendsSignalIdentity(api, tx, { profileId, deviceId });
          if (!local || !live()) return null;
          const encrypt = createDMSignalBinding({ api,
            local: { profileId, deviceId, registrationId: local.registrationId },
            peer: { profileId: peerId, deviceId: peerDeviceId, publicKey } })(tx);
          ciphertext = await encrypt.encryptMessage(address, plaintext, { requireWhisper: true });
          if (ciphertext[0] !== api.CiphertextMessageType.Whisper ||
              ciphertext.length > 8 * 1024 || !live()) return null;
          if (previous) await removeOutgoingAcceptance(tx, outgoingAcceptanceKey(previous.address));
          const packet = { version: 1, challengeId: challenge.id, episodeId: scope.episodeId,
            address, observedAtMs: now, expiresAtMs, accepted: false, ciphertext: ciphertext.toString('base64') };
          await write(tx, permission, packet);
          return packet;
        } finally { plaintext.fill(0); ciphertext?.fill(0); }
      }, () => { if (!live()) throw new Error('Lifecycle challenge expired'); }));
      if (!prepared) return unavailable;
      if (prepared.accepted) return { status: 'submitted' };
      const { address } = prepared;
      const readPrepared = async (tx, requested) => {
        if (!live() || await lease.verifyPair(tx) !== true) return null;
        const bound = await freshness.bindRoster(tx, challenge, scope);
        const current = bound && await read(tx, permission);
        return current && !current.accepted && current.address.envelopeId === requested.envelopeId &&
          current.challengeId === challenge.id && current.episodeId === scope.episodeId &&
          current.expiresAtMs === prepared.expiresAtMs
          ? { expiresAtMs: current.expiresAtMs, ciphertext: Buffer.from(current.ciphertext, 'base64'), receiptDigest: null } : null;
      };
      const result = await submitStagedRelayDMInteractive({ storage, outbox: { readPrepared },
        route: { address, routeRevision: binding.routeRevision,
          relayId: permission.route.relayId, generationId: permission.route.generationId,
          mailbox: lease.mailbox, requireCurrent: live, withCurrent: lease.withCurrent, readPrepared },
        address, expiresAtMs: prepared.expiresAtMs, signal, mayProceed: live, now: clock });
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
    } finally { submitting.delete(entry); }
  }
  return Object.freeze({ send });
}

module.exports = { createLifecycleChallengeSender };
