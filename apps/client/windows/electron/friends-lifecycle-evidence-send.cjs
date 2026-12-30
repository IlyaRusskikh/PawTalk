'use strict';

const { createHash, randomBytes } = require('node:crypto');
const { createDMSignalBinding } = require('./dm-signal-binding.cjs');
const { readFriendsSignalIdentity } = require('./friends-signal-local-setup.cjs');
const { readPinnedSignalKey } = require('./friends-native-direct-inbox.cjs');
const { nativeInteractiveScope } = require('./friends-native-interactive-scope.cjs');
const { readLifecycleAuthorsFromTransaction, recordSignedLifecycleClosureFromTransaction,
  advanceLifecycleAuthorsFromTransaction } = require('./friends-lifecycle-freshness.cjs');
const { readSignedRosterDevice } = require('./dm-roster-reader.cjs');
const { submitStagedRelayDMInteractive } = require('./dm-relay-interactive-outbox-worker.cjs');
const { outgoingAcceptanceKey, removeOutgoingAcceptance } = require('./dm-outgoing-history.cjs');

const space = 'friends-lifecycle-evidence-v1';
const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const unavailable = Object.freeze({ status: 'unavailable' });
const key = permission => [permission.localProfileId, permission.localDeviceId,
  permission.peerProfileId, permission.peerDeviceId].join('.');
const digest = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');

async function read(tx, permission) {
  const raw = await tx.getState(space, key(permission));
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || raw.length < 2 || raw.length > 64 * 1024) throw new Error('Invalid evidence outbox');
    const value = JSON.parse(raw.toString('utf8'));
    const address = value?.address;
    const bytes = Buffer.from(value?.ciphertext ?? '', 'base64');
    if (JSON.stringify(value) !== raw.toString('utf8') || value.version !== 1 ||
        ![value.evidenceDigest, value.episodeId, address?.envelopeId].every(hex) ||
        address.senderProfileId !== permission.localProfileId || address.senderDeviceId !== permission.localDeviceId ||
        address.recipientProfileId !== permission.peerProfileId || address.recipientDeviceId !== permission.peerDeviceId ||
        !positive(value.observedAtMs) || !positive(value.expiresAtMs) ||
        value.observedAtMs >= value.expiresAtMs || typeof value.accepted !== 'boolean' ||
        bytes.length < 2 || bytes.length > 48 * 1024 || bytes.toString('base64') !== value.ciphertext ||
        Object.keys(value).length !== 8) throw new Error('Invalid evidence outbox');
    return value;
  } finally { raw.fill(0); }
}

async function write(tx, permission, packet) {
  const bytes = Buffer.from(JSON.stringify(packet));
  try { await tx.putState(space, key(permission), bytes); }
  finally { bytes.fill(0); }
}

async function locallyVerified(tx, scope, evidence, nowMs, requireCurrent) {
  if (evidence?.kind === 'closure' && Object.keys(evidence).length === 2) {
    return recordSignedLifecycleClosureFromTransaction(tx, { scope, entry: evidence.entry });
  }
  if (evidence?.kind !== 'transition' || Object.keys(evidence).length !== 4) return false;
  if (await advanceLifecycleAuthorsFromTransaction(tx, { ...scope,
    previousProof: evidence.previousProof, nextProof: evidence.nextProof,
    retirements: evidence.retirements, nowMs, requireCurrent })) return true;
  const ledger = await readLifecycleAuthorsFromTransaction(tx, scope);
  const next = evidence.nextProof;
  const checked = next && readSignedRosterDevice({ pinnedRoot: next.root, proof: next,
    deviceId: next.approval?.writerDevice, nowMs });
  return Boolean(checked && ledger?.rosterHead === checked.rosterHead &&
    ledger.rosterRevision === next.record.revision && requireCurrent());
}

function createLifecycleEvidenceSender({ api, clock = Date.now }) {
  const submitting = new Set();
  async function send({ storage, lease, episodeId, evidence, signal, requireCurrent }) {
    const binding = nativeInteractiveScope(lease, true);
    const permission = binding?.permission;
    if (!permission || !hex(episodeId) || !['closure', 'transition'].includes(evidence?.kind) ||
        typeof lease?.verifyPair !== 'function' || typeof lease?.withCurrent !== 'function' ||
        typeof requireCurrent !== 'function' || !storage?.transaction) return unavailable;
    const slot = key(permission);
    if (submitting.has(slot)) return { status: 'queued' };
    submitting.add(slot);
    const live = () => !signal?.aborted && requireCurrent() === true && lease.requireCurrent() === true;
    try {
      const { localProfileId: profileId, localDeviceId: deviceId, peerProfileId: peerId, peerDeviceId } = permission;
      const scope = { profileId: peerId, peerId: profileId, episodeId };
      const evidenceDigest = digest([scope, evidence]);
      const publicKey = readPinnedSignalKey(api, lease.pin);
      if (!publicKey || !live()) return unavailable;
      const now = clock();
      let prepared = await lease.withCurrent(() => storage.transaction(async tx => {
        if (!live() || await lease.verifyPair(tx) !== true) return null;
        const previous = await read(tx, permission);
        if (previous?.observedAtMs > now) return null;
        if (previous?.evidenceDigest === evidenceDigest && previous.expiresAtMs > now) return previous;
        if (previous && !previous.accepted && previous.expiresAtMs > now) return null;
        if (!await locallyVerified(tx, scope, evidence, now, live)) return null;
        const messageDeadlineMs = Number.isSafeInteger(lease.messageDeadlineMs)
          ? lease.messageDeadlineMs : now + 60_000;
        const expiresAtMs = Math.min(now + 5 * 60_000, lease.expiresAtMs, messageDeadlineMs);
        if (expiresAtMs <= now) return null;
        const address = { envelopeId: randomBytes(32).toString('hex'), senderProfileId: profileId,
          senderDeviceId: deviceId, recipientProfileId: peerId, recipientDeviceId: peerDeviceId };
        const local = await readFriendsSignalIdentity(api, tx, { profileId, deviceId });
        if (!local) return null;
        const encrypt = createDMSignalBinding({ api,
          local: { profileId, deviceId, registrationId: local.registrationId },
          peer: { profileId: peerId, deviceId: peerDeviceId, publicKey } })(tx);
        const plaintext = Buffer.from(JSON.stringify({ kind: 'friends-lifecycle-evidence', episodeId, evidence }));
        let ciphertext;
        try {
          if (plaintext.length > 32 * 1024 || !live()) return null;
          ciphertext = await encrypt.encryptMessage(address, plaintext, { requireWhisper: true });
          if (ciphertext[0] !== api.CiphertextMessageType.Whisper ||
              ciphertext.length > 48 * 1024 || !live()) return null;
          if (previous) await removeOutgoingAcceptance(tx, outgoingAcceptanceKey(previous.address));
          const packet = { version: 1, evidenceDigest, episodeId, address,
            observedAtMs: now, expiresAtMs, accepted: false, ciphertext: ciphertext.toString('base64') };
          await write(tx, permission, packet);
          return packet;
        } finally { plaintext.fill(0); ciphertext?.fill(0); }
      }, () => { if (!live()) throw new Error('Lifecycle evidence route expired'); }));
      if (!prepared) return unavailable;
      if (prepared.accepted) return { status: 'submitted' };
      const { address } = prepared;
      const readPrepared = async (tx, requested) => {
        if (!live() || await lease.verifyPair(tx) !== true) return null;
        const current = await read(tx, permission);
        return current && !current.accepted && current.address.envelopeId === requested.envelopeId &&
          current.evidenceDigest === evidenceDigest && current.episodeId === episodeId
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
    } finally { submitting.delete(slot); }
  }
  return Object.freeze({ send });
}

module.exports = { createLifecycleEvidenceSender };
