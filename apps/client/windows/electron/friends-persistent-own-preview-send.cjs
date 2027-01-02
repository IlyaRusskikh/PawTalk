'use strict';

const { createHash } = require('node:crypto');
const { createDMOwnDeviceSync } = require('./dm-own-device-sync.cjs');
const { readOwnDeviceSyncAuthority } = require('./friends-own-device-sync-authority.cjs');
const { readCurrentPersistentOwnDeviceContentTransportFromTransaction: readTransport } =
  require('./friends-persistent-own-device-content-transport.cjs');
const { listCurrentPersistentOwnTransferJobsFromTransaction: listJobs } =
  require('./friends-persistent-own-device-transfer-gate.cjs');
const { captureVerifiedOwnPreviewTransfer } = require('./friends-own-preview-transfer.cjs');
const { splitPersistentOwnPreviewPages } = require('./friends-persistent-own-preview-pages.cjs');
const { readPersistentOwnTransferReceipt: readReceipt } =
  require('./friends-persistent-own-transfer-receipts.cjs');
const { registerPersistentOwnTransferArtifact: registerArtifact } =
  require('./friends-persistent-own-transfer-receipts.cjs');

const hash = value => createHash('sha256').update(value).digest('hex');
const operation = value => hash(value).slice(0, 32);
const maxPageAttemptsPerPass = 4;
const snapshotSpace = 'own-device-persistent-preview-send-snapshot';
const progressSpace = 'own-device-persistent-preview-send-progress';
const snapshotKey = (terms, localDeviceId, transferId) => hash(JSON.stringify([
  'pawtalk-persistent-preview-send-snapshot-v1', terms.profileId, localDeviceId,
  terms.deviceIds, terms.relayId, terms.generationId, terms.peerId, terms.episodeId,
  terms.category, terms.nonce, terms.transportDigest, terms.permissionRevisions,
  terms.rosterHead, terms.expiresAtMs, transferId]));

async function readSnapshot(tx, terms, localDeviceId, transferId) {
  const raw = await tx.getState(snapshotSpace, snapshotKey(terms, localDeviceId, transferId));
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || !raw.length || raw.length > 128) throw new Error('Invalid protected preview snapshot');
    const saved = JSON.parse(raw.toString('utf8'));
    if (JSON.stringify(Object.keys(saved)) !== JSON.stringify(['version', 'digest']) ||
        saved.version !== 1 || !/^[a-f0-9]{64}$/.test(saved.digest) ||
        JSON.stringify(saved) !== raw.toString('utf8')) throw new Error('Invalid protected preview snapshot');
    return saved.digest;
  } finally { raw.fill(0); }
}

async function saveSnapshot(tx, terms, localDeviceId, transferId, digest) {
  const previous = await readSnapshot(tx, terms, localDeviceId, transferId);
  if (previous !== null && previous !== digest) return false;
  if (previous === null) {
    const bytes = Buffer.from(JSON.stringify({ version: 1, digest }));
    try { await tx.putState(snapshotSpace, snapshotKey(terms, localDeviceId, transferId), bytes); }
    finally { bytes.fill(0); }
  }
  return true;
}

async function readProgress(tx, terms, localDeviceId, transferId, snapshotDigest, total) {
  const raw = await tx.getState(progressSpace, snapshotKey(terms, localDeviceId, transferId));
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || !raw.length || raw.length > 384) throw new Error('Invalid protected preview send progress');
    const row = JSON.parse(raw.toString('utf8'));
    if (JSON.stringify(Object.keys(row)) !== JSON.stringify(['version', 'snapshotDigest', 'total',
      'next', 'attempt', 'lastExpiresAtMs']) || row.version !== 1 ||
      row.snapshotDigest !== snapshotDigest || row.total !== total ||
      !Number.isSafeInteger(row.next) || row.next < 0 || row.next > total ||
      !Number.isSafeInteger(row.attempt) || row.attempt < 0 ||
      !Number.isSafeInteger(row.lastExpiresAtMs) || row.lastExpiresAtMs < 0 ||
      JSON.stringify(row) !== raw.toString('utf8')) throw new Error('Invalid protected preview send progress');
    return row;
  } finally { raw.fill(0); }
}

async function saveProgress(tx, terms, localDeviceId, transferId, row) {
  const bytes = Buffer.from(JSON.stringify(row));
  try { await tx.putState(progressSpace, snapshotKey(terms, localDeviceId, transferId), bytes); }
  finally { bytes.fill(0); }
}

async function dispatchPersistentOwnPreviewSend({ api, storage, sender, recipient,
  terms, approvalDigest, openTransport, signal, requireCurrent, packetTTL, clock = Date.now }) {
  const outbound = readOwnDeviceSyncAuthority(sender);
  const inbound = readOwnDeviceSyncAuthority(recipient);
  if (terms?.category !== 'thumbnail' || outbound?.contentTransport !== true ||
      inbound?.contentTransport !== true || sender.role !== 'sender' || recipient.role !== 'recipient' ||
      !(signal instanceof AbortSignal) || !Number.isSafeInteger(packetTTL) || packetTTL < 1) return;
  const localDeviceId = sender.deviceId;
  const track = (tx, namespace) => registerArtifact(tx, { terms, localDeviceId,
    approvalDigest, role: 'sender', nowMs: clock() }, namespace,
  snapshotKey(terms, localDeviceId, transferId));
  const current = () => !signal.aborted && requireCurrent(terms) === true &&
    outbound.current() && inbound.current() && clock() < terms.expiresAtMs;
  const scope = () => ({ storage, terms, localDeviceId, requireCurrent, nowMs: clock() });
  const transportCurrent = async tx => {
    const row = await readTransport(tx, { profileId: terms.profileId, deviceId: localDeviceId,
      peerDeviceId: terms.deviceIds.find(deviceId => deviceId !== localDeviceId),
      route: sender.context.route, rosterHead: terms.rosterHead, nowMs: clock() });
    return row?.approvalDigest === terms.transportDigest &&
      row.permissionRevisions.join('.') === terms.permissionRevisions.join('.');
  };
  const jobs = await storage.transaction(async tx =>
    await transportCurrent(tx) ? listJobs(tx, scope()) : []);
  if (!current()) return;
  const job = jobs.find(item => item.role === 'sender' && item.messageId &&
    item.peerId === terms.peerId && item.episodeId === terms.episodeId);
  if (!job) return;
  const transferId = operation(JSON.stringify(['pawtalk-persistent-preview-transfer-v1',
    approvalDigest, job.operationId]));
  const liveJob = async tx => {
    if (!current() || !await transportCurrent(tx)) return false;
    if ((await readReceipt(tx, { terms, localDeviceId, approvalDigest,
      role: 'sender', nowMs: clock() }, transferId))?.confirmed) return false;
    const active = await listJobs(tx, scope());
    return active.some(item => item.operationId === job.operationId &&
      JSON.stringify(item) === JSON.stringify(job));
  };
  const snapshot = async tx => {
    if (!await liveJob(tx)) return null;
    const record = await captureVerifiedOwnPreviewTransfer(tx, {
      profileId: terms.profileId, peerId: terms.peerId, episodeId: terms.episodeId,
      messageId: job.messageId, deviceId: localDeviceId, requireCurrent: current });
    return record && splitPersistentOwnPreviewPages(record, approvalDigest, transferId);
  };
  const prepared = await storage.transaction(snapshot);
  if (!prepared || !current()) return;
  if (!await storage.transaction(async tx => {
    if (!await liveJob(tx)) return false;
    await track(tx, snapshotSpace);
    return saveSnapshot(tx, terms, localDeviceId, transferId, prepared.snapshotDigest);
  })) return;
  if ((await storage.transaction(tx => readReceipt(tx, { terms, localDeviceId,
    approvalDigest, role: 'sender', nowMs: clock() }, transferId)))?.confirmed) return;
  const offer = { d: approvalDigest, t: transferId, s: prepared.snapshotDigest,
    n: prepared.pages.length, m: job.messageId };
  const packets = [{ kind: 'transfer-offer', payload: offer },
    ...prepared.pages.map(page => ({ kind: 'transfer-page', payload: page }))];
  let state = await storage.transaction(async tx => {
    const old = await readProgress(tx, terms, localDeviceId, transferId, prepared.snapshotDigest, packets.length);
    if (old) return old;
    if (!await liveJob(tx)) return null;
    const fresh = { version: 1, snapshotDigest: prepared.snapshotDigest,
      total: packets.length, next: 0, attempt: 0, lastExpiresAtMs: 0 };
    await track(tx, progressSpace);
    await saveProgress(tx, terms, localDeviceId, transferId, fresh);
    return fresh;
  });
  if (!state || !current()) return;
  if (state.next === packets.length) {
    const backoff = state.attempt === 0 ? 0 :
      Math.min(60 * 60 * 1000, packetTTL * 2 ** Math.min(state.attempt, 10));
    if (state.lastExpiresAtMs + backoff > clock() ||
        !Number.isSafeInteger(state.attempt + 1)) return;
    state = await storage.transaction(async tx => {
      if (!await liveJob(tx)) return null;
      const held = await readProgress(tx, terms, localDeviceId, transferId,
        prepared.snapshotDigest, packets.length);
      if (!held || JSON.stringify(held) !== JSON.stringify(state)) return null;
      const reset = { ...held, next: 0, attempt: held.attempt + 1, lastExpiresAtMs: 0 };
      await track(tx, progressSpace);
      await saveProgress(tx, terms, localDeviceId, transferId, reset);
      return reset;
    });
    if (!state) return;
  }
  let next = state.next;
  let transport;
  for (let count = 0; count < maxPageAttemptsPerPass && next < packets.length && current(); count++) {
    const index = next;
    const packet = packets[index];
    const name = `pawtalk-preview:${transferId}:${state.attempt}:${index}`;
    const operationId = operation(name);
    const engine = createDMOwnDeviceSync({ api, storage, capability: sender, clock,
      contentOutbox: { kind: packet.kind, keyId: hash(name), requireCurrent: current,
        authorizeData: liveJob, check: current,
        async capture(tx) {
          const fresh = await snapshot(tx);
          return fresh?.snapshotDigest === prepared.snapshotDigest &&
            JSON.stringify([ { kind: 'transfer-offer', payload: offer },
              ...fresh.pages.map(page => ({ kind: 'transfer-page', payload: page })) ][index]) ===
              JSON.stringify(packet) ? packet.payload : null;
        } } });
    const outboxState = await engine.readContentProgress();
    if (outboxState.status !== 'progress') return;
    if (outboxState.revision === 1 && !outboxState.accepted &&
        outboxState.expiresAtMs <= clock()) {
      await storage.transaction(async tx => {
        if (!await liveJob(tx)) return;
        const held = await readProgress(tx, terms, localDeviceId, transferId,
          prepared.snapshotDigest, packets.length);
        if (!held || held.next !== index || held.attempt !== state.attempt ||
            !Number.isSafeInteger(held.attempt + 1) ||
            !await engine.discardExpiredContentInTransaction(tx, operationId, clock())) return;
        await track(tx, progressSpace);
        await saveProgress(tx, terms, localDeviceId, transferId,
          { ...held, next: 0, attempt: held.attempt + 1, lastExpiresAtMs: 0 });
      });
      return;
    }
    const expiresAtMs = Math.min(job.expiresAtMs, sender.context.expiresAtMs,
      recipient.context.expiresAtMs, clock() + packetTTL);
    if (expiresAtMs <= clock()) return;
    if (outboxState.revision === 0 && (await engine.stageContentPacket({ operationId,
      expectedRevision: 0, expiresAtMs })).status !== 'staged') return;
    if (outboxState.revision === 0 || !outboxState.accepted) {
      transport ??= await openTransport(sender);
      if (!transport || !current()) return;
      await engine.sendPending({ transport, signal });
    }
    const accepted = await engine.readContentProgress();
    if (accepted.status !== 'progress' || accepted.revision !== 1 || !accepted.accepted) return;
    const advanced = await storage.transaction(async tx => {
      if (!await liveJob(tx)) return false;
      const held = await readProgress(tx, terms, localDeviceId, transferId,
        prepared.snapshotDigest, packets.length);
      if (!held || held.next !== index || held.attempt !== state.attempt ||
          !await engine.retireAcceptedContentInTransaction(tx, operationId)) return false;
      await track(tx, progressSpace);
      await saveProgress(tx, terms, localDeviceId, transferId, { ...held, next: index + 1,
        lastExpiresAtMs: Math.max(held.lastExpiresAtMs, accepted.expiresAtMs) });
      return true;
    });
    if (!advanced) return;
    next++;
  }
}

module.exports = { dispatchPersistentOwnPreviewSend,
  readPersistentOwnPreviewSendSnapshotFromTransaction: readSnapshot };
