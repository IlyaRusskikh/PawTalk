'use strict';

const { createHash } = require('node:crypto');
const { createDMOwnDeviceSync } = require('./dm-own-device-sync.cjs');
const { readOwnDeviceSyncAuthority } = require('./friends-own-device-sync-authority.cjs');
const { readCurrentPersistentOwnDeviceContentTransportFromTransaction: readTransport } =
  require('./friends-persistent-own-device-content-transport.cjs');
const { listCurrentPersistentOwnTransferJobsFromTransaction: listJobs } =
  require('./friends-persistent-own-device-transfer-gate.cjs');
const { listOwnInteractiveAuthorJobsFromTransaction: listAuthors } =
  require('./friends-own-interactive-author-jobs.cjs');
const { splitPersistentOwnInteractivePages: split } =
  require('./friends-persistent-own-interactive-pages.cjs');
const { registerPersistentOwnTransferArtifact: registerArtifact } =
  require('./friends-persistent-own-transfer-receipts.cjs');

const space = 'own-device-persistent-interactive-send-progress';
const hash = value => createHash('sha256').update(value).digest('hex');
const operation = value => hash(value).slice(0, 32);
const invalid = () => new Error('Invalid protected original-author send progress');
const maxAttemptsPerPass = 4;

function progressKey(terms, localDeviceId, job) {
  return hash(JSON.stringify(['pawtalk-persistent-interactive-send-v1', terms.profileId,
    localDeviceId, terms.relayId, terms.generationId, terms.peerId, terms.episodeId,
    terms.deviceIds, terms.category, terms.nonce, terms.transportDigest,
    terms.permissionRevisions, terms.rosterHead, terms.expiresAtMs, job.operationId]));
}

async function readProgress(tx, key, digest, total) {
  const raw = await tx.getState(space, key);
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || !raw.length || raw.length > 384) throw invalid();
    const row = JSON.parse(raw.toString('utf8'));
    if (JSON.stringify(Object.keys(row)) !== JSON.stringify(['version', 'digest', 'total', 'next',
        'attempt', 'lastExpiresAtMs']) || row.version !== 2 || row.digest !== digest || row.total !== total ||
        !Number.isSafeInteger(row.next) || row.next < 0 || row.next > total ||
        !Number.isSafeInteger(row.attempt) || row.attempt < 0 ||
        !Number.isSafeInteger(row.lastExpiresAtMs) || row.lastExpiresAtMs < 0 ||
        JSON.stringify(row) !== raw.toString('utf8')) throw invalid();
    return row;
  } finally { raw.fill(0); }
}

async function saveProgress(tx, key, row) {
  const bytes = Buffer.from(JSON.stringify(row));
  try { await tx.putState(space, key, bytes); } finally { bytes.fill(0); }
}

function sameSource(source, job, localDeviceId) {
  return source?.deviceId === localDeviceId && source.eventDigest === job.bodyDigest &&
    source.originAuthorization === job.originAuthorization &&
    source.definitionDigest === job.definitionDigest &&
    source.pairRevision === job.pairRevision && source.friendSinceMs === job.friendSinceMs &&
    JSON.stringify(source.scope) === JSON.stringify(job.scope) &&
    JSON.stringify(source.body) === JSON.stringify(job.body);
}

async function dispatchPersistentOwnInteractiveSend({ api, storage, sender, recipient,
  terms, approvalDigest, openTransport, signal, requireCurrent, interactiveAuthor,
  packetTTL, clock = Date.now }) {
  const outbound = readOwnDeviceSyncAuthority(sender);
  const inbound = readOwnDeviceSyncAuthority(recipient);
  if (!['poll', 'checklist'].includes(terms?.category) || outbound?.contentTransport !== true ||
      inbound?.contentTransport !== true || sender.role !== 'sender' || recipient.role !== 'recipient' ||
      typeof interactiveAuthor?.readOriginal !== 'function' ||
      typeof interactiveAuthor?.requestFreshness !== 'function' ||
      typeof interactiveAuthor?.forStorage !== 'function' || !(signal instanceof AbortSignal) ||
      !Number.isSafeInteger(packetTTL) || packetTTL < 1) return;
  const localDeviceId = sender.deviceId;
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
  const jobs = await storage.transaction(async tx => {
    if (!await transportCurrent(tx)) return [];
    const transfers = await listJobs(tx, scope());
    if (!transfers.some(job => job.role === 'sender' && job.peerId === terms.peerId &&
        job.episodeId === terms.episodeId)) return [];
    return (await listAuthors(tx, { profileId: terms.profileId, deviceId: localDeviceId,
      nowMs: clock() })).filter(job => job.approval.consentDigest === approvalDigest &&
      job.approval.category === terms.category && job.peerId === terms.peerId &&
      job.episodeId === terms.episodeId);
  });
  if (!current()) return;
  for (const job of jobs) {
    const transferId = operation(JSON.stringify(['pawtalk-persistent-interactive-transfer-v1',
      approvalDigest, job.operationId]));
    const freshScope = () => ({ profileId: terms.profileId, peerId: terms.peerId,
      episodeId: terms.episodeId, category: terms.category,
      operationId: hash(JSON.stringify(['pawtalk-own-interactive-freshness-v1', transferId])),
      senderDeviceId: localDeviceId, recipientDeviceId: terms.deviceIds.find(id => id !== localDeviceId),
      route: { relayId: terms.relayId, generationId: terms.generationId },
      nowMs: clock(), role: 'sender' });
    await interactiveAuthor.requestFreshness({ storage, ...freshScope(), signal,
      requireCurrent: current });
    if (!current()) return;
    const liveJob = async tx => {
      if (!current() || !await transportCurrent(tx)) return false;
      const active = await listJobs(tx, scope());
      if (!active.some(item => item.role === 'sender' && item.peerId === terms.peerId &&
          item.episodeId === terms.episodeId)) return false;
      const authored = await listAuthors(tx, { profileId: terms.profileId,
        deviceId: localDeviceId, nowMs: clock() });
      return authored.some(item => item.operationId === job.operationId &&
        JSON.stringify(item) === JSON.stringify(job));
    };
    const capture = async tx => {
      if (!await liveJob(tx)) return null;
      const fence = await interactiveAuthor.forStorage(storage).authorizeEpisode(tx, freshScope());
      if (typeof fence !== 'function' || fence() !== true) return null;
      const original = await interactiveAuthor.readOriginal(tx, { storage,
        profileId: terms.profileId, deviceId: localDeviceId, peerId: terms.peerId,
        objectId: job.scope.objectId, eventId: job.body.event.id, requireCurrent: current });
      return sameSource(original, job, localDeviceId) && fence() && current()
        ? split(job, approvalDigest, transferId) : null;
    };
    const prepared = await storage.transaction(capture);
    if (!prepared) continue;
    const packets = [{ kind: 'interactive-manifest', payload: prepared.manifest },
      ...prepared.pages.map(page => ({ kind: 'interactive-page', payload: page }))];
    const key = progressKey(terms, localDeviceId, job);
    const saveTrackedProgress = async (tx, row) => {
      await registerArtifact(tx, { terms, localDeviceId, approvalDigest,
        role: 'sender', nowMs: clock() }, space, key);
      await saveProgress(tx, key, row);
    };
    let progress = await storage.transaction(async tx => {
      const old = await readProgress(tx, key, prepared.manifest.s, packets.length);
      if (old) return old;
      if (!await liveJob(tx)) return null;
      const initial = { version: 2, digest: prepared.manifest.s, total: packets.length,
        next: 0, attempt: 0, lastExpiresAtMs: 0 };
      await saveTrackedProgress(tx, initial);
      return initial;
    });
    if (!progress) continue;
    if (progress.next === packets.length) {
      if (progress.lastExpiresAtMs > clock() || !Number.isSafeInteger(progress.attempt + 1)) continue;
      progress = await storage.transaction(async tx => {
        if (!await liveJob(tx)) return null;
        const held = await readProgress(tx, key, prepared.manifest.s, packets.length);
        if (!held || JSON.stringify(held) !== JSON.stringify(progress)) return null;
        const reset = { ...held, next: 0, attempt: held.attempt + 1, lastExpiresAtMs: 0 };
        await saveTrackedProgress(tx, reset);
        return reset;
      });
      if (!progress) continue;
    }
    let next = progress.next;
    let transport;
    for (let attempt = 0; attempt < maxAttemptsPerPass && next < packets.length && current(); attempt++) {
      const index = next;
      const packet = packets[index];
      const name = `pawtalk-persistent-interactive:${transferId}:${progress.attempt}:${index}`;
      const operationId = operation(name);
      const fences = new WeakMap();
      const checked = async tx => {
        const fresh = await capture(tx);
        if (!fresh || JSON.stringify([fresh.manifest, ...fresh.pages][index]) !==
            JSON.stringify(packet.payload)) return null;
        const fence = await interactiveAuthor.forStorage(storage).authorizeEpisode(tx, freshScope());
        if (typeof fence !== 'function' || !fence()) return null;
        fences.set(tx, fence);
        return packet.payload;
      };
      const engine = createDMOwnDeviceSync({ api, storage, capability: sender, clock,
        contentOutbox: { kind: packet.kind, keyId: hash(name), requireCurrent: current,
          authorizeData: async tx => await liveJob(tx) && await checked(tx) !== null,
          check: tx => fences.get(tx)?.() === true && current(), capture: checked } });
      const state = await engine.readContentProgress();
      if (state.status !== 'progress') return;
      if (state.revision === 1 && !state.accepted && state.expiresAtMs <= clock()) {
        await storage.transaction(async tx => {
          if (!await liveJob(tx)) return;
          const held = await readProgress(tx, key, prepared.manifest.s, packets.length);
          if (!held || held.next !== index || held.attempt !== progress.attempt ||
              !Number.isSafeInteger(held.attempt + 1) ||
              !await engine.discardExpiredContentInTransaction(tx, operationId, clock())) return;
          await saveTrackedProgress(tx, { ...held, next: 0, attempt: held.attempt + 1,
            lastExpiresAtMs: 0 });
        });
        return;
      }
      const expiresAtMs = Math.min(job.expiresAtMs, sender.context.expiresAtMs,
        recipient.context.expiresAtMs, clock() + packetTTL);
      if (expiresAtMs <= clock()) return;
      if (state.revision === 0 && (await engine.stageContentPacket({ operationId,
        expectedRevision: 0, expiresAtMs })).status !== 'staged') return;
      if (state.revision === 0 || !state.accepted) {
        transport ??= await openTransport(sender);
        if (!transport || !current()) return;
        await engine.sendPending({ transport, signal });
      }
      const accepted = await engine.readContentProgress();
      if (accepted.status !== 'progress' || accepted.revision !== 1 || !accepted.accepted) return;
      const advanced = await storage.transaction(async tx => {
        const held = await readProgress(tx, key, prepared.manifest.s, packets.length);
        if (!await liveJob(tx) || !held || held.next !== index || held.attempt !== progress.attempt ||
            !await engine.retireAcceptedContentInTransaction(tx, operationId)) return false;
        await saveTrackedProgress(tx, { ...held, next: index + 1,
          lastExpiresAtMs: Math.max(held.lastExpiresAtMs, accepted.expiresAtMs) });
        return true;
      });
      if (!advanced) return;
      next++;
    }
    return;
  }
}

module.exports = { dispatchPersistentOwnInteractiveSend };
