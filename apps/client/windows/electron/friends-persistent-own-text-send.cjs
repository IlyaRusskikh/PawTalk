'use strict';

const { createHash } = require('node:crypto');
const { createDMOwnDeviceSync } = require('./dm-own-device-sync.cjs');
const { readOwnDeviceSyncAuthority } = require('./friends-own-device-sync-authority.cjs');
const { readCurrentPersistentOwnDeviceContentTransportFromTransaction: readTransport } =
  require('./friends-persistent-own-device-content-transport.cjs');
const { listCurrentPersistentOwnTransferJobsFromTransaction: listJobs } =
  require('./friends-persistent-own-device-transfer-gate.cjs');
const { captureFriendsHistoryTransferTextFromTransaction: captureText,
  friendsHistoryTextSnapshotDigest: snapshotDigest } = require('./friends-history-transfer.cjs');
const { splitPersistentOwnTextSegments } = require('./friends-persistent-own-text-segments.cjs');

const space = 'own-device-persistent-text-send-progress';
const hash = value => createHash('sha256').update(value).digest('hex');
const operation = value => hash(value).slice(0, 32);
const maxAttemptsPerPass = 4;
const invalid = () => new Error('Invalid protected own-device text send progress');

function packetAt(package_, index) {
  if (index === 0) return { kind: 'text-manifest', payload: package_.manifest };
  let left = index - 1;
  for (let s = 0; s < package_.segments.length; s++) {
    if (left === 0) return { kind: 'text-segment', payload: package_.segments[s] };
    left--;
    if (left < package_.pages[s].length) return { kind: 'text-page', payload: package_.pages[s][left] };
    left -= package_.pages[s].length;
  }
  return null;
}

function count(package_) { return 1 + package_.manifest.g + package_.manifest.p; }
function progressKey(terms, localDeviceId, transferId) {
  return hash(JSON.stringify(['pawtalk-own-text-send-v1', terms.profileId, localDeviceId,
    terms.relayId, terms.generationId, terms.peerId, terms.episodeId, transferId]));
}

async function readProgress(tx, key, manifestDigest, total) {
  const raw = await tx.getState(space, key);
  if (raw === null) return 0;
  try {
    if (!Buffer.isBuffer(raw) || !raw.length || raw.length > 256) throw invalid();
    const saved = JSON.parse(raw.toString('utf8'));
    if (JSON.stringify(saved) !== raw.toString('utf8') ||
        JSON.stringify(Object.keys(saved)) !== JSON.stringify(['version', 'manifestDigest', 'total', 'next']) ||
        saved.version !== 1 || saved.manifestDigest !== manifestDigest || saved.total !== total ||
        !Number.isSafeInteger(saved.next) || saved.next < 0 || saved.next > total) throw invalid();
    return saved.next;
  } finally { raw.fill(0); }
}

async function saveProgress(tx, key, manifestDigest, total, next) {
  const bytes = Buffer.from(JSON.stringify({ version: 1, manifestDigest, total, next }));
  try { await tx.putState(space, key, bytes); } finally { bytes.fill(0); }
}

async function dispatchPersistentOwnTextSend({ api, storage, sender, recipient,
  terms, approvalDigest, openTransport, signal, requireCurrent, packetTTL, clock = Date.now }) {
  const outbound = readOwnDeviceSyncAuthority(sender);
  const inbound = readOwnDeviceSyncAuthority(recipient);
  if (terms?.category !== 'text-history' || outbound?.contentTransport !== true ||
      inbound?.contentTransport !== true || sender.role !== 'sender' || recipient.role !== 'recipient' ||
      !(signal instanceof AbortSignal) || !Number.isSafeInteger(packetTTL) || packetTTL < 1) return;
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
  const jobs = await storage.transaction(async tx =>
    await transportCurrent(tx) ? listJobs(tx, scope()) : []);
  if (!current()) return;
  const job = jobs.find(item => item.role === 'sender' && item.peerId === terms.peerId &&
    item.episodeId === terms.episodeId && item.reviewedText);
  if (!job) return;
  const transferId = operation(JSON.stringify(['pawtalk-persistent-text-transfer-v1', approvalDigest, job.operationId]));
  const liveJob = async tx => {
    if (!current() || !await transportCurrent(tx)) return false;
    return (await listJobs(tx, scope())).some(item => item.operationId === job.operationId &&
      JSON.stringify(item) === JSON.stringify(job));
  };
  const capture = async tx => {
    if (!await liveJob(tx)) return null;
    const captured = await captureText(tx, { profileId: terms.profileId, peerId: terms.peerId },
      clock(), () => { if (!current()) throw invalid(); }, job.reviewedText.selectedKeys);
    if (captured?.status !== 'captured' || captured.rows.length !== job.reviewedText.rowCount ||
        snapshotDigest(captured.rows) !== job.reviewedText.snapshotDigest) return null;
    return splitPersistentOwnTextSegments(captured.rows, approvalDigest, transferId);
  };
  const prepared = await storage.transaction(capture);
  if (!prepared || !current()) return;
  const total = count(prepared);
  const key = progressKey(terms, localDeviceId, transferId);
  let next = await storage.transaction(tx => readProgress(tx, key, prepared.manifest.h, total));
  if (!Number.isSafeInteger(next) || next >= total || !current()) return;
  let transport;
  for (let attempt = 0; attempt < maxAttemptsPerPass && next < total && current(); attempt++) {
    const packet = packetAt(prepared, next);
    if (!packet) throw invalid();
    const name = `pawtalk-persistent-text:${transferId}:${next}`;
    const operationId = operation(name);
    const engine = createDMOwnDeviceSync({ api, storage, capability: sender, clock,
      contentOutbox: { kind: packet.kind, keyId: hash(name), requireCurrent: current,
        authorizeData: liveJob, check: current,
        async capture(tx) {
          const fresh = await capture(tx);
          return fresh?.manifest.h === prepared.manifest.h &&
            JSON.stringify(packetAt(fresh, next)) === JSON.stringify(packet) ? packet.payload : null;
        } } });
    const state = await engine.readContentProgress();
    if (state.status !== 'progress') return;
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
    if (accepted.status !== 'progress' || accepted.revision !== 1 || accepted.accepted !== true) return;
    const advanced = await storage.transaction(async tx => {
      if (!await liveJob(tx)) return null;
      const held = await readProgress(tx, key, prepared.manifest.h, total);
      if (held !== next) return null;
      if (!await engine.retireAcceptedContentInTransaction(tx, operationId)) return null;
      await saveProgress(tx, key, prepared.manifest.h, total, next + 1);
      return true;
    });
    if (!advanced) return;
    next++;
  }
}

module.exports = { dispatchPersistentOwnTextSend, persistentOwnTextPacketAt: packetAt };
