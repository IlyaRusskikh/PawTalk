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

const hash = value => createHash('sha256').update(value).digest('hex');
const operation = value => hash(value).slice(0, 32);
const maxPageAttemptsPerPass = 4;

async function dispatchPersistentOwnPreviewSend({ api, storage, sender, recipient,
  terms, approvalDigest, openTransport, signal, requireCurrent, packetTTL, clock = Date.now }) {
  const outbound = readOwnDeviceSyncAuthority(sender);
  const inbound = readOwnDeviceSyncAuthority(recipient);
  if (terms?.category !== 'thumbnail' || outbound?.contentTransport !== true ||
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
  const job = jobs.find(item => item.role === 'sender' && item.messageId &&
    item.peerId === terms.peerId && item.episodeId === terms.episodeId);
  if (!job) return;
  const transferId = operation(JSON.stringify(['pawtalk-persistent-preview-transfer-v1',
    approvalDigest, job.operationId]));
  const liveJob = async tx => {
    if (!current() || !await transportCurrent(tx)) return false;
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
  const expiresAtMs = Math.min(job.expiresAtMs, sender.context.expiresAtMs,
    recipient.context.expiresAtMs, clock() + packetTTL);
  if (expiresAtMs <= clock()) return;
  const offer = { d: approvalDigest, t: transferId, s: prepared.snapshotDigest,
    n: prepared.pages.length, m: job.messageId };
  const offerEngine = createDMOwnDeviceSync({ api, storage, capability: sender, clock,
    contentOutbox: { kind: 'transfer-offer', keyId: hash('pawtalk-preview-offer:' + transferId),
      requireCurrent: current, authorizeData: liveJob, check: current,
      async capture(tx) {
        const fresh = await snapshot(tx);
        return fresh?.snapshotDigest === prepared.snapshotDigest && fresh.pages.length === prepared.pages.length
          ? offer : null;
      } } });
  const offerState = await offerEngine.readContentProgress();
  if (offerState.status !== 'progress') return;
  if (offerState.revision === 0 && (await offerEngine.stageContentPacket({
    operationId: operation('pawtalk-preview-offer:' + transferId), expectedRevision: 0, expiresAtMs
  })).status !== 'staged') return;
  let transport;
  if (current() && (offerState.revision === 0 || !offerState.accepted)) {
    transport = await openTransport(sender);
    if (!transport || !current()) return;
    await offerEngine.sendPending({ transport, signal });
  }
  // Pages must never precede the protected manifest. In particular a retry
  // response from the Relay does not establish that the offer was accepted.
  const acceptedOffer = await offerEngine.readContentProgress();
  if (acceptedOffer.status !== 'progress' || acceptedOffer.revision !== 1 ||
      acceptedOffer.accepted !== true) return;
  transport ??= await openTransport(sender);
  if (!transport || !current()) return;
  let attempts = 0;
  for (const [index, page] of prepared.pages.entries()) {
    if (attempts >= maxPageAttemptsPerPass || !current()) break;
    const name = `pawtalk-preview-page:${transferId}:${index}`;
    const engine = createDMOwnDeviceSync({ api, storage, capability: sender, clock,
      contentOutbox: { kind: 'transfer-page', keyId: hash(name), requireCurrent: current,
        authorizeData: liveJob, check: current,
        async capture(tx) {
          const fresh = await snapshot(tx);
          return fresh?.snapshotDigest === prepared.snapshotDigest &&
            JSON.stringify(fresh.pages[index]) === JSON.stringify(page) ? page : null;
        } } });
    const progress = await engine.readContentProgress();
    if (progress.status !== 'progress') break;
    if (progress.accepted && progress.revision > 0) continue;
    if (progress.revision === 0 && (await engine.stageContentPacket({
      operationId: operation(name), expectedRevision: 0, expiresAtMs
    })).status !== 'staged') break;
    const sent = await engine.sendPending({ transport, signal });
    if (sent.status !== 'relay-accepted') break;
    attempts++;
  }
}

module.exports = { dispatchPersistentOwnPreviewSend };
