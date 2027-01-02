'use strict';

const { createHash } = require('node:crypto');
const { readPersistentOwnTransferApprovalFromTransaction: readApproval,
  listCurrentPersistentOwnTransferJobsFromTransaction: listJobs } =
  require('./friends-persistent-own-device-transfer-gate.cjs');
const { enqueueOwnInteractiveAuthorJobFromTransaction: enqueue,
  readCompletedOriginalFromTransaction: completed } =
  require('./friends-own-interactive-author-jobs.cjs');
const { registerPersistentOwnTransferArtifact: registerArtifact } =
  require('./friends-persistent-own-transfer-receipts.cjs');

const space = 'own-device-persistent-interactive-author-cursor';
const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const invalid = () => new Error('Invalid protected persistent interactive author cursor');
const keyFor = (terms, localDeviceId) => createHash('sha256').update(JSON.stringify([
  'pawtalk-persistent-interactive-author-cursor-v1', terms.profileId, localDeviceId,
  terms.deviceIds, terms.relayId, terms.generationId, terms.peerId, terms.episodeId,
  terms.category, terms.nonce, terms.transportDigest, terms.permissionRevisions,
  terms.rosterHead, terms.expiresAtMs])).digest('hex');

async function readCursor(tx, key) {
  const raw = await tx.getState(space, key);
  if (raw === null) return 0;
  try {
    if (!Buffer.isBuffer(raw) || !raw.length || raw.length > 64) throw invalid();
    const saved = JSON.parse(raw.toString('utf8'));
    if (JSON.stringify(Object.keys(saved)) !== JSON.stringify(['version', 'cursor']) ||
        saved.version !== 1 || !Number.isSafeInteger(saved.cursor) || saved.cursor < 0 ||
        JSON.stringify(saved) !== raw.toString('utf8')) throw invalid();
    return saved.cursor;
  } finally { raw.fill(0); }
}

async function saveCursor(tx, key, cursor) {
  const bytes = Buffer.from(JSON.stringify({ version: 1, cursor }));
  try { await tx.putState(space, key, bytes); } finally { bytes.fill(0); }
}

// Scan only the stock original-author index. The selected E was already
// committed with its original protected source; a sibling-imported journal
// entry cannot appear in this index. The cursor and resulting jobs commit in
// the same protected transaction, so a crash repeats the exact scan.
async function scanPersistentOwnInteractiveAuthors({ storage, terms, localDeviceId,
  approvalDigest, requireCurrent, readOriginals, clock = Date.now }) {
  if (!['poll', 'checklist'].includes(terms?.category) || !id(localDeviceId) || !id(approvalDigest) ||
      !terms.deviceIds?.includes(localDeviceId) || typeof readOriginals !== 'function' ||
      typeof requireCurrent !== 'function') return 0;
  const current = () => requireCurrent(terms) === true && clock() < terms.expiresAtMs;
  if (!current()) return 0;
  return storage.transaction(async tx => {
    const scope = { storage, terms, localDeviceId, requireCurrent, nowMs: clock() };
    const selected = (await listJobs(tx, scope)).find(job => job.role === 'sender' &&
      job.peerId === terms.peerId && job.episodeId === terms.episodeId);
    const approval = selected && await readApproval(tx, scope);
    if (!approval || !current()) return 0;
    const key = keyFor(terms, localDeviceId);
    const prior = await readCursor(tx, key);
    const page = await readOriginals(tx, { storage, profileId: terms.profileId,
      deviceId: localDeviceId, peerId: terms.peerId, category: terms.category,
      after: prior, limit: 8, requireCurrent: current });
    if (!page || !Number.isSafeInteger(page.cursor) || page.cursor < prior ||
        !Array.isArray(page.sources) || page.sources.length > 8 || !current()) return 0;
    let queued = 0;
    for (const entry of page.sources) {
      if (!Number.isSafeInteger(entry.index) || entry.index <= prior || entry.index > page.cursor ||
          entry.source?.scope?.peerId !== terms.peerId ||
          !entry.source?.body?.event?.type?.startsWith(`${terms.category}.`)) throw invalid();
      const source = entry.source;
      const old = await completed(tx, { profileId: terms.profileId, deviceId: localDeviceId,
        peerDeviceId: terms.deviceIds.find(id => id !== localDeviceId), peerId: terms.peerId,
        episodeId: terms.episodeId, eventId: source.body.event.id });
      if (old !== null) {
        if (old !== source.eventDigest) throw invalid();
        continue;
      }
      const requireConsent = async innerTx => current() &&
        JSON.stringify(await readApproval(innerTx, { ...scope, nowMs: clock() })) === JSON.stringify(approval);
      const result = await enqueue(tx, { storage, approval, scope: source.scope, body: source.body,
        episodeId: terms.episodeId, originAuthorization: source.originAuthorization,
        definitionDigest: source.definitionDigest, pairRevision: source.pairRevision,
        friendSinceMs: source.friendSinceMs, nowMs: clock(), requireConsent });
      if (result) queued++;
    }
    if (!current() || !await readApproval(tx, { ...scope, nowMs: clock() })) return 0;
    if (page.cursor > prior) {
      await registerArtifact(tx, { terms, localDeviceId, approvalDigest,
        role: 'sender', nowMs: clock() }, space, key);
      await saveCursor(tx, key, page.cursor);
    }
    return queued;
  }, current);
}

module.exports = { scanPersistentOwnInteractiveAuthors };
