'use strict';

const { createHash } = require('node:crypto');
const { readPersistentOwnPreviewPage, assemblePersistentOwnPreviewPages,
  maxPersistentOwnPreviewPages } = require('./friends-persistent-own-preview-pages.cjs');
const { listCurrentPersistentOwnTransferJobsFromTransaction } =
  require('./friends-persistent-own-device-transfer-gate.cjs');
const { recordPersistentOwnTransferApplied: recordApplied,
  recordPersistentOwnTransferAck: recordAck,
  registerPersistentOwnTransferArtifact: registerArtifact } =
  require('./friends-persistent-own-transfer-receipts.cjs');

const namespace = 'own-device-persistent-preview-inbox';
const indexSpace = 'own-device-persistent-preview-inbox-index';
const shards = '0123456789abcdef';
const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const operation = value => typeof value === 'string' && /^[a-f0-9]{32}$/.test(value);
const invalid = () => new Error('Invalid protected persistent preview import');
const digest = value => createHash('sha256').update(value).digest('hex');
const exact = (value, fields) => !!value && typeof value === 'object' && !Array.isArray(value) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
const keyFor = (terms, localDeviceId, approvalDigest, transferId) => digest(JSON.stringify([
  'pawtalk-persistent-preview-inbox-v1', terms.profileId, localDeviceId, terms.relayId,
  terms.generationId, terms.deviceIds, terms.peerId, terms.episodeId,
  terms.category, approvalDigest, transferId]));

function offer(value) {
  if (!exact(value, ['d', 't', 's', 'n', 'm']) || !hex(value.d) || !operation(value.t) ||
      !hex(value.s) || !hex(value.m) || !Number.isSafeInteger(value.n) ||
      value.n < 1 || value.n > maxPersistentOwnPreviewPages) throw invalid();
  return Object.freeze({ ...value });
}

async function read(tx, key) {
  const raw = await tx.getState(namespace, key);
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || !raw.length || raw.length > 32 * 1100 + 1024) throw invalid();
    const row = JSON.parse(raw.toString('utf8'));
    if (!exact(row, ['version', 'offer', 'pages', 'complete']) || row.version !== 1 ||
        JSON.stringify(offer(row.offer)) !== JSON.stringify(row.offer) ||
        !Array.isArray(row.pages) || row.pages.length !== row.offer.n ||
        row.pages.some((page, index) => page !== null &&
          (!exact(page, ['d', 't', 'i', 'n', 'f']) ||
          JSON.stringify(readPersistentOwnPreviewPage(page.d, page.t, page.i, page.n, page.f)) !== JSON.stringify(page) ||
          page.d !== row.offer.d || page.t !== row.offer.t || page.i !== index || page.n !== row.offer.n)) ||
        typeof row.complete !== 'boolean' || row.complete && row.pages.some(page => page === null) ||
        JSON.stringify(row) !== raw.toString('utf8')) throw invalid();
    return row;
  } finally { raw.fill(0); }
}

async function save(tx, key, row) {
  const bytes = Buffer.from(JSON.stringify(row));
  try { await tx.putState(namespace, key, bytes); } finally { bytes.fill(0); }
}

async function readIndex(tx, key) {
  const raw = await tx.getState(indexSpace, key);
  if (raw === null) return [];
  try {
    if (!Buffer.isBuffer(raw) || !raw.length || raw.length > 16 * 1024) throw invalid();
    const rows = JSON.parse(raw.toString('utf8'));
    if (!Array.isArray(rows) || rows.length > 128 || rows.some((row, i) =>
      !exact(row, ['t', 'e']) || !operation(row.t) || !Number.isSafeInteger(row.e) ||
      row.e <= 0 || i > 0 && rows[i - 1].t >= row.t) ||
      JSON.stringify(rows) !== raw.toString('utf8')) throw invalid();
    return rows;
  } finally { raw.fill(0); }
}

async function saveIndex(tx, key, rows) {
  if (!rows.length) return tx.removeState(indexSpace, key);
  const bytes = Buffer.from(JSON.stringify(rows));
  try { await tx.putState(indexSpace, key, bytes); } finally { bytes.fill(0); }
}

function createPersistentOwnPreviewInbox({ storage, localDeviceId, terms, approvalDigest,
  requireCurrent, packetTTL = 0, clock = Date.now }) {
  if (terms?.category !== 'thumbnail' || !hex(localDeviceId) || !terms.deviceIds?.includes(localDeviceId) ||
      !hex(approvalDigest) || typeof requireCurrent !== 'function') throw invalid();
  const current = () => requireCurrent(terms) === true && clock() < terms.expiresAtMs;
  const indexKey = t => keyFor(terms, localDeviceId, approvalDigest, `index-${t[0]}`);
  const artifactScope = () => ({ terms, localDeviceId, approvalDigest,
    role: 'recipient', nowMs: clock() });
  const saveScoped = async (tx, key, row) => {
    await registerArtifact(tx, artifactScope(), namespace, key);
    await save(tx, key, row);
  };
  const saveShard = async (tx, key, rows) => {
    if (rows.length) await registerArtifact(tx, artifactScope(), indexSpace, key);
    await saveIndex(tx, key, rows);
  };
  const scope = () => ({ storage, terms, localDeviceId, requireCurrent, nowMs: clock() });
  async function authorized(tx, body) {
    if (!current() || !['transfer-offer', 'transfer-page', 'transfer-receipt'].includes(body.kind) ||
        body.payload?.d !== approvalDigest || body.expiresAtMs > terms.expiresAtMs ||
        body.expiresAtMs <= clock()) return false;
    const jobs = await listCurrentPersistentOwnTransferJobsFromTransaction(tx, scope());
    if (!jobs.some(job => job.role === 'recipient' && job.peerId === terms.peerId &&
        job.episodeId === terms.episodeId &&
        (body.kind !== 'transfer-offer' || !job.messageId || job.messageId === body.payload.m))) return false;
    if (body.kind === 'transfer-offer') {
      try { offer(body.payload); } catch { return false; }
    } else if (body.kind === 'transfer-page') {
      try { readPersistentOwnPreviewPage(body.payload.d, body.payload.t,
        body.payload.i, body.payload.n, body.payload.f); } catch { return false; }
    } else if (!exact(body.payload, ['d', 't', 's', 'phase']) || body.payload.phase !== 'ack' ||
        !operation(body.payload.t) || !hex(body.payload.s)) return false;
    return current();
  }
  async function apply(tx, body) {
    if (!await authorized(tx, body)) return null;
    const payload = body.payload;
    const key = keyFor(terms, localDeviceId, approvalDigest, payload.t);
    const prior = await read(tx, key);
    if (body.kind === 'transfer-receipt') {
      if (!prior?.complete || prior.offer.s !== payload.s) return null;
      const saved = await recordAck(tx, { terms, localDeviceId, approvalDigest,
        role: 'recipient', nowMs: clock() }, payload.t, payload.s,
        packetTTL > 0 ? Math.min(terms.expiresAtMs, clock() + packetTTL) : terms.expiresAtMs);
      if (saved && packetTTL > 0) {
        const index = indexKey(payload.t);
        await saveShard(tx, index, (await readIndex(tx, index)).map(row => row.t === payload.t ?
          { ...row, e: Math.min(row.e, clock() + packetTTL) } : row));
      }
      return saved && current() ? 'applied' : null;
    }
    if (body.kind === 'transfer-offer') {
      const selected = offer(payload);
      if (prior) return JSON.stringify(prior.offer) === JSON.stringify(selected) ? 'duplicate' : null;
      let selectedShard = [];
      for (const shard of shards) {
        const index = indexKey(shard);
        const retained = [];
        for (const row of await readIndex(tx, index)) {
          if (row.e > clock()) retained.push(row);
          else await tx.removeState(namespace, keyFor(terms, localDeviceId, approvalDigest, row.t));
        }
        await saveShard(tx, index, retained);
        if (shard === selected.t[0]) selectedShard = retained;
      }
      if (selectedShard.length >= 128) return null;
      selectedShard.push({ t: selected.t, e: terms.expiresAtMs });
      selectedShard.sort((a, b) => a.t.localeCompare(b.t));
      await saveShard(tx, indexKey(selected.t), selectedShard);
      await saveScoped(tx, key, { version: 1, offer: selected, pages: Array(selected.n).fill(null), complete: false });
      return current() ? 'applied' : null;
    }
    const selected = readPersistentOwnPreviewPage(payload.d, payload.t, payload.i, payload.n, payload.f);
    if (!prior || prior.offer.d !== selected.d || prior.offer.t !== selected.t ||
        prior.offer.n !== selected.n) return null;
    const jobs = await listCurrentPersistentOwnTransferJobsFromTransaction(tx, scope());
    if (!jobs.some(job => job.role === 'recipient' && job.peerId === terms.peerId &&
        job.episodeId === terms.episodeId && (!job.messageId || job.messageId === prior.offer.m))) return null;
    if (prior.pages[selected.i] !== null) {
      return JSON.stringify(prior.pages[selected.i]) === JSON.stringify(selected) ? 'duplicate' : null;
    }
    if (prior.complete) return null;
    const pages = [...prior.pages];
    pages[selected.i] = selected;
    if (pages.includes(null)) {
      await saveScoped(tx, key, { ...prior, pages });
      return current() ? 'applied' : null;
    }
    const transfer = assemblePersistentOwnPreviewPages(pages, { profileId: terms.profileId,
      peerId: terms.peerId, episodeId: terms.episodeId, direction: 'incoming',
      messageId: prior.offer.m, approvalDigest, transferId: selected.t,
      snapshotDigest: prior.offer.s });
    if (!current()) return null;
    await tx.importFriendsHistoryPreview({ profileId: terms.profileId, peerId: terms.peerId,
      episodeId: terms.episodeId, direction: 'incoming', messageId: prior.offer.m,
      transfer, requireCurrent: current });
    await recordApplied(tx, { terms, localDeviceId, approvalDigest, role: 'recipient', nowMs: clock() },
      selected.t, prior.offer.s);
    await saveScoped(tx, key, { ...prior, pages, complete: true });
    return current() ? 'applied' : null;
  }
  return Object.freeze({ authorized, apply });
}

module.exports = { createPersistentOwnPreviewInbox, readPersistentOwnPreviewOffer: offer };
