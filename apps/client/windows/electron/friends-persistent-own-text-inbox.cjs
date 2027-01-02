'use strict';

const { createHash } = require('node:crypto');
const { readPersistentOwnTextManifest: readManifest,
  readPersistentOwnTextSegmentOffer: readOffer,
  readPersistentOwnTextSegmentPage: readPage,
  assemblePersistentOwnTextSegments: assemble } = require('./friends-persistent-own-text-segments.cjs');
const { listCurrentPersistentOwnTransferJobsFromTransaction: listJobs } =
  require('./friends-persistent-own-device-transfer-gate.cjs');
const { recordPersistentOwnTransferApplied: recordApplied,
  recordPersistentOwnTransferAck: recordAck,
  registerPersistentOwnTransferArtifact: registerArtifact } =
  require('./friends-persistent-own-transfer-receipts.cjs');

const space = 'own-device-persistent-text-inbox';
const indexSpace = 'own-device-persistent-text-inbox-index';
const maxTransfers = 24;
const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const transferId = value => typeof value === 'string' && /^[a-f0-9]{32}$/.test(value);
const invalid = () => new Error('Invalid protected own-device text import');
const hash = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
const exact = (value, fields) => !!value && typeof value === 'object' && !Array.isArray(value) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));

function keyFor(terms, localDeviceId, approvalDigest, t, segment) {
  return hash(['pawtalk-persistent-text-inbox-v1', terms.profileId, localDeviceId,
    terms.deviceIds, terms.relayId, terms.generationId, terms.peerId, terms.episodeId,
    terms.category, approvalDigest, t, segment]);
}

async function readHead(tx, key) {
  const raw = await tx.getState(space, key);
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || !raw.length || raw.length > 1024) throw invalid();
    const saved = JSON.parse(raw.toString('utf8'));
    if (!exact(saved, ['version', 'manifest', 'complete']) || saved.version !== 1 ||
        JSON.stringify(readManifest(saved.manifest)) !== JSON.stringify(saved.manifest) ||
        typeof saved.complete !== 'boolean' || JSON.stringify(saved) !== raw.toString('utf8')) throw invalid();
    return saved;
  } finally { raw.fill(0); }
}

async function readSegment(tx, key) {
  const raw = await tx.getState(space, key);
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || !raw.length || raw.length > 40 * 1024) throw invalid();
    const saved = JSON.parse(raw.toString('utf8'));
    if (JSON.stringify(readOffer(saved.offer)) !== JSON.stringify(saved.offer) ||
        JSON.stringify(saved) !== raw.toString('utf8')) throw invalid();
    if (saved.version === 2) {
      if (!exact(saved, ['version', 'offer', 'digests']) || !Array.isArray(saved.digests) ||
          saved.digests.length !== saved.offer.n || saved.digests.some(value => !id(value))) throw invalid();
      return saved;
    }
    if (!exact(saved, ['version', 'offer', 'pages']) || saved.version !== 1 ||
        !Array.isArray(saved.pages) || saved.pages.length !== saved.offer.n ||
        saved.pages.some((candidate, index) => candidate !== null &&
          (JSON.stringify(readPage(candidate)) !== JSON.stringify(candidate) ||
          candidate.d !== saved.offer.d || candidate.t !== saved.offer.t ||
          candidate.s !== saved.offer.s || candidate.i !== index || candidate.n !== saved.offer.n))) throw invalid();
    return saved;
  } finally { raw.fill(0); }
}

async function save(tx, key, value) {
  const bytes = Buffer.from(JSON.stringify(value));
  try { await tx.putState(space, key, bytes); } finally { bytes.fill(0); }
}

async function readIndex(tx, key) {
  const raw = await tx.getState(indexSpace, key);
  if (raw === null) return [];
  try {
    if (!Buffer.isBuffer(raw) || !raw.length || raw.length > 4096) throw invalid();
    const saved = JSON.parse(raw.toString('utf8'));
    if (!Array.isArray(saved) || saved.length < 1 || saved.length > maxTransfers ||
        saved.some((entry, index) => !exact(entry, ['t', 'e', 'g']) || !transferId(entry.t) ||
          !Number.isSafeInteger(entry.e) || entry.e <= 0 || !Number.isSafeInteger(entry.g) ||
          entry.g < 1 || entry.g > 128 || index > 0 && saved[index - 1].t >= entry.t) ||
        JSON.stringify(saved) !== raw.toString('utf8')) throw invalid();
    return saved;
  } finally { raw.fill(0); }
}

async function saveIndex(tx, key, entries) {
  const bytes = Buffer.from(JSON.stringify(entries));
  try { await tx.putState(indexSpace, key, bytes); } finally { bytes.fill(0); }
}

function createPersistentOwnTextInbox({ storage, localDeviceId, terms, approvalDigest,
  requireCurrent, packetTTL = 0, clock = Date.now }) {
  if (terms?.category !== 'text-history' || !id(localDeviceId) || !id(approvalDigest) ||
      !terms.deviceIds?.includes(localDeviceId) || typeof requireCurrent !== 'function') throw invalid();
  const current = () => requireCurrent(terms) === true && clock() < terms.expiresAtMs;
  const scope = () => ({ storage, terms, localDeviceId, requireCurrent, nowMs: clock() });
  const headKey = t => keyFor(terms, localDeviceId, approvalDigest, t, 'manifest');
  const segmentKey = (t, s) => keyFor(terms, localDeviceId, approvalDigest, t, s);
  const indexKey = t => keyFor(terms, localDeviceId, approvalDigest, `index-${t[0]}`, 'index');
  const artifactScope = () => ({ terms, localDeviceId, approvalDigest,
    role: 'recipient', nowMs: clock() });
  const saveHead = async (tx, key, value) => {
    await registerArtifact(tx, artifactScope(), space, key);
    await save(tx, key, value);
  };
  const saveShard = async (tx, key, rows) => {
    await registerArtifact(tx, artifactScope(), indexSpace, key);
    await saveIndex(tx, key, rows);
  };
  const shards = '0123456789abcdef';

  async function authorized(tx, body) {
    if (!current() || !['text-manifest', 'text-segment', 'text-page', 'transfer-receipt'].includes(body.kind) ||
        body.payload?.d !== approvalDigest || body.expiresAtMs > terms.expiresAtMs ||
        body.expiresAtMs <= clock()) return false;
    if (!(await listJobs(tx, scope())).some(job => job.role === 'recipient' &&
        job.peerId === terms.peerId && job.episodeId === terms.episodeId)) return false;
    try {
      if (body.kind === 'text-manifest') readManifest(body.payload);
      else if (body.kind === 'text-segment') readOffer(body.payload);
      else if (body.kind === 'text-page') readPage(body.payload);
      else if (!exact(body.payload, ['d', 't', 's', 'phase']) || body.payload.phase !== 'ack' ||
          !transferId(body.payload.t) || !id(body.payload.s)) return false;
      return current();
    } catch { return false; }
  }

  async function apply(tx, body) {
    if (!await authorized(tx, body)) return null;
    const payload = body.payload;
    if (!transferId(payload.t)) return null;
    const key = headKey(payload.t);
    const head = await readHead(tx, key);
    if (body.kind === 'transfer-receipt') {
      if (!head?.complete || head.manifest.h !== payload.s) return null;
      const scoped = { terms, localDeviceId, approvalDigest, role: 'recipient', nowMs: clock() };
      const previous = await recordAck(tx, scoped, payload.t, payload.s,
        packetTTL > 0 ? Math.min(terms.expiresAtMs, clock() + packetTTL) : terms.expiresAtMs);
      if (previous && packetTTL > 0) {
        const key = indexKey(payload.t);
        const rows = await readIndex(tx, key);
        const updated = rows.map(row => row.t === payload.t ? { ...row,
          e: Math.min(row.e, clock() + packetTTL) } : row);
        await saveShard(tx, key, updated);
      }
      return previous ? 'applied' : null;
    }
    if (body.kind === 'text-manifest') {
      const selected = readManifest(payload);
      if (head) return JSON.stringify(head.manifest) === JSON.stringify(selected) ? 'duplicate' : null;
      let selectedShard = [];
      for (const shard of shards) {
        const shardKey = indexKey(shard);
        const retained = [];
        for (const entry of await readIndex(tx, shardKey)) {
          if (entry.e > clock()) { retained.push(entry); continue; }
          await tx.removeState(space, headKey(entry.t));
          for (let s = 0; s < entry.g; s++) await tx.removeState(space, segmentKey(entry.t, s));
        }
        if (retained.length) await saveShard(tx, shardKey, retained);
        else await tx.removeState(indexSpace, shardKey);
        if (shard === selected.t[0]) selectedShard = retained;
      }
      if (selectedShard.length >= maxTransfers) return null;
      selectedShard.push({ t: selected.t, e: terms.expiresAtMs, g: selected.g });
      selectedShard.sort((a, b) => a.t.localeCompare(b.t));
      await saveHead(tx, key, { version: 1, manifest: selected, complete: false });
      await saveShard(tx, indexKey(selected.t), selectedShard);
      return current() ? 'applied' : null;
    }
    if (!head || payload.s >= head.manifest.g) return null;
    const index = payload.s;
    const partKey = segmentKey(payload.t, index);
    const part = await readSegment(tx, partKey);
    if (head.complete) {
      if (body.kind === 'text-segment') return part?.version === 2 &&
        JSON.stringify(part.offer) === JSON.stringify(readOffer(payload)) ? 'duplicate' : null;
      const selected = readPage(payload);
      return part?.version === 2 && part.digests[selected.i] === hash(selected) ? 'duplicate' : null;
    }
    if (body.kind === 'text-segment') {
      const selected = readOffer(payload);
      const expectedPages = index + 1 < head.manifest.g ? 32 : head.manifest.p - index * 32;
      if (selected.n !== expectedPages) return null;
      if (part) return JSON.stringify(part.offer) === JSON.stringify(selected) ? 'duplicate' : null;
      await saveHead(tx, partKey, { version: 1, offer: selected, pages: Array(selected.n).fill(null) });
      return current() ? 'applied' : null;
    }
    const selected = readPage(payload);
    if (!part || selected.n !== part.offer.n || selected.i >= part.pages.length) return null;
    if (part.pages[selected.i] !== null) {
      return JSON.stringify(part.pages[selected.i]) === JSON.stringify(selected) ? 'duplicate' : null;
    }
    const pages = [...part.pages];
    pages[selected.i] = selected;
    await saveHead(tx, partKey, { ...part, pages });
    const segments = [];
    const allPages = [];
    for (let s = 0; s < head.manifest.g; s++) {
      const item = s === index ? { ...part, pages } : await readSegment(tx, segmentKey(payload.t, s));
      if (!item || item.pages.includes(null)) return current() ? 'applied' : null;
      segments.push(item.offer);
      allPages.push(item.pages);
    }
    const captured = assemble({ manifest: head.manifest, segments, pages: allPages },
      { approvalDigest, transferId: payload.t });
    if (!current()) return null;
    for (let offset = 0; offset < captured.length; offset += 25) {
      await tx.importFriendsHistoryText({ profileId: terms.profileId, peerId: terms.peerId,
        rows: captured.slice(offset, offset + 25) });
    }
    await saveHead(tx, key, { ...head, complete: true });
    await recordApplied(tx, { terms, localDeviceId, approvalDigest, role: 'recipient', nowMs: clock() },
      payload.t, head.manifest.h);
    for (let s = 0; s < head.manifest.g; s++) {
      await saveHead(tx, segmentKey(payload.t, s), { version: 2, offer: segments[s],
        digests: allPages[s].map(hash) });
    }
    return current() ? 'applied' : null;
  }

  return Object.freeze({ authorized, apply });
}

module.exports = { createPersistentOwnTextInbox };
