'use strict';

const { createHash } = require('node:crypto');
const { readPersistentOwnInteractiveManifest: readManifest,
  readPersistentOwnInteractivePage: readPage,
  assemblePersistentOwnInteractivePages: assemble } =
  require('./friends-persistent-own-interactive-pages.cjs');
const { readPersistentOwnTransferApprovalFromTransaction: readApproval,
  listCurrentPersistentOwnTransferJobsFromTransaction: listJobs } =
  require('./friends-persistent-own-device-transfer-gate.cjs');
const { createOwnInteractiveAuthorImporter } = require('./friends-own-interactive-author-import.cjs');
const { recordPersistentOwnTransferApplied: recordApplied,
  recordPersistentOwnTransferAck: recordAck,
  listDuePersistentOwnTransferReceipts: due,
  registerPersistentOwnTransferArtifact: registerArtifact } =
  require('./friends-persistent-own-transfer-receipts.cjs');

const space = 'own-device-persistent-interactive-inbox';
const indexSpace = 'own-device-persistent-interactive-inbox-index';
const maxTransfers = 128;
const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const transferId = value => typeof value === 'string' && /^[a-f0-9]{32}$/.test(value);
const invalid = () => new Error('Invalid protected original-author inbox');
const exact = (value, fields) => !!value && typeof value === 'object' && !Array.isArray(value) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
const hash = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
const outcomes = new Set(['applied', 'duplicate', 'history-conflict', 'deleted']);

function keyFor(terms, localDeviceId, approvalDigest, t) {
  return hash(['pawtalk-persistent-interactive-inbox-v1', terms.profileId, localDeviceId,
    terms.deviceIds, terms.relayId, terms.generationId, terms.peerId,
    terms.episodeId, terms.category, approvalDigest, t]);
}

async function load(tx, namespace, key, max) {
  const raw = await tx.getState(namespace, key);
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || !raw.length || raw.length > max) throw invalid();
    const row = JSON.parse(raw.toString('utf8'));
    if (JSON.stringify(row) !== raw.toString('utf8')) throw invalid();
    return row;
  } finally { raw.fill(0); }
}

async function save(tx, namespace, key, value) {
  const bytes = Buffer.from(JSON.stringify(value));
  try { await tx.putState(namespace, key, bytes); } finally { bytes.fill(0); }
}

function readHead(row) {
  if (!exact(row, ['version', 'manifest', 'pages', 'outcome', 'receiptAccepted']) || row.version !== 1 ||
      JSON.stringify(readManifest(row.manifest)) !== JSON.stringify(row.manifest) ||
      !Array.isArray(row.pages) || row.pages.length !== row.manifest.n ||
      (row.pages ?? []).some((candidate, index) => candidate !== null &&
        (JSON.stringify(readPage(candidate)) !== JSON.stringify(candidate) ||
        candidate.d !== row.manifest.d || candidate.t !== row.manifest.t ||
        candidate.i !== index || candidate.n !== row.manifest.n)) ||
      !(row.outcome === null || outcomes.has(row.outcome)) ||
      (row.outcome !== null && row.pages?.includes(null)) || typeof row.receiptAccepted !== 'boolean' ||
      (row.receiptAccepted && row.outcome === null)) throw invalid();
  return row;
}

function readIndex(row) {
  if (!Array.isArray(row) || row.length > maxTransfers || row.some((item, index) =>
    !exact(item, ['t', 'e']) || !transferId(item.t) ||
    !Number.isSafeInteger(item.e) || item.e <= 0 ||
    index > 0 && row[index - 1].t >= item.t)) throw invalid();
  return row;
}

function receipt(row) {
  if (!row?.outcome) return null;
  return { d: row.manifest.d, t: row.manifest.t, s: row.manifest.s,
    e: row.manifest.e, o: row.outcome };
}

function createPersistentOwnInteractiveInbox({ storage, localDeviceId, terms, approvalDigest,
  requireCurrent, interactiveAuthor, packetTTL = 0, clock = Date.now }) {
  if (!['poll', 'checklist'].includes(terms?.category) || !id(localDeviceId) ||
      !terms.deviceIds?.includes(localDeviceId) || !id(approvalDigest) ||
      typeof requireCurrent !== 'function' || typeof interactiveAuthor?.forStorage !== 'function' ||
      !interactiveAuthor.limits) throw invalid();
  const current = () => requireCurrent(terms) === true && clock() < terms.expiresAtMs;
  const scope = () => ({ storage, terms, localDeviceId, requireCurrent, nowMs: clock() });
  const shards = '0123456789abcdef';
  const indexKey = t => keyFor(terms, localDeviceId, approvalDigest, `index-${t[0]}`);
  const key = t => keyFor(terms, localDeviceId, approvalDigest, t);
  const artifactScope = () => ({ terms, localDeviceId, approvalDigest,
    role: 'recipient', nowMs: clock() });
  const saveScoped = async (tx, namespace, key, value) => {
    await registerArtifact(tx, artifactScope(), namespace, key);
    await save(tx, namespace, key, value);
  };
  const freshness = t => ({ profileId: terms.profileId, peerId: terms.peerId,
    episodeId: terms.episodeId, category: terms.category,
    operationId: createHash('sha256').update(JSON.stringify(['pawtalk-own-interactive-freshness-v1', t])).digest('hex'),
    senderDeviceId: terms.deviceIds.find(id => id !== localDeviceId), recipientDeviceId: localDeviceId,
    route: { relayId: terms.relayId, generationId: terms.generationId },
    nowMs: clock(), role: 'recipient' });
  const receiptScope = () => ({ terms, localDeviceId, approvalDigest,
    role: 'recipient', nowMs: clock() });

  async function index(tx, shard) { return readIndex(await load(tx, indexSpace,
    indexKey(shard), 16 * 1024) ?? []); }
  async function allIndex(tx) {
    const result = [];
    for (const shard of shards) result.push(...await index(tx, shard));
    return result;
  }
  async function head(tx, t) {
    const row = await load(tx, space, key(t), 40 * 1024);
    return row ? readHead(row) : null;
  }
  async function recipientJob(tx) {
    return (await listJobs(tx, scope())).find(job => job.role === 'recipient' &&
      job.peerId === terms.peerId && job.episodeId === terms.episodeId);
  }
  async function authorized(tx, body) {
    if (!current() || !['interactive-manifest', 'interactive-page', 'transfer-receipt'].includes(body.kind) ||
        body.payload?.d !== approvalDigest || body.expiresAtMs > terms.expiresAtMs ||
        body.expiresAtMs <= clock() ||
        !await recipientJob(tx)) return false;
    try {
      if (body.kind === 'interactive-manifest') readManifest(body.payload);
      else if (body.kind === 'interactive-page') readPage(body.payload);
      else if (!exact(body.payload, ['d', 't', 's', 'phase']) ||
          body.payload.phase !== 'ack' || !transferId(body.payload.t) || !id(body.payload.s)) return false;
    }
    catch { return false; }
    return current();
  }
  async function apply(tx, body) {
    if (!await authorized(tx, body)) return null;
    const payload = body.payload;
    if (!transferId(payload.t)) return null;
    const previous = await head(tx, payload.t);
    if (body.kind === 'transfer-receipt') {
      if (!previous?.outcome || previous.manifest.s !== payload.s) return null;
      const saved = await recordAck(tx, receiptScope(), payload.t, payload.s,
        packetTTL > 0 ? Math.min(terms.expiresAtMs, clock() + packetTTL) : terms.expiresAtMs);
      if (!saved) return null;
      if (packetTTL > 0) {
        const currentIndex = await index(tx, payload.t[0]);
        await saveScoped(tx, indexSpace, indexKey(payload.t), currentIndex.map(entry => entry.t === payload.t ?
          { ...entry, e: Math.min(entry.e, clock() + packetTTL) } : entry));
      }
      if (!previous.receiptAccepted) await saveScoped(tx, space, key(payload.t),
        { ...previous, receiptAccepted: true });
      return current() ? 'applied' : null;
    }
    if (body.kind === 'interactive-manifest') {
      const selected = readManifest(payload);
      if (previous) return JSON.stringify(previous.manifest) === JSON.stringify(selected) ? 'duplicate' : null;
      let selectedShard = [];
      for (const shard of shards) {
        const retained = [];
        for (const entry of await index(tx, shard)) {
          if (entry.e > clock()) { retained.push(entry); continue; }
          await tx.removeState(space, key(entry.t));
        }
        if (retained.length) await saveScoped(tx, indexSpace, indexKey(shard), retained);
        else await tx.removeState(indexSpace, indexKey(shard));
        if (shard === selected.t[0]) selectedShard = retained;
      }
      if (selectedShard.length >= maxTransfers) return null;
      selectedShard.push({ t: selected.t, e: terms.expiresAtMs });
      selectedShard.sort((a, b) => a.t.localeCompare(b.t));
      await saveScoped(tx, space, key(selected.t), { version: 1, manifest: selected,
        pages: Array(selected.n).fill(null), outcome: null, receiptAccepted: false });
      await saveScoped(tx, indexSpace, indexKey(selected.t), selectedShard);
      return current() ? 'applied' : null;
    }
    const selected = readPage(payload);
    if (!previous || previous.manifest.d !== selected.d ||
        previous.manifest.t !== selected.t || previous.manifest.n !== selected.n) return null;
    if (previous.pages[selected.i] !== null &&
        JSON.stringify(previous.pages[selected.i]) !== JSON.stringify(selected)) return null;
    if (previous.outcome !== null) return previous.pages[selected.i] !== null ? 'duplicate' : null;
    // A verified lifecycle challenge is bound to the exact original-author
    // transfer before any part of it is acknowledged to the Relay.
    const fence = await interactiveAuthor.forStorage(storage).authorizeEpisode(tx, freshness(selected.t));
    if (typeof fence !== 'function' || !fence() || !current()) return null;
    const pages = [...previous.pages];
    pages[selected.i] = selected;
    if (pages.includes(null)) {
      await saveScoped(tx, space, key(selected.t), { ...previous, pages });
      return fence() && current() ? 'applied' : null;
    }
    const job = assemble({ manifest: previous.manifest, pages }, approvalDigest, selected.t);
    const approval = await readApproval(tx, scope());
    const acceptedJob = await recipientJob(tx);
    if (!approval || !acceptedJob || job.peerId !== terms.peerId ||
        job.episodeId !== terms.episodeId || job.approval.consentDigest !== approvalDigest ||
        !fence() || !current()) return null;
    const importer = createOwnInteractiveAuthorImporter({ storage, profileId: terms.profileId,
      limits: interactiveAuthor.limits, requireCurrent: current, resolveObject: () => null });
    const outcome = await importer.apply(tx, job, { approval,
      accepted: { job: acceptedJob, eventId: job.body.event.id, transferId: selected.t },
      authorDeviceId: terms.deviceIds.find(id => id !== localDeviceId), nowMs: clock(),
      current: () => fence() && current() });
    if (!outcomes.has(outcome) || !fence() || !current()) return null;
    await recordApplied(tx, receiptScope(), selected.t, previous.manifest.s);
    await saveScoped(tx, space, key(selected.t), { ...previous, pages, outcome, receiptAccepted: false });
    return fence() && current() ? 'applied' : null;
  }

  async function pendingTransfers(tx) {
    if (!current()) return [];
    const pending = [];
    for (const entry of await allIndex(tx)) {
      const row = await head(tx, entry.t);
      if (row && !row.outcome) pending.push(entry.t);
    }
    return pending;
  }

  async function pendingReceipts(tx) {
    if (!current()) return [];
    const pending = [];
    for (const entry of await due(tx, receiptScope())) {
      const row = await head(tx, entry.t);
      if (row && row.outcome && !row.receiptAccepted && row.manifest.s === entry.s)
        pending.push({ ...receipt(row), attempt: entry.attempt });
    }
    return pending;
  }

  async function markReceiptSent(tx, expected, expiresAtMs) {
    if (!current()) return false;
    const row = await head(tx, expected.t);
    const { attempt, ...selected } = expected;
    if (!row || row.receiptAccepted ||
        JSON.stringify(receipt(row)) !== JSON.stringify(selected)) return false;
    const { recordPersistentOwnTransferReceiptSent: recordSent } =
      require('./friends-persistent-own-transfer-receipts.cjs');
    return !!await recordSent(tx, receiptScope(), expected.t, expected.s, expiresAtMs) && current();
  }

  return Object.freeze({ authorized, apply, pendingTransfers, pendingReceipts,
    markReceiptSent, freshness });
}

module.exports = { createPersistentOwnInteractiveInbox };
