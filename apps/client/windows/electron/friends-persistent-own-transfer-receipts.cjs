'use strict';

const { createHash } = require('node:crypto');

const rowSpace = 'own-device-persistent-transfer-receipt';
const proofSpace = 'own-device-persistent-transfer-proof';
const indexSpace = 'own-device-persistent-transfer-receipt-index';
const scopesSpace = 'own-device-persistent-transfer-receipt-scopes';
const artifactsSpace = 'own-device-persistent-transfer-artifacts';
const maxRows = 128;
const maxScopes = 128;
const shards = '0123456789abcdef';
const artifactNamespaces = new Set([
  'own-device-persistent-text-inbox', 'own-device-persistent-text-inbox-index',
  'own-device-persistent-preview-inbox', 'own-device-persistent-preview-inbox-index',
  'own-device-persistent-interactive-inbox', 'own-device-persistent-interactive-inbox-index',
  'own-device-persistent-text-send-progress', 'own-device-persistent-preview-send-snapshot',
  'own-device-persistent-preview-send-progress', 'own-device-persistent-interactive-send-progress',
  'own-device-persistent-interactive-author-cursor',
]);
const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const transferId = value => typeof value === 'string' && /^[a-f0-9]{32}$/.test(value);
const exact = (value, fields) => !!value && typeof value === 'object' && !Array.isArray(value) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
const invalid = () => new Error('Invalid protected own-device transfer receipt');
const hash = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');

function scopeKey(scope) {
  const { terms, localDeviceId, approvalDigest, role } = scope ?? {};
  if (!['sender', 'recipient'].includes(role) || !id(localDeviceId) || !id(approvalDigest) ||
      !terms?.deviceIds?.includes(localDeviceId) ||
      ![terms.profileId, terms.relayId, terms.generationId, terms.peerId, terms.episodeId].every(id) ||
      !['text-history', 'thumbnail', 'poll', 'checklist'].includes(terms.category)) throw invalid();
  return hash(['pawtalk-own-transfer-receipt-scope-v1', terms.profileId, localDeviceId,
    terms.deviceIds, terms.relayId, terms.generationId, terms.peerId, terms.episodeId,
    terms.category, approvalDigest, role]);
}

function rowKey(scope, t) {
  if (!transferId(t)) throw invalid();
  return rowKeyAt(scopeKey(scope), t);
}
const rowKeyAt = (key, t) => hash(['pawtalk-own-transfer-receipt-row-v1', key, t]);
const shardKey = (key, shard) => hash(['pawtalk-own-transfer-receipt-index-shard-v2', key, shard]);
const artifactShardKey = (key, shard) => hash(['pawtalk-own-transfer-artifact-shard-v1', key, shard]);
const scopesKey = scope => hash(['pawtalk-own-transfer-receipt-scopes-v1',
  scope.terms.profileId, scope.localDeviceId]);

async function load(tx, namespace, key, max) {
  const raw = await tx.getState(namespace, key);
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || !raw.length || raw.length > max) throw invalid();
    const saved = JSON.parse(raw.toString('utf8'));
    if (JSON.stringify(saved) !== raw.toString('utf8')) throw invalid();
    return saved;
  } finally { raw.fill(0); }
}

async function save(tx, namespace, key, value) {
  const bytes = Buffer.from(JSON.stringify(value));
  try { await tx.putState(namespace, key, bytes); } finally { bytes.fill(0); }
}

async function indexAt(tx, key) {
  const saved = await load(tx, indexSpace, key, 16 * 1024) ?? [];
  if (!Array.isArray(saved) || saved.length > maxRows || saved.some((entry, position) =>
    !exact(entry, ['t', 'e']) || !transferId(entry.t) ||
    !Number.isSafeInteger(entry.e) || entry.e <= 0 ||
    position > 0 && saved[position - 1].t >= entry.t)) throw invalid();
  return saved;
}

async function artifactIndexAt(tx, key) {
  const rows = await load(tx, artifactsSpace, key, 24 * 1024) ?? [];
  if (!Array.isArray(rows) || rows.length > 128 || rows.some((entry, position) =>
    !exact(entry, ['n', 'k']) || !artifactNamespaces.has(entry.n) || !id(entry.k) ||
    position > 0 && `${rows[position - 1].n}:${rows[position - 1].k}` >= `${entry.n}:${entry.k}`)) throw invalid();
  return rows;
}
const index = (tx, scope, t) => indexAt(tx, shardKey(scopeKey(scope), t[0]));

async function registerAndPruneScopes(tx, scope, add) {
  const key = scopesKey(scope);
  const current = scopeKey(scope);
  const saved = await load(tx, scopesSpace, key, 16 * 1024) ?? [];
  if (!Array.isArray(saved) || saved.length > maxScopes || saved.some((entry, position) =>
    !exact(entry, ['k', 'e']) || !id(entry.k) || !Number.isSafeInteger(entry.e) ||
    entry.e <= 0 || position > 0 && saved[position - 1].k >= entry.k)) throw invalid();
  const retained = [];
  for (const entry of saved) {
    if (entry.e > scope.nowMs) { retained.push(entry); continue; }
    for (const shard of shards) {
      const key = shardKey(entry.k, shard);
      for (const row of await indexAt(tx, key)) {
        await tx.removeState(rowSpace, rowKeyAt(entry.k, row.t));
        await tx.removeState(proofSpace, rowKeyAt(entry.k, row.t));
      }
      await tx.removeState(indexSpace, key);
      const artifactKey = artifactShardKey(entry.k, shard);
      for (const artifact of await artifactIndexAt(tx, artifactKey))
        await tx.removeState(artifact.n, artifact.k);
      await tx.removeState(artifactsSpace, artifactKey);
    }
  }
  const previous = retained.find(entry => entry.k === current);
  if (previous && previous.e !== scope.terms.expiresAtMs) throw invalid();
  if (add && !previous) {
    if (scope.terms.expiresAtMs <= scope.nowMs || retained.length >= maxScopes) throw invalid();
    retained.push({ k: current, e: scope.terms.expiresAtMs });
    retained.sort((a, b) => a.k.localeCompare(b.k));
  }
  if (retained.length) await save(tx, scopesSpace, key, retained);
  else await tx.removeState(scopesSpace, key);
}

async function registerArtifact(tx, scope, namespace, key) {
  if (!artifactNamespaces.has(namespace) || !id(key)) throw invalid();
  await registerAndPruneScopes(tx, scope, true);
  const shardKey = artifactShardKey(scopeKey(scope), key[0]);
  const rows = [];
  for (const row of await artifactIndexAt(tx, shardKey)) {
    const existing = await tx.getState(row.n, row.k);
    if (existing === null) continue;
    if (!Buffer.isBuffer(existing)) throw invalid();
    existing.fill(0);
    rows.push(row);
  }
  if (rows.some(row => row.n === namespace && row.k === key)) return true;
  if (rows.length >= 128) throw invalid();
  rows.push({ n: namespace, k: key });
  rows.sort((a, b) => `${a.n}:${a.k}`.localeCompare(`${b.n}:${b.k}`));
  await save(tx, artifactsSpace, shardKey, rows);
  return true;
}

async function updateIndex(tx, scope, t, add) {
  await registerAndPruneScopes(tx, scope, add);
  if (!transferId(t)) throw invalid();
  const key = shardKey(scopeKey(scope), t[0]);
  const kept = [];
  for (const entry of await indexAt(tx, key)) {
    if (entry.t === t && add) continue;
    if (entry.e > scope.nowMs) kept.push(entry);
    else await tx.removeState(rowSpace, rowKey(scope, entry.t));
  }
  if (add) {
    if (kept.length >= maxRows) throw invalid();
    kept.push({ t, e: scope.terms.expiresAtMs });
    kept.sort((left, right) => left.t.localeCompare(right.t));
  }
  if (kept.length) await save(tx, indexSpace, key, kept);
  else await tx.removeState(indexSpace, key);
}

async function read(tx, scope, t) {
  const saved = await load(tx, rowSpace, rowKey(scope, t), 512);
  if (saved === null) return null;
  if (!exact(saved, ['version', 't', 's', 'confirmed', 'attempt', 'nextAtMs']) ||
      saved.version !== 1 || saved.t !== t || !id(saved.s) ||
      typeof saved.confirmed !== 'boolean' || !Number.isSafeInteger(saved.attempt) ||
      saved.attempt < 0 || !Number.isSafeInteger(saved.nextAtMs) || saved.nextAtMs < 0) throw invalid();
  return saved;
}

async function write(tx, scope, t, s, confirmed, resetAttempts = false) {
  if (!transferId(t) || !id(s)) throw invalid();
  const prior = await read(tx, scope, t);
  if (prior?.s !== undefined && prior.s !== s) throw invalid();
  if (!prior || resetAttempts) await updateIndex(tx, scope, t, true);
  const row = { version: 1, t, s, confirmed,
    attempt: resetAttempts ? 0 : prior?.attempt ?? 0,
    nextAtMs: resetAttempts ? 0 : prior?.nextAtMs ?? 0 };
  await save(tx, rowSpace, rowKey(scope, t), row);
  return row;
}

async function recordApplied(tx, scope, t, s) {
  if (scope.role !== 'recipient') throw invalid();
  const old = await read(tx, scope, t);
  return old ? old.s === s ? old : null : write(tx, scope, t, s, false);
}

async function recordAppliedReceipt(tx, scope, t, s) {
  if (scope.role !== 'sender') throw invalid();
  const prior = await read(tx, scope, t);
  if (prior?.s !== undefined && prior.s !== s) throw invalid();
  if (prior && prior.nextAtMs > scope.nowMs) return prior;
  return write(tx, scope, t, s, true, true);
}

async function recordInteractiveProof(tx, scope, proof) {
  if (scope.role !== 'sender' || !['poll', 'checklist'].includes(scope.terms.category) ||
      !exact(proof, ['t', 's', 'e', 'o']) || !transferId(proof.t) ||
      !id(proof.s) || !id(proof.e) || !['applied', 'duplicate', 'history-conflict', 'deleted'].includes(proof.o)) throw invalid();
  const key = rowKey(scope, proof.t);
  const old = await load(tx, proofSpace, key, 384);
  if (old) return JSON.stringify(old) === JSON.stringify(proof) ? old : null;
  await updateIndex(tx, scope, proof.t, true);
  await save(tx, proofSpace, key, proof);
  return proof;
}

async function readInteractiveProof(tx, scope, t) {
  const proof = await load(tx, proofSpace, rowKey(scope, t), 384);
  if (proof === null) return null;
  if (!exact(proof, ['t', 's', 'e', 'o']) || proof.t !== t || !id(proof.s) || !id(proof.e) ||
      !['applied', 'duplicate', 'history-conflict', 'deleted'].includes(proof.o)) throw invalid();
  return proof;
}

async function recordAck(tx, scope, t, s, replayUntilMs = scope.terms.expiresAtMs) {
  if (scope.role !== 'recipient') throw invalid();
  if (!Number.isSafeInteger(replayUntilMs) || replayUntilMs < scope.nowMs) throw invalid();
  const prior = await read(tx, scope, t);
  if (prior?.s !== s) return null;
  const saved = await write(tx, scope, t, s, true);
  const key = shardKey(scopeKey(scope), t[0]);
  const entries = await indexAt(tx, key);
  await save(tx, indexSpace, key, entries.map(entry => entry.t === t ?
    { ...entry, e: Math.min(entry.e, replayUntilMs) } : entry));
  return saved;
}

async function due(tx, scope) {
  const result = [];
  await registerAndPruneScopes(tx, scope, false);
  if (scope.terms.expiresAtMs <= scope.nowMs) return result;
  for (const shard of shards) {
    const key = shardKey(scopeKey(scope), shard);
    const retained = [];
    for (const entry of await indexAt(tx, key)) {
      if (entry.e <= scope.nowMs) {
        await tx.removeState(rowSpace, rowKey(scope, entry.t));
        await tx.removeState(proofSpace, rowKey(scope, entry.t));
        continue;
      }
      retained.push(entry);
      const row = await read(tx, scope, entry.t);
      if (row && row.nextAtMs <= scope.nowMs &&
          (scope.role === 'recipient' ? !row.confirmed : row.confirmed && row.attempt < 2)) result.push(row);
    }
    if (retained.length) await save(tx, indexSpace, key, retained);
    else await tx.removeState(indexSpace, key);
  }
  return result;
}

async function recordSent(tx, scope, t, s, packetExpiresAtMs) {
  const prior = await read(tx, scope, t);
  if (!prior || prior.s !== s || !Number.isSafeInteger(packetExpiresAtMs) ||
      packetExpiresAtMs <= 0 || packetExpiresAtMs > scope.terms.expiresAtMs ||
      (scope.role === 'recipient' ? prior.confirmed : !prior.confirmed || prior.attempt >= 2)) return null;
  const row = { ...prior, attempt: prior.attempt + 1,
    nextAtMs: Math.max(packetExpiresAtMs, scope.nowMs) };
  await save(tx, rowSpace, rowKey(scope, t), row);
  return row;
}

module.exports = { recordPersistentOwnTransferApplied: recordApplied,
  recordPersistentOwnTransferAppliedReceipt: recordAppliedReceipt,
  recordPersistentOwnTransferAck: recordAck,
  listDuePersistentOwnTransferReceipts: due,
  recordPersistentOwnTransferReceiptSent: recordSent,
  readPersistentOwnTransferReceipt: read,
  recordPersistentOwnInteractiveReceiptProof: recordInteractiveProof,
  readPersistentOwnInteractiveReceiptProof: readInteractiveProof,
  registerPersistentOwnTransferArtifact: registerArtifact };
