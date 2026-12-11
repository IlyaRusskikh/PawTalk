'use strict';

const { createHash, createPublicKey, verify } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');

// Non-authorizing evidence. In particular, this record does not establish a
// complete set of lifecycle authors or permit shared-unpin.
const namespace = 'friends-lifecycle-journal-v1';
const domain = 'pawtalk-friends-lifecycle-closure-v1';
const maxEntries = 128;
const maxBytes = 128 * 1024;
const fields = ['profileId', 'deviceId', 'deviceKey', 'rosterHead', 'peerId', 'episodeId', 'action',
  'pairRevision', 'sequence', 'predecessor', 'changedAtMs', 'signature'];
const isId = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const isKey = value => typeof value === 'string' && /^[A-Za-z0-9_-]{43}$/.test(value) &&
  Buffer.from(value, 'base64url').toString('base64url') === value;
const exact = (value, names) => value && typeof value === 'object' && !Array.isArray(value) &&
  Object.keys(value).length === names.length && names.every(name => Object.hasOwn(value, name));

function closureFrame(entry) {
  if (!entry || ![entry.profileId, entry.deviceId, entry.rosterHead, entry.peerId, entry.episodeId].every(isId) ||
      !isKey(entry.deviceKey) || entry.profileId === entry.peerId ||
      createHash('sha256').update(Buffer.from(entry.deviceKey, 'base64url')).digest('hex') !== entry.deviceId ||
      !['remove', 'block'].includes(entry.action) || !positive(entry.pairRevision) || !positive(entry.sequence) ||
      !(entry.predecessor === null || isId(entry.predecessor)) || !positive(entry.changedAtMs)) return null;
  return signatureFrame(domain, entry.profileId, entry.deviceId, entry.deviceKey, entry.rosterHead,
    entry.peerId, entry.episodeId, entry.action, String(entry.pairRevision), String(entry.sequence),
    entry.predecessor ?? '', String(entry.changedAtMs));
}

function verifiedEntry(entry) {
  if (!exact(entry, fields) || typeof entry.signature !== 'string' ||
      !/^[A-Za-z0-9_-]{86}$/.test(entry.signature)) return false;
  const frame = closureFrame(entry);
  if (!frame) return false;
  try {
    const signature = Buffer.from(entry.signature, 'base64url');
    if (signature.length !== 64 || signature.toString('base64url') !== entry.signature) return false;
    const key = createPublicKey({ format: 'jwk', key: { kty: 'OKP', crv: 'Ed25519', x: entry.deviceKey } });
    return verify(null, frame, key, signature);
  } catch { return false; }
}

function entryDigest(entry) {
  return createHash('sha256').update(JSON.stringify(entry)).digest('hex');
}

function readEntries(bytes, profileId, deviceId, peerId) {
  if (bytes === null) return [];
  if (!Buffer.isBuffer(bytes) || bytes.length > maxBytes) return null;
  try {
    const parsed = JSON.parse(bytes.toString('utf8'));
    if (!exact(parsed, ['version', 'entries']) || parsed.version !== 1 || !Array.isArray(parsed.entries) ||
        parsed.entries.length === 0 || parsed.entries.length > maxEntries ||
        !bytes.equals(Buffer.from(JSON.stringify({ version: 1, entries: parsed.entries })))) return null;
    let predecessor = null;
    let revision = 0;
    let changedAtMs = 0;
    const episodes = new Map();
    for (let index = 0; index < parsed.entries.length; index++) {
      const entry = parsed.entries[index];
      if (!verifiedEntry(entry) || entry.profileId !== profileId || entry.deviceId !== deviceId ||
          entry.peerId !== peerId || entry.sequence !== index + 1 || entry.predecessor !== predecessor ||
          entry.pairRevision <= revision || entry.changedAtMs < changedAtMs ||
          (episodes.has(entry.episodeId) && !(episodes.get(entry.episodeId) === 'remove' && entry.action === 'block'))) return null;
      predecessor = entryDigest(entry);
      revision = entry.pairRevision;
      changedAtMs = entry.changedAtMs;
      episodes.set(entry.episodeId, entry.action);
    }
    return parsed.entries;
  } catch { return null; }
}

function journalKey(profileId, deviceId, peerId) { return `${profileId}.${deviceId}.${peerId}`; }

async function readSignedLifecycleClosuresFromTransaction(tx, { profileId, deviceId, peerId }) {
  if (![profileId, deviceId, peerId].every(isId) || profileId === peerId) return null;
  const raw = await tx.getState(namespace, journalKey(profileId, deviceId, peerId));
  try { return readEntries(raw, profileId, deviceId, peerId); }
  finally { if (Buffer.isBuffer(raw)) raw.fill(0); }
}

// The caller has already committed the exact pair transition in this same
// protected transaction. Failure to obtain a signer or a usable journal leaves
// the local closure intact but grants no positive freshness authority.
async function appendLocalSignedLifecycleClosureFromTransaction(tx, { profileId, peerId, episodeId, action,
  pairRevision, changedAtMs, sign }) {
  if (![profileId, peerId, episodeId].every(isId) || profileId === peerId ||
      !['remove', 'block'].includes(action) || !positive(pairRevision) || !positive(changedAtMs) ||
      typeof sign !== 'function') return false;
  let device;
  try { device = await sign({ profileId, peerId, episodeId, action, pairRevision, changedAtMs, preview: true }); }
  catch { return false; }
  if (!isId(device?.deviceId) || !isKey(device.deviceKey) || !isId(device.rosterHead)) return false;
  const entries = await readSignedLifecycleClosuresFromTransaction(tx, { profileId, deviceId: device.deviceId, peerId });
  if (!entries || entries.length >= maxEntries) return false;
  const predecessor = entries.length ? entryDigest(entries.at(-1)) : null;
  const candidate = { profileId, deviceId: device.deviceId, deviceKey: device.deviceKey, rosterHead: device.rosterHead,
    peerId, episodeId, action, pairRevision, sequence: entries.length + 1, predecessor, changedAtMs };
  const priorEpisode = entries.findLast(entry => entry.episodeId === episodeId);
  if ((priorEpisode && !(priorEpisode.action === 'remove' && action === 'block')) ||
      (entries.length && (pairRevision <= entries.at(-1).pairRevision || changedAtMs < entries.at(-1).changedAtMs))) return false;
  let signed;
  try { signed = await sign(candidate); }
  catch { return false; }
  const entry = { ...candidate, signature: signed?.signature };
  if (!verifiedEntry(entry) || signed?.deviceId !== candidate.deviceId || signed?.deviceKey !== candidate.deviceKey ||
      signed?.rosterHead !== candidate.rosterHead) return false;
  const bytes = Buffer.from(JSON.stringify({ version: 1, entries: [...entries, entry] }));
  try {
    if (bytes.length > maxBytes) return false;
    await tx.putState(namespace, journalKey(profileId, device.deviceId, peerId), bytes);
    return true;
  } finally { bytes.fill(0); }
}

module.exports = { appendLocalSignedLifecycleClosureFromTransaction, readSignedLifecycleClosuresFromTransaction,
  closureFrame, verifiedEntry, entryDigest };
