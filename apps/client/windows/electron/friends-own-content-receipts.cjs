'use strict';

const { createHash } = require('node:crypto');

const space = 'own-content-purpose-receipt-bucket';
const indexSpace = 'own-content-purpose-receipt-index';
const dayMs = 86_400_000;
const maxReceiptAgeMs = dayMs;
const maxBuckets = 512;
const maxPerBucket = 64;
const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const time = value => Number.isSafeInteger(value) && value > 0;
const invalid = () => new Error('Invalid protected own-content receipt');
const hash = value => createHash('sha256').update(value).digest('hex');
const key = (binding, day, shard) => hash(JSON.stringify(['pawtalk-own-content-receipts-v1', binding, day, shard]));
const indexKey = binding => hash('pawtalk-own-content-receipt-index-v1:' + binding);
const exact = (value, fields) => !!value && typeof value === 'object' && !Array.isArray(value) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));

function dayOf(expiresAtMs) { return Math.floor(expiresAtMs / dayMs); }
function location(binding, envelopeId, expiresAtMs) {
  if (![binding, envelopeId].every(id) || !time(expiresAtMs)) throw invalid();
  const day = dayOf(expiresAtMs);
  const shard = envelopeId.slice(0, 2);
  return { day, shard, key: key(binding, day, shard) };
}

async function readBucket(tx, address) {
  const raw = await tx.getState(space, address.key);
  if (raw === null) return [];
  try {
    if (!Buffer.isBuffer(raw) || !raw.length || raw.length > 16 * 1024) throw invalid();
    const saved = JSON.parse(raw.toString('utf8'));
    if (!Array.isArray(saved) || saved.length < 1 || saved.length > maxPerBucket ||
        saved.some((entry, index) => !exact(entry, ['e', 't', 'd']) || !id(entry.e) || !time(entry.t) ||
          !id(entry.d) || entry.e.slice(0, 2) !== address.shard || dayOf(entry.t) !== address.day ||
          index > 0 && saved[index - 1].e >= entry.e) ||
        JSON.stringify(saved) !== raw.toString('utf8')) throw invalid();
    return saved;
  } finally { raw.fill(0); }
}

async function readIndex(tx, binding) {
  const raw = await tx.getState(indexSpace, indexKey(binding));
  if (raw === null) return [];
  try {
    if (!Buffer.isBuffer(raw) || !raw.length || raw.length > 16 * 1024) throw invalid();
    const saved = JSON.parse(raw.toString('utf8'));
    if (!Array.isArray(saved) || saved.length < 1 || saved.length > maxBuckets ||
        saved.some((entry, index) => !exact(entry, ['day', 'shard']) ||
          !Number.isSafeInteger(entry.day) || entry.day < 0 ||
          typeof entry.shard !== 'string' || !/^[a-f0-9]{2}$/.test(entry.shard) ||
          index > 0 && (saved[index - 1].day > entry.day ||
            saved[index - 1].day === entry.day && saved[index - 1].shard >= entry.shard)) ||
        JSON.stringify(saved) !== raw.toString('utf8')) throw invalid();
    return saved;
  } finally { raw.fill(0); }
}

async function put(tx, namespace, itemKey, value) {
  const bytes = Buffer.from(JSON.stringify(value));
  try { await tx.putState(namespace, itemKey, bytes); } finally { bytes.fill(0); }
}

async function readOwnContentReceipt(tx, { binding, envelopeId, expiresAtMs, nowMs }) {
  if (!time(nowMs) || expiresAtMs <= nowMs) return null;
  const address = location(binding, envelopeId, expiresAtMs);
  const found = (await readBucket(tx, address)).find(item => item.e === envelopeId);
  if (!found) return null;
  if (found.t !== expiresAtMs) throw invalid();
  return Object.freeze({ binding, envelopeId, expiresAtMs, digest: found.d });
}

async function recordOwnContentReceipt(tx, { binding, envelopeId, expiresAtMs, digest, nowMs }) {
  if (!id(digest) || !time(nowMs) || expiresAtMs <= nowMs ||
      expiresAtMs - nowMs > maxReceiptAgeMs) throw invalid();
  const address = location(binding, envelopeId, expiresAtMs);
  const index = await readIndex(tx, binding);
  const currentDay = dayOf(nowMs);
  const retained = [];
  for (const entry of index) {
    if (entry.day < currentDay) await tx.removeState(space, key(binding, entry.day, entry.shard));
    else retained.push(entry);
  }
  const bucket = (await readBucket(tx, address)).filter(item => item.t > nowMs);
  const previous = bucket.find(item => item.e === envelopeId);
  if (previous && (previous.t !== expiresAtMs || previous.d !== digest)) throw invalid();
  if (!previous) {
    if (bucket.length >= maxPerBucket) throw invalid();
    bucket.push({ e: envelopeId, t: expiresAtMs, d: digest });
    bucket.sort((a, b) => a.e.localeCompare(b.e));
    await put(tx, space, address.key, bucket);
  }
  if (!retained.some(entry => entry.day === address.day && entry.shard === address.shard)) {
    retained.push({ day: address.day, shard: address.shard });
    retained.sort((a, b) => a.day - b.day || a.shard.localeCompare(b.shard));
  }
  if (retained.length > maxBuckets) throw invalid();
  await put(tx, indexSpace, indexKey(binding), retained);
  return previous ? 'duplicate' : 'recorded';
}

module.exports = { readOwnContentReceipt, recordOwnContentReceipt };
