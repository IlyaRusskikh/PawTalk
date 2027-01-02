'use strict';

const { createHash } = require('node:crypto');

const maxPages = 32;
const pageBytes = 576;
const maxSerializedBytes = maxPages * pageBytes;
const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const transferId = value => typeof value === 'string' && /^[a-f0-9]{32}$/.test(value);
const invalid = () => new Error('Invalid protected original-author interactive segment');
const exact = (value, fields) => !!value && typeof value === 'object' && !Array.isArray(value) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
const sha = bytes => createHash('sha256').update(bytes).digest('hex');

function manifest(value) {
  if (!exact(value, ['d', 't', 's', 'e', 'n']) || ![value.d, value.s, value.e].every(id) ||
      !transferId(value.t) || !Number.isSafeInteger(value.n) || value.n < 1 || value.n > maxPages) throw invalid();
  return Object.freeze({ ...value });
}

function page(value) {
  if (!exact(value, ['d', 't', 'i', 'n', 'f']) || !id(value.d) || !transferId(value.t) ||
      !Number.isSafeInteger(value.i) || !Number.isSafeInteger(value.n) || value.n < 1 ||
      value.n > maxPages || value.i < 0 || value.i >= value.n || typeof value.f !== 'string' ||
      value.f.length < 1 || value.f.length > pageBytes * 4 / 3) throw invalid();
  const fragment = Buffer.from(value.f, 'base64');
  if (!fragment.length || fragment.length > pageBytes || fragment.toString('base64') !== value.f ||
      Buffer.byteLength(JSON.stringify(value)) > 1024) throw invalid();
  return Object.freeze({ ...value });
}

function split(job, approvalDigest, t) {
  if (!id(approvalDigest) || !transferId(t) || !id(job?.body?.event?.id)) throw invalid();
  const bytes = Buffer.from(JSON.stringify(job));
  try {
    if (!bytes.length || bytes.length > maxSerializedBytes) throw invalid();
    const n = Math.ceil(bytes.length / pageBytes);
    const result = [];
    for (let i = 0; i < n; i++) result.push(page({ d: approvalDigest, t, i, n,
      f: bytes.subarray(i * pageBytes, (i + 1) * pageBytes).toString('base64') }));
    return Object.freeze({ manifest: manifest({ d: approvalDigest, t, s: sha(bytes),
      e: job.body.event.id, n }), pages: Object.freeze(result) });
  } finally { bytes.fill(0); }
}

function assemble(input, approvalDigest, t) {
  const head = manifest(input?.manifest);
  if (head.d !== approvalDigest || head.t !== t || !Array.isArray(input.pages) ||
      input.pages.length !== head.n) throw invalid();
  const pieces = input.pages.map((candidate, index) => {
    const accepted = page(candidate);
    if (accepted.d !== head.d || accepted.t !== t || accepted.i !== index || accepted.n !== head.n) throw invalid();
    return Buffer.from(accepted.f, 'base64');
  });
  const bytes = Buffer.concat(pieces);
  try {
    if (sha(bytes) !== head.s) throw invalid();
    const parsed = JSON.parse(bytes.toString('utf8'));
    if (!exact(parsed, ['approval', 'peerId', 'episodeId', 'scope', 'body', 'originAuthorization',
      'definitionDigest', 'pairRevision', 'friendSinceMs', 'bodyDigest', 'operationId', 'createdAtMs',
      'expiresAtMs']) || parsed.body?.event?.id !== head.e ||
        JSON.stringify(parsed) !== bytes.toString('utf8')) throw invalid();
    return parsed;
  } finally { bytes.fill(0); pieces.forEach(piece => piece.fill(0)); }
}

module.exports = { splitPersistentOwnInteractivePages: split,
  readPersistentOwnInteractiveManifest: manifest, readPersistentOwnInteractivePage: page,
  assemblePersistentOwnInteractivePages: assemble, maxPersistentOwnInteractivePages: maxPages };
