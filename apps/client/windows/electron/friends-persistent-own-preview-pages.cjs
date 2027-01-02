'use strict';

const { createHash } = require('node:crypto');
const { encodeOwnPreviewTransfer, readOwnPreviewTransfer } = require('./friends-own-preview-transfer.cjs');

const maxPages = 32;
const fragmentBytes = 640;
const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const operation = value => typeof value === 'string' && /^[a-f0-9]{32}$/.test(value);
const invalid = () => new Error('Invalid protected persistent preview page');
const hash = bytes => createHash('sha256').update(bytes).digest('hex');

// The signed category consent and protected transfer manifest bind the peer,
// friendship episode, complete snapshot digest and gallery. Repeating those
// fields on every encrypted page would exceed the existing 1024-byte content
// payload limit for a 12 KiB JPEG. The Relay sees none of these fields.
function page(approvalDigest, transferId, index, count, fragment) {
  if (!hex(approvalDigest) || !operation(transferId) || !Number.isSafeInteger(index) || index < 0 ||
      !Number.isSafeInteger(count) || count < 1 || count > maxPages || index >= count ||
      typeof fragment !== 'string' || fragment.length < 1) throw invalid();
  const bytes = Buffer.from(fragment, 'base64url');
  try {
    if (!bytes.length || bytes.length > fragmentBytes || bytes.toString('base64url') !== fragment) throw invalid();
  } finally { bytes.fill(0); }
  const value = { d: approvalDigest, t: transferId, i: index, n: count, f: fragment };
  if (Buffer.byteLength(JSON.stringify(value)) > 1024) throw invalid();
  return Object.freeze(value);
}

function split(record, approvalDigest, transferId) {
  const bytes = encodeOwnPreviewTransfer(record);
  try {
    const count = Math.ceil(bytes.length / fragmentBytes);
    if (!hex(approvalDigest) || !operation(transferId) || count < 1 || count > maxPages) throw invalid();
    const pages = [];
    for (let offset = 0; offset < bytes.length; offset += fragmentBytes) {
      pages.push(page(approvalDigest, transferId, pages.length, count,
        bytes.subarray(offset, offset + fragmentBytes).toString('base64url')));
    }
    return Object.freeze({ snapshotDigest: hash(bytes), pages: Object.freeze(pages) });
  } finally { bytes.fill(0); }
}

function assemble(pages, expected) {
  if (!Array.isArray(pages) || !pages.length || pages.length > maxPages ||
      !hex(expected?.approvalDigest) || !operation(expected?.transferId) || !hex(expected?.snapshotDigest)) throw invalid();
  const checked = pages.map((item, index) => {
    if (!item || Object.keys(item).join('.') !== 'd.t.i.n.f') throw invalid();
    const parsed = page(item.d, item.t, item.i, item.n, item.f);
    if (parsed.d !== expected.approvalDigest || parsed.t !== expected.transferId ||
        parsed.i !== index || parsed.n !== pages.length) throw invalid();
    return parsed;
  });
  const pieces = checked.map(item => Buffer.from(item.f, 'base64url'));
  const bytes = Buffer.concat(pieces);
  try {
    if (bytes.length > maxPages * fragmentBytes || hash(bytes) !== expected.snapshotDigest) throw invalid();
    const record = readOwnPreviewTransfer(JSON.parse(bytes.toString('utf8')), expected);
    if (!bytes.equals(Buffer.from(JSON.stringify(record)))) throw invalid();
    return record;
  } finally { bytes.fill(0); for (const piece of pieces) piece.fill(0); }
}

module.exports = { splitPersistentOwnPreviewPages: split,
  assemblePersistentOwnPreviewPages: assemble, readPersistentOwnPreviewPage: page,
  maxPersistentOwnPreviewPages: maxPages };
