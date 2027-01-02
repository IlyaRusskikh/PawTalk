'use strict';

const { createHash } = require('node:crypto');
const { readFriendsHistoryTransferRows } = require('./friends-history-transfer.cjs');

const fragmentBytes = 640;
const pagesPerSegment = 32;
const maxSegments = 128;
const maxRows = 800;
const maxSnapshotBytes = 2 * 1024 * 1024;
const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const operation = value => typeof value === 'string' && /^[a-f0-9]{32}$/.test(value);
const invalid = () => new Error('Invalid protected own-device text segment');
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const exact = (value, fields) => !!value && typeof value === 'object' && !Array.isArray(value) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));

function rows(input) {
  if (!Array.isArray(input) || !input.length || input.length > maxRows) throw invalid();
  const seen = new Set();
  const checked = [];
  for (let offset = 0; offset < input.length; offset += 25) {
    for (const row of readFriendsHistoryTransferRows(input.slice(offset, offset + 25))) {
      const key = row.direction + '.' + row.messageId;
      if (seen.has(key)) throw invalid();
      seen.add(key);
      checked.push(row);
    }
  }
  return checked;
}

function manifest(value) {
  if (!exact(value, ['v', 'd', 't', 'h', 'r', 'g', 'p']) || value.v !== 1 ||
      !hex(value.d) || !operation(value.t) || !hex(value.h) ||
      !Number.isSafeInteger(value.r) || value.r < 1 || value.r > maxRows ||
      !Number.isSafeInteger(value.g) || value.g < 1 || value.g > maxSegments ||
      !Number.isSafeInteger(value.p) || value.p < value.g ||
      value.p > value.g * pagesPerSegment || value.g !== Math.ceil(value.p / pagesPerSegment) ||
      Buffer.byteLength(JSON.stringify(value)) > 1024) throw invalid();
  return Object.freeze({ ...value });
}

function offer(value) {
  if (!exact(value, ['d', 't', 's', 'n', 'h']) || !hex(value.d) || !operation(value.t) ||
      !Number.isSafeInteger(value.s) || value.s < 0 || value.s >= maxSegments ||
      !Number.isSafeInteger(value.n) || value.n < 1 || value.n > pagesPerSegment ||
      !hex(value.h) || Buffer.byteLength(JSON.stringify(value)) > 1024) throw invalid();
  return Object.freeze({ ...value });
}

function page(value) {
  if (!exact(value, ['d', 't', 's', 'i', 'n', 'f']) || !hex(value.d) || !operation(value.t) ||
      !Number.isSafeInteger(value.s) || value.s < 0 || value.s >= maxSegments ||
      !Number.isSafeInteger(value.i) || value.i < 0 || value.i >= pagesPerSegment ||
      !Number.isSafeInteger(value.n) || value.n < 1 || value.n > pagesPerSegment || value.i >= value.n ||
      typeof value.f !== 'string' || Buffer.byteLength(JSON.stringify(value)) > 1024) throw invalid();
  const bytes = Buffer.from(value.f, 'base64url');
  try {
    if (!bytes.length || bytes.length > fragmentBytes || bytes.toString('base64url') !== value.f) throw invalid();
  } finally { bytes.fill(0); }
  return Object.freeze({ ...value });
}

function split(input, approvalDigest, transferId) {
  if (!hex(approvalDigest) || !operation(transferId)) throw invalid();
  const checked = rows(input);
  const bytes = Buffer.from(JSON.stringify(checked));
  try {
    if (bytes.length > maxSnapshotBytes) throw invalid();
    const allPages = [];
    const segments = [];
    for (let offset = 0; offset < bytes.length; offset += pagesPerSegment * fragmentBytes) {
      const segmentIndex = segments.length;
      if (segmentIndex >= maxSegments) throw invalid();
      const piece = bytes.subarray(offset, Math.min(offset + pagesPerSegment * fragmentBytes, bytes.length));
      const count = Math.ceil(piece.length / fragmentBytes);
      const segment = offer({ d: approvalDigest, t: transferId, s: segmentIndex,
        n: count, h: hash(piece) });
      segments.push(segment);
      const pages = [];
      for (let start = 0; start < piece.length; start += fragmentBytes) {
        pages.push(page({ d: approvalDigest, t: transferId, s: segmentIndex,
          i: pages.length, n: count, f: piece.subarray(start, start + fragmentBytes).toString('base64url') }));
      }
      allPages.push(Object.freeze(pages));
    }
    const head = manifest({ v: 1, d: approvalDigest, t: transferId, h: hash(bytes),
      r: checked.length, g: segments.length, p: allPages.reduce((count, items) => count + items.length, 0) });
    return Object.freeze({ manifest: head, segments: Object.freeze(segments),
      pages: Object.freeze(allPages) });
  } finally { bytes.fill(0); }
}

function assemble(input, expected) {
  const head = manifest(input?.manifest);
  if (!exact(expected, ['approvalDigest', 'transferId']) || head.d !== expected.approvalDigest ||
      head.t !== expected.transferId || !Array.isArray(input.segments) ||
      input.segments.length !== head.g || !Array.isArray(input.pages) || input.pages.length !== head.g) throw invalid();
  const chunks = [];
  let pageCount = 0;
  try {
    for (let s = 0; s < head.g; s++) {
      const segment = offer(input.segments[s]);
      const pages = input.pages[s];
      if (segment.d !== head.d || segment.t !== head.t || segment.s !== s ||
          segment.n !== (s + 1 < head.g ? pagesPerSegment : head.p - s * pagesPerSegment) ||
          !Array.isArray(pages) || pages.length !== segment.n) throw invalid();
      const pieces = [];
      let bytes;
      try {
        for (let i = 0; i < pages.length; i++) {
          const checked = page(pages[i]);
          if (checked.d !== head.d || checked.t !== head.t || checked.s !== s ||
              checked.i !== i || checked.n !== segment.n) throw invalid();
          pieces.push(Buffer.from(checked.f, 'base64url'));
        }
        bytes = Buffer.concat(pieces);
      } finally { for (const piece of pieces) piece.fill(0); }
      if (hash(bytes) !== segment.h) { bytes.fill(0); throw invalid(); }
      chunks.push(bytes);
      pageCount += pages.length;
    }
    if (pageCount !== head.p) throw invalid();
    const all = Buffer.concat(chunks);
    try {
      if (all.length > maxSnapshotBytes || hash(all) !== head.h) throw invalid();
      const parsed = rows(JSON.parse(all.toString('utf8')));
      const canonical = Buffer.from(JSON.stringify(parsed));
      try { if (parsed.length !== head.r || !all.equals(canonical)) throw invalid(); }
      finally { canonical.fill(0); }
      return Object.freeze(parsed);
    } finally { all.fill(0); }
  } finally { for (const chunk of chunks) chunk.fill(0); }
}

module.exports = { splitPersistentOwnTextSegments: split, assemblePersistentOwnTextSegments: assemble,
  readPersistentOwnTextManifest: manifest, readPersistentOwnTextSegmentOffer: offer,
  readPersistentOwnTextSegmentPage: page, maxPersistentOwnTextRows: maxRows,
  maxPersistentOwnTextSegments: maxSegments };
