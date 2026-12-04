'use strict';

const { createHash } = require('node:crypto');
const { inspectImage } = require('../../../../shared/image.mjs');
const { decodeDMFileEnvelope, readDMFileEnvelopeCandidate } = require('./dm-file-envelope.cjs');

const version = 5;
const maxDMFilePreviewEnvelopeBytes = 32 * 1024;
const maxDMFilePreviewJPEGBytes = 12 * 1024;
const maxDMFilePreviewEdge = 288;
const maxEncodedJPEGBytes = 4 * Math.ceil(maxDMFilePreviewJPEGBytes / 3);
const digest = value => createHash('sha256').update(value).digest('hex');
const invalid = () => Object.assign(new Error('Friends attachment preview binding or format mismatch'),
  { code: 'DM_FILE_PREVIEW_ENVELOPE_INVALID' });

function readPreview(jpeg, original) {
  if (!Buffer.isBuffer(jpeg) || jpeg.length < 4 || jpeg.length > maxDMFilePreviewJPEGBytes ||
      jpeg.at(-2) !== 0xff || jpeg.at(-1) !== 0xd9) throw invalid();
  const image = inspectImage(jpeg);
  if (image?.mime !== 'image/jpeg' || Math.max(image.width, image.height) > maxDMFilePreviewEdge) throw invalid();
  return Object.freeze({ mediaType: image.mime, width: image.width, height: image.height, byteLength: jpeg.length,
    digest: digest(jpeg), originalEnvelopeDigest: digest(original), bytes: jpeg.toString('base64') });
}

function wireEnvelope(original, preview) {
  return Buffer.from(JSON.stringify({ ...original, version, preview }));
}

// Qualified callers supply the exact prepared legacy plaintext, with a binding
// already selected independently. A later transport alias never enters this digest.
function encodeDMFilePreviewEnvelope(address, original, expected, jpeg) {
  const attachment = decodeDMFileEnvelope(address, original, expected);
  if (!['image', 'video'].includes(attachment.manifest.file.kind)) throw invalid();
  const bytes = wireEnvelope(JSON.parse(original), readPreview(jpeg, original));
  if (bytes.length > maxDMFilePreviewEnvelopeBytes) {
    bytes.fill(0);
    throw invalid();
  }
  return bytes;
}

function readEnvelope(bytes, readOriginal) {
  if (!Buffer.isBuffer(bytes) || !bytes.length || bytes.length > maxDMFilePreviewEnvelopeBytes) throw invalid();
  let decoded;
  try { decoded = JSON.parse(bytes.toString('utf8')); } catch { throw invalid(); }
  if (decoded?.version !== version || typeof decoded.preview?.bytes !== 'string' ||
      !decoded.preview.bytes.length || decoded.preview.bytes.length > maxEncodedJPEGBytes) throw invalid();
  const { preview: suppliedPreview, ...payload } = decoded;
  const original = Buffer.from(JSON.stringify({ ...payload, version: Object.hasOwn(payload, 'group') ? 4 : 3 }));
  const jpeg = Buffer.from(suppliedPreview.bytes, 'base64');
  try {
    const attachment = readOriginal(original);
    if (!['image', 'video'].includes(attachment.manifest.file.kind)) throw invalid();
    const preview = readPreview(jpeg, original);
    const canonical = wireEnvelope(payload, preview);
    try {
      if (!canonical.equals(bytes)) throw invalid();
      return Object.freeze({ ...attachment, preview });
    } finally {
      canonical.fill(0);
    }
  } finally {
    jpeg.fill(0);
    original.fill(0);
  }
}

// The packet must already have been authenticated by the addressed Signal session.
// Header inspection bounds subsequent decode. Complete JPEG validation belongs to the isolated decoder.
function decodeDMFilePreviewEnvelope(address, bytes, expected) {
  return readEnvelope(bytes, original => decodeDMFileEnvelope(address, original, expected));
}

// This result may locate an object on the pinned Relay, where the exact
// reference must still be confirmed before exposing or downloading anything.
function readDMFilePreviewEnvelopeCandidate(address, bytes, routeScope) {
  return readEnvelope(bytes, original => readDMFileEnvelopeCandidate(address, original, routeScope));
}

module.exports = { encodeDMFilePreviewEnvelope, decodeDMFilePreviewEnvelope, readDMFilePreviewEnvelopeCandidate,
  maxDMFilePreviewEnvelopeBytes, maxDMFilePreviewJPEGBytes, maxDMFilePreviewEdge };
