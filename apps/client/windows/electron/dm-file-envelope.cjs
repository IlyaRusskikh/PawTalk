'use strict';

const { createHash } = require('node:crypto');
const { copyDMAddress } = require('./dm-message-delivery.cjs');
const { readFriendsFileManifest } = require('./friends-file-manifest.cjs');
const { maxGalleryFiles } = require('./friends-media-publication.cjs');
const { validDraftText } = require('./friends-pair-store.cjs');

const envelopeVersion = 3;
const groupedEnvelopeVersion = 4;
const maxBodyBytes = 8 * 1024;
const maxDMFileCaptionBytes = 2048;
const idPattern = /^[a-f0-9]{64}$/;
const invalid = () => Object.assign(new Error('Friends attachment envelope binding or format mismatch'), { code: 'DM_FILE_ENVELOPE_INVALID' });

function matchesFields(value, fields) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) &&
    Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
}

function readReference(input) {
  if (!matchesFields(input, ['relayId', 'generationId', 'objectId', 'routeRevision', 'expiresAtMs'])) throw invalid();
  const { relayId, generationId, objectId, routeRevision, expiresAtMs } = input;
  if (![relayId, generationId, objectId].every(value => typeof value === 'string' && idPattern.test(value)) ||
      !Number.isSafeInteger(routeRevision) || routeRevision < 1 || !Number.isSafeInteger(expiresAtMs) || expiresAtMs < 1) throw invalid();
  return Object.freeze({ relayId, generationId, objectId, routeRevision, expiresAtMs });
}

function canonicalDigest(value) {
  const bytes = Buffer.from(JSON.stringify(value));
  try { return createHash('sha256').update(bytes).digest('hex'); } finally { bytes.fill(0); }
}

function dmFileManifestDigest(input) {
  return canonicalDigest(readFriendsFileManifest(input));
}

function readDMFileCaption(caption) {
  if (!validDraftText(caption) || Buffer.byteLength(caption) > maxDMFileCaptionBytes ||
      /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/u.test(caption)) throw invalid();
  return caption;
}

function dmFileCaptionDigest(caption = '') {
  return createHash('sha256').update(readDMFileCaption(caption), 'utf8').digest('hex');
}

const emptyCaptionDigest = dmFileCaptionDigest();
const groupIdValue = value => typeof value === 'string' && value.length === 64 && idPattern.test(value);

function readDMFileGallery(input, manifest) {
  const hasCaption = input != null && Object.hasOwn(input, 'caption');
  if (!matchesFields(input, ['groupId', 'index', 'members', 'captionDigest', ...(hasCaption ? ['caption'] : [])])) throw invalid();
  const { groupId, index, members, captionDigest, caption } = input;
  if (!groupIdValue(groupId) || !groupIdValue(captionDigest) ||
      !Array.isArray(members) || members.length < 2 || members.length > maxGalleryFiles ||
      Reflect.ownKeys(members).length !== members.length + 1 ||
      !Number.isSafeInteger(index) || Object.is(index, -0) || index < 0 || index >= members.length) throw invalid();
  const ordered = Array.from({ length: members.length }, (_, position) => {
    const member = members[position];
    if (!Object.hasOwn(members, position) || !matchesFields(member, ['messageId', 'manifestDigest']) ||
        !groupIdValue(member.messageId) || !groupIdValue(member.manifestDigest)) throw invalid();
    return Object.freeze({ messageId: member.messageId, manifestDigest: member.manifestDigest });
  });
  if (new Set(ordered.map(member => member.messageId)).size !== ordered.length || (manifest !== undefined &&
      (!['image', 'video'].includes(manifest?.file?.kind) || ordered[index].messageId !== manifest.file.messageId ||
        ordered[index].manifestDigest !== dmFileManifestDigest(manifest)))) throw invalid();
  if (index === 0) {
    if (hasCaption ? !caption || dmFileCaptionDigest(caption) !== captionDigest : captionDigest !== emptyCaptionDigest) throw invalid();
  } else if (hasCaption) throw invalid();
  return Object.freeze({ groupId, index, members: Object.freeze(ordered), captionDigest, ...(hasCaption && { caption }) });
}

function dmFileGalleryDigest(input) {
  return canonicalDigest(readDMFileGallery(input));
}

function addressAndManifest(address, input) {
  const scope = copyDMAddress(address);
  const manifest = readFriendsFileManifest(input);
  if (manifest.file.originProfileId !== scope.senderProfileId || manifest.file.originDeviceId !== scope.senderDeviceId ||
      manifest.file.peerProfileId !== scope.recipientProfileId) throw invalid();
  return { scope, manifest };
}

function encodeDMFileEnvelope(address, input, binding) {
  const hasGroup = binding != null && Object.hasOwn(binding, 'group');
  if (!matchesFields(binding, ['recipientAuthorization', 'reference', ...(hasGroup ? ['group'] : [])]) ||
      typeof binding.recipientAuthorization !== 'string' || !idPattern.test(binding.recipientAuthorization)) throw invalid();
  const { scope, manifest } = addressAndManifest(address, input);
  const reference = readReference(binding.reference);
  const group = hasGroup && readDMFileGallery(binding.group, manifest);
  const bytes = Buffer.from(JSON.stringify({ version: group ? groupedEnvelopeVersion : envelopeVersion, kind: 'attachment', ...scope,
    recipientAuthorization: binding.recipientAuthorization, manifest, reference, ...(group && { group }) }));
  if (bytes.length > maxBodyBytes) throw invalid();
  return bytes;
}

// The input must already be authenticated by the addressed Signal session.
// The caller supplies the independently verified current device authorization
// and transport reference. A reference supplied only by the plaintext is not
// an authorized download route.
function decodeDMFileEnvelope(address, bytes, expected) {
  if (!Buffer.isBuffer(bytes) || bytes.length === 0 || bytes.length > maxBodyBytes ||
      !matchesFields(expected, ['originAuthorization', 'recipientAuthorization', 'reference'])) throw invalid();
  let decoded;
  try { decoded = JSON.parse(bytes.toString('utf8')); } catch { throw invalid(); }
  const { manifest } = decoded ?? {};
  if (manifest?.file?.originAuthorization !== expected.originAuthorization) throw invalid();
  const hasGroup = decoded.version === groupedEnvelopeVersion;
  const canonical = encodeDMFileEnvelope(address, manifest,
    { recipientAuthorization: expected.recipientAuthorization, reference: expected.reference, ...(hasGroup && { group: decoded.group }) });
  try {
    if (!bytes.equals(canonical)) throw invalid();
    return Object.freeze({ manifest: readFriendsFileManifest(manifest), reference: readReference(expected.reference),
      ...(hasGroup && { group: readDMFileGallery(decoded.group, manifest) }) });
  } finally {
    canonical.fill(0);
  }
}

// A candidate is only usable to ask the already pinned Relay whether this
// exact envelope references the object. Its object/revision are still claims.
function readDMFileEnvelopeCandidate(address, bytes, { originAuthorization, recipientAuthorization, relayId, generationId, expiresAtMs, routeRevision }) {
  if (!Buffer.isBuffer(bytes) || bytes.length === 0 || bytes.length > maxBodyBytes) throw invalid();
  let reference;
  try { reference = readReference(JSON.parse(bytes.toString('utf8'))?.reference); } catch { throw invalid(); }
  if (reference.relayId !== relayId || reference.generationId !== generationId || reference.expiresAtMs !== expiresAtMs ||
      (routeRevision !== undefined && reference.routeRevision !== routeRevision)) throw invalid();
  return decodeDMFileEnvelope(address, bytes, { originAuthorization, recipientAuthorization, reference });
}

module.exports = { encodeDMFileEnvelope, decodeDMFileEnvelope, readDMFileEnvelopeCandidate, readDMFileGallery,
  dmFileManifestDigest, dmFileCaptionDigest, dmFileGalleryDigest, readDMFileCaption, maxDMFileCaptionBytes };
