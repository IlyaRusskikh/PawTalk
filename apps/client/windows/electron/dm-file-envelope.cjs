'use strict';

const { copyDMAddress } = require('./dm-message-delivery.cjs');
const { readFriendsFileManifest } = require('./friends-file-manifest.cjs');

const envelopeVersion = 3;
const maxBodyBytes = 8 * 1024;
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

function addressAndManifest(address, input) {
  const scope = copyDMAddress(address);
  const manifest = readFriendsFileManifest(input);
  if (manifest.file.originProfileId !== scope.senderProfileId || manifest.file.originDeviceId !== scope.senderDeviceId ||
      manifest.file.peerProfileId !== scope.recipientProfileId) throw invalid();
  return { scope, manifest };
}

function encodeDMFileEnvelope(address, input, binding) {
  if (!matchesFields(binding, ['recipientAuthorization', 'reference']) ||
      typeof binding.recipientAuthorization !== 'string' || !idPattern.test(binding.recipientAuthorization)) throw invalid();
  const { scope, manifest } = addressAndManifest(address, input);
  const reference = readReference(binding.reference);
  const bytes = Buffer.from(JSON.stringify({ version: envelopeVersion, kind: 'attachment', ...scope,
    recipientAuthorization: binding.recipientAuthorization, manifest, reference }));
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
  const canonical = encodeDMFileEnvelope(address, manifest,
    { recipientAuthorization: expected.recipientAuthorization, reference: expected.reference });
  try {
    if (!bytes.equals(canonical)) throw invalid();
    return Object.freeze({ manifest: readFriendsFileManifest(manifest), reference: readReference(expected.reference) });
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

module.exports = { encodeDMFileEnvelope, decodeDMFileEnvelope, readDMFileEnvelopeCandidate };
