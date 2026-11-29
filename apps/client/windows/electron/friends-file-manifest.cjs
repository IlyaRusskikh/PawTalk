'use strict';

const { signatureFrame } = require('../../../../shared/membership.cjs');
const { maxFileBytes, fileTagBytes } = require('./friends-file-crypto.cjs');

const manifestVersion = 1;
const suite = 'aes-256-gcm-file-v1';
const fileDomain = 'pawtalk-friends-file-v1';
const idPattern = /^[a-f0-9]{64}$/;
const mediaTypePattern = /^[a-z0-9][a-z0-9.+_-]*\/[a-z0-9][a-z0-9.+_-]*$/;
const fileKinds = ['file', 'image', 'video', 'voice'];
const contextFields = ['fileId', 'messageId', 'originProfileId', 'originDeviceId', 'originAuthorization',
  'peerProfileId', 'plaintextBytes', 'kind', 'mediaType', 'originalName'];
const manifestFields = ['version', 'suite', 'file', 'key', 'nonce', 'ciphertextBytes', 'ciphertextDigest'];

const invalid = () => Object.assign(new Error('Invalid Friends file manifest'), { code: 'DM_FILE_MANIFEST_INVALID' });

function hasFields(value, fields) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const keys = Reflect.ownKeys(value);
  return keys.length === fields.length && fields.every(field => Object.hasOwn(value, field));
}

function readFileContext(input) {
  if (!hasFields(input, contextFields)) throw invalid();
  const { fileId, messageId, originProfileId, originDeviceId, originAuthorization,
    peerProfileId, plaintextBytes, kind, mediaType, originalName } = input;
  if (![fileId, messageId, originProfileId, originDeviceId, originAuthorization, peerProfileId]
    .every(value => typeof value === 'string' && idPattern.test(value)) || originProfileId === peerProfileId ||
      !Number.isSafeInteger(plaintextBytes) || Object.is(plaintextBytes, -0) || plaintextBytes < 0 || plaintextBytes > maxFileBytes ||
      !fileKinds.includes(kind) || typeof mediaType !== 'string' || mediaType.length > 128 || !mediaTypePattern.test(mediaType) ||
      typeof originalName !== 'string' || originalName.trim().length === 0 || originalName === '.' || originalName === '..' ||
      /[\/\\\x00-\x1f\x7f]/u.test(originalName) || Buffer.byteLength(originalName) > 255 ||
      Buffer.from(originalName, 'utf8').toString('utf8') !== originalName) throw invalid();
  return Object.freeze({ fileId, messageId, originProfileId, originDeviceId, originAuthorization,
    peerProfileId, plaintextBytes, kind, mediaType, originalName });
}

function friendsFileAAD(input) {
  const file = readFileContext(input);
  // Author-creation context stays fixed across new transport attempts. The
  // addressed Signal envelope carries and checks each current target and ref.
  return Buffer.from(signatureFrame(fileDomain, String(manifestVersion), ...contextFields.map(field => String(file[field]))));
}

function secretBytes(encoded, size) {
  if (typeof encoded !== 'string' || encoded.length !== Math.ceil(size * 4 / 3)) throw invalid();
  const bytes = Buffer.from(encoded, 'base64url');
  if (bytes.length === size && bytes.toString('base64url') === encoded) return bytes;
  bytes.fill(0);
  throw invalid();
}

function readFriendsFileManifest(input) {
  if (!hasFields(input, manifestFields) || input.version !== manifestVersion || input.suite !== suite) throw invalid();
  const file = readFileContext(input.file);
  const { key, nonce, ciphertextBytes, ciphertextDigest } = input;
  if (ciphertextBytes !== file.plaintextBytes + fileTagBytes ||
      typeof ciphertextDigest !== 'string' || !idPattern.test(ciphertextDigest)) throw invalid();
  secretBytes(key, 32).fill(0);
  secretBytes(nonce, 12).fill(0);
  return Object.freeze({ version: manifestVersion, suite, file, key, nonce, ciphertextBytes, ciphertextDigest });
}

function buildFriendsFileManifest(context, sealed) {
  const file = readFileContext(context);
  const { plaintextBytes, ciphertextBytes, key, nonce, blobDigest } = sealed ?? {};
  if (plaintextBytes !== file.plaintextBytes || !Buffer.isBuffer(key) || key.length !== 32 ||
      !Buffer.isBuffer(nonce) || nonce.length !== 12 || !Buffer.isBuffer(blobDigest) || blobDigest.length !== 32) throw invalid();
  return readFriendsFileManifest({ version: manifestVersion, suite, file, key: key.toString('base64url'),
    nonce: nonce.toString('base64url'), ciphertextBytes, ciphertextDigest: blobDigest.toString('hex') });
}

// Only call after authenticating the addressed envelope or reading the
// protected local queue. The caller owns the decoded key and must clear it.
function friendsFileReadOptions(input) {
  const manifest = readFriendsFileManifest(input);
  return { plaintextBytes: manifest.file.plaintextBytes, aad: friendsFileAAD(manifest.file),
    blobDigest: Buffer.from(manifest.ciphertextDigest, 'hex'), key: secretBytes(manifest.key, 32), nonce: secretBytes(manifest.nonce, 12) };
}

module.exports = { friendsFileAAD, buildFriendsFileManifest, readFriendsFileManifest, friendsFileReadOptions };
