'use strict';

const { copyDMAddress } = require('./dm-message-delivery.cjs');
const { decodeContactPresence } = require('./presence/dm-contact-presence-envelope.cjs');

const dmProfileKind = 'friends-profile';
const dmProfilePayloadCeiling = 16 * 1024;
const avatarPrefix = 'data:image/webp;base64,';
const detailsFields = ['nickname', 'bio', 'customStatus', 'avatar'];
const bindingFields = ['originAuthorization', 'recipientAuthorization', 'maxPayloadBytes'];
const identifier = /^[a-f0-9]{64}(?![\s\S])/;
const invalid = () => Object.assign(new Error('Invalid Friends profile envelope'), { code: 'DM_PROFILE_ENVELOPE_INVALID' });
const isId = value => typeof value === 'string' && identifier.test(value);
const exactFields = (value, fields) => value !== null && typeof value === 'object' && !Array.isArray(value) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));

function normalizeText(input, maximum, multiline = false) {
  if (typeof input !== 'string' || input.length > maximum) throw invalid();
  const normalized = (multiline ? input.replace(/\r\n?/g, '\n') : input).normalize('NFC');
  const checked = multiline ? normalized.replaceAll('\n', '') : normalized;
  if (normalized.length > maximum || /[\p{Cc}\p{Cs}\p{Bidi_Control}\u2028\u2029]/u.test(checked)) throw invalid();
  return normalized.trim();
}

function validateWebP(bytes) {
  if (bytes.length < 30 || bytes.toString('ascii', 0, 4) !== 'RIFF' || bytes.toString('ascii', 8, 12) !== 'WEBP' ||
      bytes.readUInt32LE(4) !== bytes.length - 8) return false;
  let flags = 0;
  let profile = false;
  let frame = false;
  for (let offset = 12; offset < bytes.length;) {
    if (offset + 8 > bytes.length) return false;
    const type = bytes.toString('latin1', offset, offset + 4);
    const length = bytes.readUInt32LE(offset + 4);
    const start = offset + 8;
    const next = start + length + (length % 2);
    if (next > bytes.length || (length % 2 && bytes[next - 1] !== 0)) return false;
    if (type === 'VP8X') {
      if (offset !== 12 || length !== 10 || (bytes[start] & ~0x20)) return false;
      if (bytes.readUIntLE(start + 1, 3) !== 0 || bytes.readUIntLE(start + 4, 3) !== 127 ||
          bytes.readUIntLE(start + 7, 3) !== 127) return false;
      flags = bytes[start];
    } else if (type === 'ICCP') {
      if (!(flags & 0x20) || profile || frame || length === 0) return false;
      profile = true;
    } else if (type === 'VP8 ') {
      if (frame || length < 10 || bytes.readUIntLE(start + 3, 3) !== 0x2a019d ||
          (bytes.readUInt16LE(start + 6) & 0x3fff) !== 128 || (bytes.readUInt16LE(start + 8) & 0x3fff) !== 128) return false;
      frame = true;
    } else return false;
    offset = next;
  }
  return frame && profile === Boolean(flags & 0x20);
}

function normalizeAvatar(value) {
  if (value === null) return null;
  if (typeof value !== 'string' || value.length > 12000 ||
      !/^data:image\/webp;base64,[A-Za-z0-9+/]+={0,2}(?![\s\S])/.test(value)) throw invalid();
  const encoded = value.slice(avatarPrefix.length);
  const bytes = Buffer.from(encoded, 'base64');
  try {
    if (bytes.toString('base64') !== encoded || !validateWebP(bytes)) throw invalid();
    return value;
  } finally {
    bytes.fill(0);
  }
}

function normalizeDMProfileDetails(input) {
  if (!exactFields(input, detailsFields)) throw invalid();
  return { nickname: normalizeText(input.nickname, 64), bio: normalizeText(input.bio, 512, true),
    customStatus: normalizeText(input.customStatus, 96), avatar: normalizeAvatar(input.avatar) };
}

function scope(inputAddress, binding) {
  let address;
  try { address = copyDMAddress(inputAddress); } catch { throw invalid(); }
  if (!Object.values(address).every(isId) || address.senderProfileId === address.recipientProfileId ||
      !exactFields(binding, bindingFields) || !isId(binding.originAuthorization) || !isId(binding.recipientAuthorization) ||
      !Number.isSafeInteger(binding.maxPayloadBytes) || binding.maxPayloadBytes < 1 ||
      binding.maxPayloadBytes > dmProfilePayloadCeiling) throw invalid();
  return address;
}

function encodeDMProfileEnvelope(inputAddress, input, binding) {
  const address = scope(inputAddress, binding);
  if (!exactFields(input, ['revision', 'details']) || !Number.isSafeInteger(input.revision) || input.revision < 1) throw invalid();
  const bytes = Buffer.from(JSON.stringify({ version: 1, kind: dmProfileKind, ...address,
    originAuthorization: binding.originAuthorization, recipientAuthorization: binding.recipientAuthorization,
    revision: input.revision, details: normalizeDMProfileDetails(input.details) }), 'utf8');
  if (bytes.length <= binding.maxPayloadBytes) return bytes;
  bytes.fill(0);
  throw invalid();
}

function decodeDMProfileEnvelope(address, bytes, binding, allowContactPresence = false) {
  if (!Buffer.isBuffer(bytes) || bytes.length === 0 || bytes.length > dmProfilePayloadCeiling ||
      bytes.length > binding?.maxPayloadBytes) throw invalid();
  let parsed;
  try { parsed = JSON.parse(bytes.toString('utf8')); } catch { throw invalid(); }
  if (allowContactPresence && parsed?.version === 2) return decodeContactPresence(address, bytes, binding, parsed);
  const body = { revision: parsed?.revision, details: parsed?.details };
  const canonical = encodeDMProfileEnvelope(address, body, binding);
  try {
    if (!bytes.equals(canonical)) throw invalid();
    return body;
  } finally {
    canonical.fill(0);
  }
}

module.exports = { dmProfileKind, dmProfilePayloadCeiling, encodeDMProfileEnvelope, decodeDMProfileEnvelope,
  normalizeDMProfileDetails };
