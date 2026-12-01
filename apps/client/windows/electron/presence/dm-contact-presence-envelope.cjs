'use strict';

const { copyDMAddress } = require('../dm-message-delivery.cjs');
const { presencePublisherFrame } = require('./friends-presence-publisher.cjs');
const { maximumRosterChainProofs } = require('../../../../../shared/dm-roster-checkpoint.mjs');

const contactPresencePayloadCeiling = 16 * 1024;
const contactPresenceMaxAgeMs = 60_000;
const visibleModes = new Set(['available', 'away', 'dnd']);
const proofFields = ['version', 'profileId', 'writerDeviceId', 'rosterHead', 'epoch', 'previous', 'minimumRevision',
  'validFromMs', 'validUntilMs', 'signature'];
const fields = ['publisherProofs', 'policyRevision', 'mode', 'shareLastActivity', 'lastActivityAtMs', 'observedAtMs', 'expiresAtMs'];
const bindingFields = ['originAuthorization', 'recipientAuthorization', 'maxPayloadBytes'];
const id = value => typeof value === 'string' && value.length === 64 && !/[^0-9a-f]/.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const invalid = () => Object.assign(new Error('Invalid Friends contact presence envelope'), { code: 'DM_CONTACT_PRESENCE_INVALID' });
const exact = (value, names) => value && typeof value === 'object' && !Array.isArray(value) &&
  Reflect.ownKeys(value).length === names.length && names.every(name => Object.hasOwn(value, name));

function readContactPresence(input) {
  if (!exact(input, fields)) throw invalid();
  const { publisherProofs, policyRevision, mode, shareLastActivity, lastActivityAtMs, observedAtMs, expiresAtMs } = input;
  if (!Array.isArray(publisherProofs) || publisherProofs.length === 0 || publisherProofs.length > maximumRosterChainProofs ||
      !positive(policyRevision) || !visibleModes.has(mode) || typeof shareLastActivity !== 'boolean' ||
      !positive(observedAtMs) || !positive(expiresAtMs) || expiresAtMs <= observedAtMs ||
      expiresAtMs - observedAtMs > contactPresenceMaxAgeMs ||
      (lastActivityAtMs !== null && (!shareLastActivity || !positive(lastActivityAtMs) || lastActivityAtMs > observedAtMs))) throw invalid();
  const proofs = Array.from(publisherProofs, proof => {
    if (!exact(proof, proofFields) || !presencePublisherFrame(proof) ||
        typeof proof.signature !== 'string' || proof.signature.length !== 86) throw invalid();
    const signature = Buffer.from(proof.signature, 'base64url');
    try {
      if (signature.length !== 64 || signature.toString('base64url') !== proof.signature) throw invalid();
    } finally { signature.fill(0); }
    return Object.freeze(Object.fromEntries(proofFields.map(name => [name, proof[name]])));
  });
  const last = proofs.at(-1);
  if (observedAtMs < last.validFromMs || expiresAtMs > last.validUntilMs || policyRevision < last.minimumRevision) throw invalid();
  return Object.freeze({ publisherProofs: Object.freeze(proofs), policyRevision, mode, shareLastActivity, lastActivityAtMs,
    observedAtMs, expiresAtMs });
}

function encodeContactPresence(addressInput, input, binding) {
  let address;
  try { address = copyDMAddress(addressInput); } catch { throw invalid(); }
  if (!Object.values(address).every(id) || address.senderProfileId === address.recipientProfileId ||
      !exact(input, ['revision', 'presence']) || !positive(input.revision) || !exact(binding, bindingFields) ||
      !id(binding.originAuthorization) || !id(binding.recipientAuthorization) ||
      !positive(binding.maxPayloadBytes) || binding.maxPayloadBytes > contactPresencePayloadCeiling) throw invalid();
  const presence = readContactPresence(input.presence);
  const publisher = presence.publisherProofs.at(-1);
  if (publisher.profileId !== address.senderProfileId || publisher.writerDeviceId !== address.senderDeviceId) throw invalid();
  const bytes = Buffer.from(JSON.stringify({ version: 2, kind: 'friends-profile', ...address,
    originAuthorization: binding.originAuthorization, recipientAuthorization: binding.recipientAuthorization,
    revision: input.revision, presence }), 'utf8');
  if (bytes.length <= binding.maxPayloadBytes) return bytes;
  bytes.fill(0);
  throw invalid();
}

function decodeContactPresence(address, bytes, binding, parsed) {
  if (!Buffer.isBuffer(bytes) || !bytes.length || bytes.length > contactPresencePayloadCeiling ||
      bytes.length > binding?.maxPayloadBytes) throw invalid();
  let wire;
  try { wire = parsed ?? JSON.parse(bytes.toString('utf8')); } catch { throw invalid(); }
  const body = { revision: wire?.revision, presence: wire?.presence };
  const canonical = encodeContactPresence(address, body, binding);
  try {
    if (!bytes.equals(canonical)) throw invalid();
    return { revision: body.revision, presence: readContactPresence(body.presence) };
  } finally { canonical.fill(0); }
}

module.exports = { contactPresenceMaxAgeMs, readContactPresence, encodeContactPresence, decodeContactPresence };
