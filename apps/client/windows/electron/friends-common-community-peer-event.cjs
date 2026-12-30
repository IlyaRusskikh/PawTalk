'use strict';

const { createHash } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { validSharedCommunityConsentAction, canonicalSharedCommunityConsentAction } =
  require('./friends-common-community-action.cjs');

const kind = 'friends-shared-community-consent';
const namespace = 'dm-common-community-candidate';
const receiptNamespace = 'dm-common-community-receipt';
const addressFields = ['envelopeId', 'senderProfileId', 'senderDeviceId',
  'recipientProfileId', 'recipientDeviceId'];
const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const invalid = () => new Error('Invalid shared Community peer event');
const exact = (value, fields) => value !== null && typeof value === 'object' && !Array.isArray(value) &&
  Object.keys(value).sort().join(',') === fields.slice().sort().join(',');

function addressOf(input) {
  if (!input || !addressFields.every(field => id(input[field])) ||
      input.senderProfileId === input.recipientProfileId) throw invalid();
  return Object.fromEntries(addressFields.map(field => [field, input[field]]));
}

function candidateSlot({ localProfileId, peerProfileId, peerDeviceId, relayId, generationId }) {
  if (![localProfileId, peerProfileId, peerDeviceId, relayId, generationId].every(id) ||
      localProfileId === peerProfileId) throw invalid();
  return createHash('sha256').update(signatureFrame(namespace,
    localProfileId, peerProfileId, peerDeviceId, relayId, generationId)).digest('hex');
}

function receiptSlot(address) {
  return createHash('sha256').update(signatureFrame(receiptNamespace,
    ...Object.values(addressOf(address)))).digest('hex');
}

function encodeSharedCommunityPeerEvent(addressInput, input) {
  const address = addressOf(addressInput);
  const { action, episodeId } = input ?? {};
  if (!exact(input, ['action', 'episodeId']) || !id(episodeId) ||
      !validSharedCommunityConsentAction(action) ||
      action.ownerFriendsProfileId !== address.senderProfileId ||
      action.peerFriendsProfileId !== address.recipientProfileId ||
      action.friendsDeviceId !== address.senderDeviceId) throw invalid();
  const bytes = Buffer.from(JSON.stringify({ kind, version: 1, ...address, episodeId,
    action: canonicalSharedCommunityConsentAction(action) }));
  if (bytes.length > 4096) throw invalid();
  return bytes;
}

function decodeSharedCommunityPeerEvent(addressInput, plaintext) {
  if (!Buffer.isBuffer(plaintext) || plaintext.length < 2 || plaintext.length > 4096) throw invalid();
  let value;
  try { value = JSON.parse(plaintext.toString('utf8')); } catch { throw invalid(); }
  if (!exact(value, ['kind', 'version', ...addressFields, 'episodeId', 'action']) ||
      value.kind !== kind || value.version !== 1) throw invalid();
  const canonical = encodeSharedCommunityPeerEvent(addressInput,
    { action: value.action, episodeId: value.episodeId });
  if (!canonical.equals(plaintext)) throw invalid();
  return { action: canonicalSharedCommunityConsentAction(value.action), episodeId: value.episodeId };
}

function candidateRecord(value) {
  if (!exact(value, ['version', 'episodeId', 'action', 'packetDigest', 'receivedAtMs']) ||
      value.version !== 1 || !id(value.episodeId) || !id(value.packetDigest) ||
      !positive(value.receivedAtMs) || !validSharedCommunityConsentAction(value.action)) throw invalid();
  return { ...value, action: canonicalSharedCommunityConsentAction(value.action) };
}

async function readSharedCommunityPeerCandidate(tx, scope) {
  if (typeof tx?.getState !== 'function') throw invalid();
  const raw = await tx.getState(namespace, candidateSlot(scope));
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || raw.length < 2 || raw.length > 4096) throw invalid();
    const value = candidateRecord(JSON.parse(raw.toString('utf8')));
    if (!raw.equals(Buffer.from(JSON.stringify(value))) ||
        value.action.ownerFriendsProfileId !== scope.peerProfileId ||
        value.action.peerFriendsProfileId !== scope.localProfileId ||
        value.action.friendsDeviceId !== scope.peerDeviceId ||
        value.action.relayId !== scope.relayId || value.action.generationId !== scope.generationId) throw invalid();
    return value;
  } catch { throw invalid(); }
  finally { raw.fill(0); }
}

async function storeSharedCommunityPeerCandidate(tx, scope, next) {
  if (typeof tx?.putState !== 'function') throw invalid();
  candidateRecord(next);
  const previous = await readSharedCommunityPeerCandidate(tx, scope);
  const replacement = previous && (previous.episodeId !== next.episodeId ||
    (previous.action.communityProfileId !== next.action.communityProfileId &&
      previous.action.state === 'revoked' && next.action.revision === 1));
  if (previous && !replacement && previous.action.communityProfileId !== next.action.communityProfileId) throw invalid();
  if (previous && !replacement && next.action.revision < previous.action.revision) return previous;
  if (previous && !replacement && next.action.revision === previous.action.revision) {
    if (JSON.stringify(previous.action) !== JSON.stringify(canonicalSharedCommunityConsentAction(next.action))) throw invalid();
    return previous;
  }
  const canonical = { ...next, action: canonicalSharedCommunityConsentAction(next.action) };
  const raw = Buffer.from(JSON.stringify(canonical));
  try { await tx.putState(namespace, candidateSlot(scope), raw); }
  finally { raw.fill(0); }
  return canonical;
}

async function readSharedCommunityPeerReceipt(tx, address) {
  return await tx?.getState?.(receiptNamespace, receiptSlot(address)) ?? null;
}

module.exports = { kind, receiptNamespace, addressOf, receiptSlot, encodeSharedCommunityPeerEvent,
  decodeSharedCommunityPeerEvent, readSharedCommunityPeerCandidate, storeSharedCommunityPeerCandidate,
  readSharedCommunityPeerReceipt };
