'use strict';

const { createHash } = require('node:crypto');
const { signatureFrame } = require('../../../../../shared/framing.mjs');
const { friendsProfileIdForRoot, verifyFriendsRootSignature } = require('../friends-root-public.cjs');
const { readSignedRosterDevice } = require('../dm-roster-reader.cjs');
const { maximumRosterChainProofs } = require('../../../../../shared/dm-roster-checkpoint.mjs');

const namespace = 'own-presence-publisher';
const chainNamespace = 'own-presence-publisher-chain';
const verifiedDesignations = new WeakSet();
const verifiedChains = new WeakMap();
const fields = ['version', 'profileId', 'writerDeviceId', 'rosterHead', 'epoch', 'previous', 'minimumRevision', 'validFromMs', 'validUntilMs'];
const id = value => typeof value === 'string' && value.length === 64 && !/[^0-9a-f]/.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const predecessorBytes = maximumRosterChainProofs * 32;
const predecessorTextLength = Math.ceil(predecessorBytes * 8 / 6);
const exact = (value, names) => value && typeof value === 'object' && Reflect.ownKeys(value).length === names.length &&
  names.every(name => Object.hasOwn(value, name));

function presencePublisherProofFields(proof) {
  return [...fields, ...(proof?.version === 2 ? ['priorDigests'] : []), 'signature'];
}

function priorDigests(proof) {
  if (typeof proof.priorDigests !== 'string' || proof.priorDigests.length !== predecessorTextLength) return null;
  const bytes = Buffer.from(proof.priorDigests, 'base64url');
  if (bytes.length !== predecessorBytes || bytes.toString('base64url') !== proof.priorDigests ||
      bytes.subarray(-32).toString('hex') !== proof.previous) return null;
  return bytes;
}

function encodePresencePublisherPredecessors(chain) {
  return Buffer.from(chain.map(item => item.digest).join(''), 'hex').toString('base64url');
}

function presencePublisherFrame(proof) {
  const { version, profileId, writerDeviceId, rosterHead, epoch, previous, minimumRevision, validFromMs, validUntilMs } = proof ?? {};
  if (![1, 2].includes(version) || ![profileId, writerDeviceId, rosterHead].every(id) || !positive(epoch) ||
      (epoch === 1 ? previous !== null : !id(previous)) || !Number.isSafeInteger(minimumRevision) || minimumRevision < 0 ||
      !positive(validFromMs) || !positive(validUntilMs) || validFromMs >= validUntilMs) return null;
  if (version === 2) {
    if (epoch < maximumRosterChainProofs + 1 || (epoch - 1) % maximumRosterChainProofs !== 0 || !priorDigests(proof)) return null;
    return signatureFrame('pawtalk-friends-presence-publisher-checkpoint-v2', profileId, writerDeviceId, rosterHead, String(epoch),
      previous, String(minimumRevision), String(validFromMs), String(validUntilMs), proof.priorDigests);
  }
  return signatureFrame('pawtalk-friends-presence-publisher-v1', profileId, writerDeviceId, rosterHead, String(epoch),
    previous ?? '', String(minimumRevision), String(validFromMs), String(validUntilMs));
}

function readSignedPresencePublisher(proof, profileKey) {
  const names = presencePublisherProofFields(proof);
  if (!exact(proof, names) || proof.profileId !== friendsProfileIdForRoot(profileKey) ||
      typeof proof.signature !== 'string' || proof.signature.length !== 86) return null;
  const frame = presencePublisherFrame(proof);
  const signature = Buffer.from(proof.signature, 'base64url');
  if (!frame || signature.toString('base64url') !== proof.signature || !verifyFriendsRootSignature(profileKey, frame, signature)) return null;
  const digest = createHash('sha256').update(frame).update(signature).digest('hex');
  return { proof: Object.freeze(Object.fromEntries(names.map(field => [field, proof[field]]))), digest };
}

function verifyPresencePublisher({ proof, profileKey, roster, nowMs }) {
  const signed = readSignedPresencePublisher(proof, profileKey);
  if (!signed || !positive(nowMs) || nowMs < proof.validFromMs || nowMs >= proof.validUntilMs) return null;
  const writer = readSignedRosterDevice({ pinnedRoot: profileKey, proof: roster, deviceId: proof.writerDeviceId, nowMs });
  if (!writer || writer.rosterHead !== proof.rosterHead || proof.validUntilMs > writer.expiresAtMs) return null;
  const { digest } = signed;
  const designation = Object.freeze({ digest, epoch: proof.epoch, previous: proof.previous, validFromMs: proof.validFromMs, authorization: Object.freeze({
    profileId: proof.profileId, writerDeviceId: proof.writerDeviceId, rosterHead: proof.rosterHead,
    authorizationId: digest, authorizationRevision: proof.epoch, minimumRevision: proof.minimumRevision, validUntilMs: proof.validUntilMs,
  }) });
  verifiedDesignations.add(designation);
  return designation;
}

function readPresencePublisherChain(proofs, profileKey) {
  if (!Array.isArray(proofs) || !proofs.length || proofs.length > maximumRosterChainProofs) return null;
  const result = [];
  for (const proof of proofs) {
    const signed = readSignedPresencePublisher(proof, profileKey);
    const prior = result.at(-1);
    if (!signed || (prior
      ? proof.version !== 1 || !isConsecutive(prior, signed)
      : proof.version !== 2 && proof.epoch !== 1)) return null;
    result.push(signed);
  }
  return result;
}

function isConsecutive(prior, next) {
  return next.proof.epoch === prior.proof.epoch + 1 && next.proof.previous === prior.digest &&
    next.proof.validFromMs >= prior.proof.validUntilMs && next.proof.minimumRevision >= prior.proof.minimumRevision;
}

function chainProvesPublisher(chain, epoch, digest) {
  if (chain.some(item => item.proof.epoch === epoch && item.digest === digest)) return true;
  const first = chain[0]?.proof;
  if (first?.version !== 2 || epoch >= first.epoch || epoch < first.epoch - maximumRosterChainProofs) return false;
  const index = (epoch - first.epoch + maximumRosterChainProofs) * 32;
  return priorDigests(first).subarray(index, index + 32).toString('hex') === digest;
}

function activePresencePublisherChain(chain, nowMs) {
  const index = chain.findIndex(({ proof }) => proof.validFromMs <= nowMs && nowMs < proof.validUntilMs);
  if (index < 0) return [];
  const checkpoint = chain.findLastIndex(({ proof }, offset) => offset <= index && proof.version === 2);
  return chain.slice(Math.max(0, checkpoint), index + 1);
}

function verifyPresencePublisherChain({ proofs, profileKey, roster, nowMs }) {
  const chain = readPresencePublisherChain(proofs, profileKey);
  const designation = chain && verifyPresencePublisher({ proof: chain.at(-1).proof, profileKey, roster, nowMs });
  if (designation) verifiedChains.set(designation, chain);
  return designation;
}

async function loadPresencePublisherChain(tx, profileId, profileKey) {
  const bytes = await tx.getState(chainNamespace, profileId);
  if (bytes === null) return [];
  try {
    if (!Buffer.isBuffer(bytes) || !bytes.length || bytes.length > (maximumRosterChainProofs + 1) * 1536) throw Error('Invalid publisher chain');
    const stored = JSON.parse(bytes.toString('utf8'));
    let result = readPresencePublisherChain(stored, profileKey);
    // The local issuer may have a reviewed checkpoint scheduled for the end
    // of the current segment. Keep the current segment usable until then.
    if (Array.isArray(stored) && stored.length === maximumRosterChainProofs + 1 && stored.at(-1)?.version === 2) {
      const current = readPresencePublisherChain(stored.slice(0, -1), profileKey);
      const next = readSignedPresencePublisher(stored.at(-1), profileKey);
      if (current && next && isConsecutive(current.at(-1), next) &&
          next.proof.priorDigests === encodePresencePublisherPredecessors(current)) result = [...current, next];
    }
    if (!result || JSON.stringify(result.map(item => item.proof)) !== bytes.toString('utf8')) throw Error('Invalid publisher chain');
    return result;
  } finally { if (Buffer.isBuffer(bytes)) bytes.fill(0); }
}

async function storePresencePublisherChain(tx, profileId, chain) {
  const bytes = Buffer.from(JSON.stringify(chain.map(item => item.proof)));
  try { await tx.putState(chainNamespace, profileId, bytes); } finally { bytes.fill(0); }
}

function readHead(bytes) {
  if (bytes === null) return null;
  try {
    if (!Buffer.isBuffer(bytes) || !bytes.length || bytes.length > 512) throw new Error('Invalid presence publisher checkpoint');
    const head = JSON.parse(bytes.toString('utf8'));
    if (!exact(head, ['epoch', 'digest', 'validUntilMs', 'minimumRevision', 'quarantined']) || !positive(head.epoch) ||
        !id(head.digest) || !positive(head.validUntilMs) || !Number.isSafeInteger(head.minimumRevision) ||
        head.minimumRevision < 0 || typeof head.quarantined !== 'boolean') throw new Error('Invalid presence publisher checkpoint');
    const canonical = Buffer.from(JSON.stringify({ epoch: head.epoch, digest: head.digest, validUntilMs: head.validUntilMs,
      minimumRevision: head.minimumRevision, quarantined: head.quarantined }));
    try { if (!bytes.equals(canonical)) throw new Error('Invalid presence publisher checkpoint'); } finally { canonical.fill(0); }
    return head;
  } finally { if (Buffer.isBuffer(bytes)) bytes.fill(0); }
}

async function matchesStoredPresencePublisherChain(tx, profileId, chain) {
  const head = readHead(await tx.getState(namespace, profileId));
  return head === null || (!head.quarantined && chainProvesPublisher(chain, head.epoch, head.digest));
}

async function observePresencePublisher(tx, designation, save) {
  if (!verifiedDesignations.has(designation)) return false;
  const { authorization, digest, epoch, previous, validFromMs } = designation;
  const key = authorization.profileId;
  const head = readHead(await tx.getState(namespace, key));
  const chain = verifiedChains.get(designation);
  if (head?.quarantined || (head && head.epoch > epoch)) return false;
  if (head?.epoch === epoch) {
    if (head.digest === digest) return true;
    if (save) await tx.putState(namespace, key, Buffer.from(JSON.stringify({ ...head, quarantined: true })));
    return false;
  }
  if (!save) return false;
  if (head && (validFromMs < head.validUntilMs || authorization.minimumRevision < head.minimumRevision)) return false;
  if (chain) {
    if (head && !chainProvesPublisher(chain, head.epoch, head.digest)) return false;
  } else if (head ? epoch !== head.epoch + 1 || previous !== head.digest : epoch !== 1) return false;
  await tx.putState(namespace, key, Buffer.from(JSON.stringify({ epoch, digest, validUntilMs: authorization.validUntilMs,
    minimumRevision: authorization.minimumRevision, quarantined: false })));
  return true;
}

module.exports = { observePresencePublisher, presencePublisherFrame, verifyPresencePublisher, readSignedPresencePublisher,
  readPresencePublisherChain, verifyPresencePublisherChain, loadPresencePublisherChain, storePresencePublisherChain,
  matchesStoredPresencePublisherChain, presencePublisherProofFields, encodePresencePublisherPredecessors,
  activePresencePublisherChain, chainProvesPublisher };
