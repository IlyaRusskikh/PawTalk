'use strict';

const { createHash } = require('node:crypto');
const { maximumRosterChainProofs } = require('../../../../../shared/dm-roster-checkpoint.mjs');
const { friendsProfileIdForRoot } = require('../friends-root-public.cjs');
const { readSignedRosterDevice } = require('../dm-roster-reader.cjs');
const { loadPresencePublisherChain, storePresencePublisherChain, readSignedPresencePublisher, readPresencePublisherChain,
  verifyPresencePublisherChain, observePresencePublisher, activePresencePublisherChain,
  chainProvesPublisher, matchesStoredPresencePublisherChain } = require('./friends-presence-publisher.cjs');

const namespace = 'own-presence-publisher-incoming';
const maxPageBytes = 1792;
const id = value => typeof value === 'string' && value.length === 64 && !/[^0-9a-f]/.test(value);
const pageIndex = value => Number.isSafeInteger(value) && value >= 1 && value <= maximumRosterChainProofs;

class AwaitingPublisherPage extends Error {
  constructor(page) {
    super('Missing earlier publisher handoff page');
    this.page = page;
  }
}
const exact = (value, names) => value && typeof value === 'object' && Reflect.ownKeys(value).length === names.length &&
  names.every(name => Object.hasOwn(value, name));
const digest = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
const invalid = () => Error('Invalid protected presence publisher handoff');

function createPresencePublisherHandoff({ context, profileKey, roster, clock }) {
  const { profileId, senderDeviceId, recipientDeviceId, rosterHead } = context;
  const lookup = (deviceId, nowMs) => readSignedRosterDevice({ pinnedRoot: profileKey, proof: roster, deviceId, nowMs });
  if (friendsProfileIdForRoot(profileKey) !== profileId ||
      [senderDeviceId, recipientDeviceId].some(deviceId => lookup(deviceId, clock())?.rosterHead !== rosterHead)) throw invalid();
  const key = `${profileId}.${senderDeviceId}.${recipientDeviceId}`;

  async function currentChain(tx) {
    const saved = await loadPresencePublisherChain(tx, profileId, profileKey);
    const now = clock();
    const active = activePresencePublisherChain(saved, now);
    const proofs = active.map(item => item.proof);
    if (!verifyPresencePublisherChain({ proofs, profileKey, roster, nowMs: now }) ||
        !await matchesStoredPresencePublisherChain(tx, profileId, active)) return null;
    return { proofs, chainDigest: digest(proofs), expiresAtMs: proofs.at(-1).validUntilMs };
  }

  async function capture(tx, page, expiresAtMs) {
    if (!pageIndex(page)) return null;
    const chain = await currentChain(tx);
    if (!chain?.proofs[page - 1] || expiresAtMs > chain.expiresAtMs) return null;
    return { page, count: chain.proofs.length, chainDigest: chain.chainDigest, proof: chain.proofs[page - 1] };
  }

  function body(binding, envelopeId, expiresAtMs, payload) {
    return { version: 1, kind: 'own-presence-publisher-handoff', binding, envelopeId, expiresAtMs, ...payload };
  }

  async function readAssembly(tx) {
    const bytes = await tx.getState(namespace, key);
    if (bytes === null) return null;
    try {
      if (!Buffer.isBuffer(bytes) || !bytes.length || bytes.length > maximumRosterChainProofs * maxPageBytes) throw invalid();
      const current = JSON.parse(bytes.toString('utf8'));
      if (!exact(current, ['binding', 'expiresAtMs', 'chainDigest', 'count', 'proofs']) || !id(current.binding) ||
          !Number.isSafeInteger(current.expiresAtMs) || !id(current.chainDigest) || !pageIndex(current.count) ||
          !Array.isArray(current.proofs) || current.proofs.length > current.count ||
          !readPresencePublisherChain(current.proofs, profileKey)) throw invalid();
      return current;
    } finally { if (Buffer.isBuffer(bytes)) bytes.fill(0); }
  }

  async function apply(tx, plaintext, binding, envelopeId, expiresAtMs) {
    if (!Buffer.isBuffer(plaintext) || !plaintext.length || plaintext.length > maxPageBytes) throw invalid();
    const input = JSON.parse(plaintext.toString('utf8'));
    const { page, count, chainDigest } = input;
    const claim = readSignedPresencePublisher(input.proof, profileKey);
    if (!pageIndex(page) || !pageIndex(count) || count < page || !id(chainDigest) || !claim ||
        JSON.stringify(body(binding, envelopeId, expiresAtMs, { page, count, chainDigest, proof: claim.proof })) !== plaintext.toString('utf8')) throw invalid();
    const previous = await readAssembly(tx);
    const same = previous?.binding === binding && previous.chainDigest === chainDigest && previous.count === count &&
      previous.expiresAtMs === expiresAtMs && clock() < previous.expiresAtMs;
    if (same && previous.proofs[page - 1]) {
      if (JSON.stringify(previous.proofs[page - 1]) !== JSON.stringify(claim.proof)) throw invalid();
      return 'duplicate';
    }
    const expected = same ? previous.proofs.length + 1 : 1;
    if (page > expected) throw new AwaitingPublisherPage(page);
    if (page !== expected) throw invalid();
    const proofs = [...(same ? previous.proofs : []), claim.proof];
    const chain = readPresencePublisherChain(proofs, profileKey);
    if (!chain) throw invalid();
    if (page === count) {
      if (digest(proofs) !== chainDigest) throw invalid();
      const designation = verifyPresencePublisherChain({ proofs, profileKey, roster, nowMs: clock() });
      if (!designation) throw invalid();
      const installed = (await loadPresencePublisherChain(tx, profileId, profileKey)).at(-1);
      if (installed && !chainProvesPublisher(chain, installed.proof.epoch, installed.digest)) return 'stale';
      if (!await observePresencePublisher(tx, designation, true)) return 'stale';
      await storePresencePublisherChain(tx, profileId, chain);
    }
    const bytes = Buffer.from(JSON.stringify({ binding, expiresAtMs, chainDigest, count, proofs }));
    try { await tx.putState(namespace, key, bytes); } finally { bytes.fill(0); }
    return page === count ? 'applied' : 'staged';
  }

  return Object.freeze({ capture, currentChain, body, apply });
}

module.exports = { createPresencePublisherHandoff, AwaitingPublisherPage };
