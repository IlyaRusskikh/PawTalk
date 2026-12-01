'use strict';

const { copyDMAddress } = require('./dm-message-delivery.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { acceptedFriendsEpisode } = require('./friends-accepted-episode.cjs');
const { relayRouteProposalKind, decodeRelayRouteProposal, readSignedRelayRouteProposal,
  sameProposalRoute } = require('./dm-relay-route-proposal.cjs');

const inbox = 'friends-relay-route-proposal';
const maxRecent = 16;
const maxRecordBytes = 8192;
const isId = value => typeof value === 'string' && /^[a-f0-9]{64}(?![\s\S])/.test(value);
const validTime = value => Number.isSafeInteger(value) && value > 0;
const invalid = () => new Error('Invalid protected Friends Relay proposal');
const keyFor = address => [address.recipientProfileId, address.recipientDeviceId, address.senderProfileId, address.senderDeviceId].join('.');

function validAddress(left, right) {
  return Object.entries(right).every(([key, value]) => left[key] === value);
}

async function readRecord(tx, address) {
  const raw = await tx.getState(inbox, keyFor(address));
  if (raw === null) return null;
  let canonical;
  try {
    if (!Buffer.isBuffer(raw) || !raw.length || raw.length > maxRecordBytes) throw invalid();
    const record = JSON.parse(raw.toString('utf8'));
    const proposal = readSignedRelayRouteProposal(record.proposal);
    if (!proposal || keyFor(proposal.address) !== keyFor(address) || !validTime(record.observedAtMs) ||
        !Array.isArray(record.recent) || !record.recent.length || record.recent.length > maxRecent) throw invalid();
    const seen = new Set();
    const recent = record.recent.map(({ envelopeId, digest, carrier, expiresAtMs }) => {
      if (![envelopeId, digest, carrier].every(isId) || seen.has(envelopeId) || !validTime(expiresAtMs)) throw invalid();
      seen.add(envelopeId);
      return { envelopeId, digest, carrier, expiresAtMs };
    });
    const checked = { version: 1, proposal, observedAtMs: record.observedAtMs, recent };
    canonical = Buffer.from(JSON.stringify(checked));
    if (!raw.equals(canonical)) throw invalid();
    return checked;
  } finally { if (Buffer.isBuffer(raw)) raw.fill(0); canonical?.fill(0); }
}

async function currentFriendsRouteProposalEpisode(tx, storage, localProfileId, peerId, nowMs) {
  const pairs = new FriendsPairStore({ storage, localProfileId });
  const record = await pairs.readPairFromTransaction(tx, localProfileId, peerId);
  if (!record?.peerRoot || record.pair.changedAtMs > nowMs) return null;
  const episodeId = acceptedFriendsEpisode(record.pair, localProfileId, peerId);
  return episodeId ? { root: record.peerRoot, episodeId } : null;
}

async function writeRecord(tx, address, record) {
  const raw = Buffer.from(JSON.stringify(record));
  try { await tx.putState(inbox, keyFor(address), raw); }
  finally { raw.fill(0); }
}

async function readRelayRouteProposalReceipt(tx, address) {
  if (typeof tx.getState !== 'function') return null;
  const record = await readRecord(tx, address);
  return record?.recent.find(entry => entry.envelopeId === address.envelopeId) ?? null;
}

function createFriendsRelayProposalReceiver({ storage, address: input, carrier, carrierRoute, requireCurrent, verifyPair,
  supportsRendezvous = () => true, clock }) {
  const address = copyDMAddress(input);
  async function current(tx) {
    if (requireCurrent() !== true || await verifyPair(tx) !== true) throw invalid();
    const now = clock();
    const pair = await currentFriendsRouteProposalEpisode(tx, storage, address.recipientProfileId, address.senderProfileId, now);
    if (!validTime(now) || !pair || requireCurrent() !== true) throw invalid();
    return { now, ...pair };
  }
  async function stage(tx, target, plaintext, digest, envelopeExpiresAtMs) {
    const state = await current(tx);
    const proof = decodeRelayRouteProposal(plaintext);
    if (!proof || (proof.rendezvous && supportsRendezvous() !== true) || !validAddress(target, address) || !validAddress(proof.address, address) ||
        proof.root !== state.root || proof.episodeId !== state.episodeId || proof.carrier !== carrier ||
        sameProposalRoute(proof.route, carrierRoute) || !validTime(envelopeExpiresAtMs) || envelopeExpiresAtMs <= state.now ||
        envelopeExpiresAtMs > proof.expiresAtMs || proof.issuedAtMs > state.now + 30_000 || !isId(digest)) throw invalid();
    const previous = await readRecord(tx, address);
    if (previous?.observedAtMs > state.now) throw invalid();
    const sameEpisode = previous?.proposal.episodeId === state.episodeId;
    if (sameEpisode && proof.revision === previous.proposal.revision) throw invalid();
    if (sameEpisode && proof.revision > previous.proposal.revision && proof.issuedAtMs < previous.proposal.issuedAtMs) throw invalid();
    const proposal = sameEpisode && proof.revision < previous.proposal.revision ? previous.proposal : proof;
    const recent = sameEpisode ? previous.recent.filter(entry => entry.expiresAtMs > state.now).slice(-(maxRecent - 1)) : [];
    await writeRecord(tx, address, { version: 1, proposal, observedAtMs: state.now,
      recent: [...recent, { envelopeId: address.envelopeId, digest, carrier, expiresAtMs: envelopeExpiresAtMs }] });
    return { kind: relayRouteProposalKind, duplicate: false };
  }
  async function retry(tx, target, receipt, digest, envelopeExpiresAtMs) {
    const state = await current(tx);
    const saved = await readRecord(tx, address);
    if (!validAddress(target, address) || saved?.proposal.episodeId !== state.episodeId || saved.observedAtMs > state.now ||
        receipt.carrier !== carrier || receipt.envelopeId !== address.envelopeId || receipt.digest !== digest ||
        envelopeExpiresAtMs !== receipt.expiresAtMs || receipt.expiresAtMs <= state.now) throw invalid();
    return { kind: relayRouteProposalKind, duplicate: true };
  }
  return { stage, retry };
}

async function readCurrentFriendsRelayProposalFromTransaction(tx, { storage, profileId, deviceId, peerId, peerDeviceId,
  requireCurrent, clock = Date.now }) {
  if (![profileId, deviceId, peerId, peerDeviceId].every(isId) || profileId === peerId || requireCurrent() !== true) return null;
  const address = { senderProfileId: peerId, senderDeviceId: peerDeviceId, recipientProfileId: profileId, recipientDeviceId: deviceId };
  const at = clock();
  const record = await readRecord(tx, address);
  const pair = record && await currentFriendsRouteProposalEpisode(tx, storage, profileId, peerId, at);
  const now = clock();
  if (!pair || !validTime(at) || !validTime(now) || now < at || now < record.observedAtMs ||
      record.proposal.root !== pair.root || record.proposal.episodeId !== pair.episodeId ||
      requireCurrent() !== true) return null;
  if (now >= record.proposal.expiresAtMs) {
    if (record.observedAtMs < record.proposal.expiresAtMs) {
      await writeRecord(tx, address, { ...record, observedAtMs: now });
    }
    return null;
  }
  return record.proposal;
}

async function readCurrentFriendsRelayProposal(input) {
  const { profileId, deviceId, peerId, peerDeviceId, requireCurrent } = input;
  if (![profileId, deviceId, peerId, peerDeviceId].every(isId) || profileId === peerId || requireCurrent() !== true) return null;
  return input.storage.transaction(async tx => {
    const proposal = await readCurrentFriendsRelayProposalFromTransaction(tx, input);
    if (!proposal) return null;
    return Object.freeze({ route: proposal.route, revision: proposal.revision, expiresAtMs: proposal.expiresAtMs });
  }, () => { if (input.requireCurrent() !== true) throw invalid(); });
}

module.exports = { createFriendsRelayProposalReceiver, currentFriendsRouteProposalEpisode,
  readRelayRouteProposalReceipt, readCurrentFriendsRelayProposal, readCurrentFriendsRelayProposalFromTransaction };
