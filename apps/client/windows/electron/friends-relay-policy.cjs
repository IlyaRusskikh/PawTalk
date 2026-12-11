'use strict';

const { randomBytes } = require('node:crypto');

const namespace = 'friends-relay-local-policy';
const autoAddNamespace = 'friends-relay-auto-add';
const autoRouteNamespace = 'friends-relay-auto-route';
const candidatePolicyNamespace = 'friends-relay-candidate-policy';
const maxBytes = 256 * 1024;
const pending = new Map();
const identifier = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const invalid = () => new Error('Invalid protected Friends Relay policy');

function epoch(profileId) {
  if (!identifier(profileId)) throw invalid();
  let state = pending.get(profileId);
  if (!state) {
    state = { controller: new AbortController(), candidateController: new AbortController(), writes: 0 };
    pending.set(profileId, state);
  }
  return state;
}

function captureFriendsRelayPolicy(profileId) {
  const state = epoch(profileId);
  const { signal } = state.controller;
  return Object.freeze({ signal, current: () => !signal.aborted && state.writes === 0 });
}

function captureFriendsRelayCandidatePolicy(profileId) {
  const state = epoch(profileId);
  const signal = AbortSignal.any([state.controller.signal, state.candidateController.signal]);
  return Object.freeze({ signal, current: () => !signal.aborted && state.writes === 0 });
}

function encode(deniedRelayIds) { return Buffer.from(JSON.stringify({ version: 1, deniedRelayIds })); }

async function readFriendsRelayPolicyFromTransaction(tx, profileId) {
  if (!identifier(profileId)) throw invalid();
  const raw = await tx.getState(namespace, profileId);
  if (raw === null) return { deniedRelayIds: [] };
  let canonical;
  try {
    if (!Buffer.isBuffer(raw) || !raw.length || raw.length > maxBytes) throw invalid();
    const data = JSON.parse(raw.toString('utf8'));
    const { deniedRelayIds } = data ?? {};
    if (!Array.isArray(deniedRelayIds) || deniedRelayIds.some((id, index) => !identifier(id) ||
        (index > 0 && deniedRelayIds[index - 1] >= id))) throw invalid();
    canonical = encode(deniedRelayIds);
    if (!raw.equals(canonical)) throw invalid();
    return { deniedRelayIds };
  } finally {
    if (Buffer.isBuffer(raw)) raw.fill(0);
    canonical?.fill(0);
  }
}

async function friendsRelayDeniedFromTransaction(tx, profileId, relayId) {
  if (!identifier(relayId)) throw invalid();
  return (await readFriendsRelayPolicyFromTransaction(tx, profileId)).deniedRelayIds.includes(relayId);
}

async function readFriendsRelayAutoAddFromTransaction(tx, profileId) {
  if (!identifier(profileId)) throw invalid();
  const raw = await tx.getState(autoAddNamespace, profileId);
  if (raw === null) return true;
  try {
    return Buffer.isBuffer(raw) && raw.length === 2 && raw[0] === 1 && raw[1] <= 1 ? raw[1] === 1 : null;
  } finally { if (Buffer.isBuffer(raw)) raw.fill(0); }
}

// Qualification-only local preference. Missing legacy records stay disabled.
async function readFriendsRelayAutoRouteFromTransaction(tx, profileId) {
  if (!identifier(profileId)) throw invalid();
  const raw = await tx.getState(autoRouteNamespace, profileId);
  if (raw === null) return false;
  try {
    return Buffer.isBuffer(raw) && raw.length === 2 && raw[0] === 1 && raw[1] <= 1 ? raw[1] === 1 : null;
  } finally { if (Buffer.isBuffer(raw)) raw.fill(0); }
}

async function setFriendsRelayAutoRouteFromTransaction(tx, profileId, enabled) {
  if (!identifier(profileId) || typeof enabled !== 'boolean') throw invalid();
  const raw = Buffer.from([1, Number(enabled)]);
  try { await tx.putState(autoRouteNamespace, profileId, raw); }
  finally { raw.fill(0); }
}

async function readFriendsRelayCandidatePolicyFromTransaction(tx, profileId) {
  const enabled = await readFriendsRelayAutoAddFromTransaction(tx, profileId);
  const bytes = await tx.getState(candidatePolicyNamespace, profileId);
  try {
    if (enabled === null || (bytes !== null && (!Buffer.isBuffer(bytes) || bytes.length !== 16))) throw invalid();
    return { enabled, revision: bytes?.toString('hex') ?? 'initial' };
  } finally { if (Buffer.isBuffer(bytes)) bytes.fill(0); }
}

async function changeCandidatePolicyRevision(tx, profileId) {
  const bytes = randomBytes(16);
  try { await tx.putState(candidatePolicyNamespace, profileId, bytes); }
  finally { bytes.fill(0); }
}

async function setFriendsRelayAutoAddFromTransaction(tx, profileId, enabled) {
  if (typeof enabled !== 'boolean') throw invalid();
  const current = await readFriendsRelayAutoAddFromTransaction(tx, profileId);
  if (current === null) return 'unavailable';
  if (current === enabled) return 'unchanged';
  const state = epoch(profileId);
  const previous = state.candidateController;
  state.candidateController = new AbortController();
  previous.abort();
  const raw = Buffer.from([1, Number(enabled)]);
  try {
    await tx.putState(autoAddNamespace, profileId, raw);
    await changeCandidatePolicyRevision(tx, profileId);
  }
  finally { raw.fill(0); }
  return 'updated';
}

class PolicyRevoked extends Error {}

async function changeFriendsRelayDenylist({ storage, profileId, relayId, denied, requireCurrent, authorizeInTransaction }) {
  if (!identifier(relayId) || typeof denied !== 'boolean' || typeof requireCurrent !== 'function' ||
      (authorizeInTransaction !== undefined && typeof authorizeInTransaction !== 'function') || !requireCurrent()) return 'unavailable';
  const state = epoch(profileId);
  const requireLive = () => { if (!requireCurrent()) throw new PolicyRevoked(); };
  let fenced = false;
  try {
    return await storage.transaction(async tx => {
      requireLive();
      if (authorizeInTransaction && !await authorizeInTransaction(tx)) throw new PolicyRevoked();
      const { deniedRelayIds } = await readFriendsRelayPolicyFromTransaction(tx, profileId);
      if (deniedRelayIds.includes(relayId) === denied) return 'unchanged';
      const updated = denied ? [...deniedRelayIds, relayId].sort() : deniedRelayIds.filter(id => id !== relayId);
      const raw = encode(updated);
      try {
        if (raw.length > maxBytes) return 'unavailable';
        requireLive();
        // Stop old leases before publishing the local policy. Starting a new
        // route while this writer is unresolved is unsafe even on rollback.
        fenced = true;
        state.writes++;
        const retired = state.controller;
        state.controller = new AbortController();
        retired.abort();
        await tx.putState(namespace, profileId, raw);
        await changeCandidatePolicyRevision(tx, profileId);
        return 'updated';
      } finally { raw.fill(0); }
    }, requireLive);
  } catch (error) {
    if (error instanceof PolicyRevoked) return 'unavailable';
    throw error;
  } finally {
    if (fenced) state.writes--;
  }
}

module.exports = { captureFriendsRelayPolicy, captureFriendsRelayCandidatePolicy, readFriendsRelayPolicyFromTransaction, friendsRelayDeniedFromTransaction,
  readFriendsRelayAutoAddFromTransaction, readFriendsRelayAutoRouteFromTransaction, setFriendsRelayAutoRouteFromTransaction,
  readFriendsRelayCandidatePolicyFromTransaction, setFriendsRelayAutoAddFromTransaction, changeFriendsRelayDenylist };
