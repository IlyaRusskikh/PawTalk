'use strict';

const { createHash } = require('node:crypto');
const { friendsProtectedStoreIdentity } = require('./friends-protected-store-identity.cjs');
const { isOwnDeviceCategory } = require('./friends-own-device-categories.cjs');

const space = 'own-device-temporary-choice';
const selectionSpace = 'own-device-temporary-selection';
const stores = new WeakMap();
const empty = Object.freeze({ revision: 0, status: 'closed', digest: null, approval: null });
const roomFields = ['serverId', 'authorityId', 'relayId', 'generationId'];
const hex = (value, size = 64) => typeof value === 'string' && value.length === size && !/[^0-9a-f]/.test(value);
const counter = value => Number.isSafeInteger(value) && value >= 0 && value < Number.MAX_SAFE_INTEGER;
const timestamp = value => Number.isSafeInteger(value) && value > 0;
const invalid = () => new Error('Invalid protected temporary own-device choice');

function paired(input) {
  const { storage, profileId, deviceId, peerDeviceId, signal, requireCurrent } = input ?? {};
  if (typeof storage?.transaction !== 'function' || ![profileId, deviceId, peerDeviceId].every(value => hex(value)) ||
      deviceId === peerDeviceId ||
      !(signal instanceof AbortSignal) || typeof requireCurrent !== 'function') throw invalid();
  return { storage, profileId, deviceId, peerDeviceId, signal, requireCurrent, pairKey: [profileId, deviceId, peerDeviceId].join('.') };
}

function readRoom(input) {
  if (!roomFields.every(field => hex(input?.[field], field === 'serverId' ? 32 : 64))) throw invalid();
  return Object.freeze(Object.fromEntries(roomFields.map(field => [field, input[field]])));
}

function keyFor(pair, room) {
  return createHash('sha256').update([pair.pairKey, ...Object.values(room)].join('.')).digest('hex');
}

function scoped(input) {
  const pair = paired(input);
  const temporaryRoom = readRoom(input.temporaryRoom);
  return { ...pair, temporaryRoom, key: keyFor(pair, temporaryRoom) };
}

async function selectedRoom(tx, pair) {
  const raw = await tx.getState(selectionSpace, pair.pairKey);
  if (raw === null) return null;
  try {
    if (raw.length > 384) throw invalid();
    const saved = JSON.parse(raw.toString('utf8'));
    const temporaryRoom = readRoom(saved?.temporaryRoom);
    if (JSON.stringify({ version: 1, temporaryRoom }) !== raw.toString('utf8')) throw invalid();
    return temporaryRoom;
  } finally { raw.fill(0); }
}

async function selectedKey(tx, pair) {
  const room = await selectedRoom(tx, pair);
  return room && keyFor(pair, room);
}

function live(scope) {
  return !scope.signal.aborted && scope.requireCurrent() === true;
}

function readApproval(input, digest) {
  const { rosterHead, permissionRevisions, permissionExpiresAtMs } = input ?? {};
  if (input?.digest !== digest || !hex(rosterHead) || !Array.isArray(permissionRevisions) || permissionRevisions.length !== 2 ||
      ![permissionRevisions[0], permissionRevisions[1]].every(counter) || !timestamp(permissionExpiresAtMs)) return null;
  if (input.category !== undefined && !isOwnDeviceCategory(input.category)) return null;
  return Object.freeze({ digest, rosterHead, permissionRevisions: Object.freeze([...permissionRevisions]), permissionExpiresAtMs,
    ...(input.category !== undefined && { category: input.category }) });
}

function sameApproval(left, right) {
  return JSON.stringify(left) === JSON.stringify(right);
}

async function read(tx, key) {
  const raw = await tx.getState(space, key);
  if (raw === null) return empty;
  try {
    if (raw.length > 768) throw invalid();
    const saved = JSON.parse(raw.toString('utf8'));
    const { revision, status, digest, revocationPending } = saved ?? {};
    const approval = saved?.approval === null ? null : readApproval(saved?.approval, digest);
    const choice = { revision, status, digest, approval, ...(status === 'closed' && { revocationPending }) };
    if (!timestamp(revision) || !hex(digest) || !['waiting', 'active', 'closed'].includes(status) ||
        (status === 'active' && !approval) || (status === 'closed' && (approval || typeof revocationPending !== 'boolean')) ||
        JSON.stringify({ version: 1, ...choice }) !== raw.toString('utf8')) throw invalid();
    return Object.freeze(choice);
  } finally {
    raw.fill(0);
  }
}

function gated(scope, work) {
  const identity = friendsProtectedStoreIdentity(scope.storage);
  let choices = stores.get(identity);
  if (!choices) stores.set(identity, choices = new Map());
  let gate = choices.get(scope.pairKey);
  if (!gate) choices.set(scope.pairKey, gate = { tail: null, leases: new Map() });
  const prune = () => {
    if (!gate.tail && !gate.leases.size && choices.get(scope.pairKey) === gate) choices.delete(scope.pairKey);
  };
  const job = (gate.tail ?? Promise.resolve()).catch(() => {}).then(() => work(gate.leases, prune));
  gate.tail = job;
  return job.finally(() => {
    if (gate.tail === job) gate.tail = null;
    prune();
  });
}

async function readTemporaryOwnDeviceChoice(input) {
  const scope = scoped(input);
  if (!live(scope)) return null;
  const value = await scope.storage.transaction(tx => read(tx, scope.key));
  return live(scope) ? value : null;
}

async function readTemporaryOwnDeviceSelection(input) {
  const pair = paired(input);
  if (!live(pair)) return null;
  const selected = await pair.storage.transaction(async tx => {
    const temporaryRoom = await selectedRoom(tx, pair);
    if (!temporaryRoom) return null;
    const choice = await read(tx, keyFor(pair, temporaryRoom));
    if (!choice.revision) throw invalid();
    return Object.freeze({ temporaryRoom, choice });
  });
  return live(pair) ? selected : null;
}

// Transactional read for an already selected, exact own-device pair. This is
// local consent evidence only; Relay permission and episode freshness remain
// separate gates at dispatch and import.
async function readTemporaryOwnDeviceSelectionFromTransaction(tx, { profileId, deviceId, peerDeviceId }) {
  if (![profileId, deviceId, peerDeviceId].every(value => hex(value)) || deviceId === peerDeviceId) throw invalid();
  await tx.readInboxActivityHead({ profileId });
  const pairKey = [profileId, deviceId, peerDeviceId].join('.');
  const temporaryRoom = await selectedRoom(tx, { pairKey });
  if (!temporaryRoom) return null;
  const choice = await read(tx, keyFor({ pairKey }, temporaryRoom));
  return choice.revision ? Object.freeze({ temporaryRoom, choice }) : null;
}

function change(scope, expectedRevision, select, selecting = false) {
  if (!Number.isSafeInteger(expectedRevision) || expectedRevision < 0) return null;
  return gated(scope, async leases => {
    if (!live(scope)) return null;
    let replaced = false;
    let switched = false;
    const requireLive = () => { if (!live(scope)) throw invalid(); };
    const result = await scope.storage.transaction(async tx => {
      requireLive();
      const current = await read(tx, scope.key);
      if (current.revision !== expectedRevision) return null;
      const selected = await selectedKey(tx, scope) === scope.key;
      const update = select(current, selected);
      if (!update || update === current) return update;
      if (current.revision >= Number.MAX_SAFE_INTEGER) throw invalid();
      const next = Object.freeze({ revision: current.revision + 1, ...update });
      const bytes = Buffer.from(JSON.stringify({ version: 1, ...next }));
      try { await tx.putState(space, scope.key, bytes); } finally { bytes.fill(0); }
      if (selecting && !selected) {
        const pointer = Buffer.from(JSON.stringify({ version: 1, temporaryRoom: scope.temporaryRoom }));
        try { await tx.putState(selectionSpace, scope.pairKey, pointer); } finally { pointer.fill(0); }
        switched = true;
      }
      replaced = true;
      return next;
    }, requireLive);
    if (replaced) for (const [release, key] of leases) if (switched || key === scope.key) release();
    return live(scope) ? result : null;
  });
}

// Persist the exact choice after native confirmation and before handing off
// the vote. The saved offer also lets an indeterminate response be reconciled.
function beginTemporaryOwnDeviceChoice(input, { expectedRevision, digest, approval: evidence = null } = {}) {
  if (!hex(digest)) return null;
  const approval = evidence === null ? null : readApproval(evidence, digest);
  if (evidence !== null && !approval) return null;
  return change(scoped(input), expectedRevision, (current, selected) => {
    if (current.digest !== digest) return { status: 'waiting', digest, approval };
    if (!selected || current.status === 'closed') return null;
    if (current.approval && approval && !sameApproval(current.approval, approval))
      return { status: 'waiting', digest, approval };
    return current.approval || !approval ? current : { status: 'waiting', digest, approval };
  }, true);
}

function settleTemporaryOwnDeviceChoice(input, { expectedRevision, result } = {}) {
  const { status, digest } = result ?? {};
  if (!['waiting', 'active'].includes(status) || !hex(digest)) return null;
  const approval = readApproval(result.approval, digest);
  if (!approval) return null;
  return change(scoped(input), expectedRevision, (current, selected) => {
    if (!selected || current.digest !== digest || current.status === 'closed' ||
        (current.approval && !sameApproval(current.approval, approval))) return null;
    if (current.status === 'active' || (status === current.status && current.approval)) return current;
    return { status, digest, approval };
  });
}

function closeTemporaryOwnDeviceChoice(input, { expectedRevision, digest } = {}) {
  if (!hex(digest)) return null;
  return change(scoped(input), expectedRevision, current => {
    if (current.digest !== digest) return null;
    return current.status === 'closed' ? current : { status: 'closed', digest, approval: null, revocationPending: true };
  });
}

function acknowledgeTemporaryOwnDeviceRevocation(input, { expectedRevision, digest } = {}) {
  if (!hex(digest)) return null;
  return change(scoped(input), expectedRevision, current => {
    if (current.status !== 'closed' || current.digest !== digest) return null;
    return current.revocationPending ? { status: 'closed', digest, approval: null, revocationPending: false } : current;
  });
}

async function acquireTemporaryOwnDeviceApproval(input, { expectedRevision, allowWaiting = false, clock = Date.now } = {}) {
  const scope = scoped(input);
  if (!timestamp(expectedRevision) || typeof allowWaiting !== 'boolean' || typeof clock !== 'function') return null;
  return gated(scope, async (leases, prune) => {
    if (!live(scope)) return null;
    const readSelected = async tx => await selectedKey(tx, scope) === scope.key ? read(tx, scope.key) : null;
    const saved = await scope.storage.transaction(readSelected);
    if (saved?.revision !== expectedRevision || !saved.approval || !(saved.status === 'active' || allowWaiting)) return null;
    const retired = new AbortController();
    const { profileId, deviceId, peerDeviceId, temporaryRoom } = scope;
    let observedAt = 0;
    function release() {
      if (retired.signal.aborted) return;
      scope.signal.removeEventListener('abort', release);
      leases.delete(release);
      retired.abort();
      prune();
    }
    function requireCurrent() {
      if (retired.signal.aborted) return false;
      const at = clock();
      if (live(scope) && timestamp(at) && at >= observedAt && at < saved.approval.permissionExpiresAtMs) {
        observedAt = at;
        return true;
      }
      release();
      return false;
    }
    if (!requireCurrent()) return null;
    leases.set(release, scope.key);
    scope.signal.addEventListener('abort', release, { once: true });
    const withCurrent = work => gated(scope, async () => {
      if (!requireCurrent()) return null;
      const current = await scope.storage.transaction(readSelected);
      if (current?.revision !== saved.revision || current.status !== saved.status || !sameApproval(current.approval, saved.approval)) {
        release();
        return null;
      }
      if (!requireCurrent()) return null;
      // The exact choice gate protects the handoff; SQLite is closed here.
      const result = await work();
      return requireCurrent() ? result : null;
    });
    return Object.freeze({ profileId, deviceId, peerDeviceId, temporaryRoom, ...saved.approval,
      signal: retired.signal, requireCurrent, withCurrent, release });
  });
}

module.exports = {
  readTemporaryOwnDeviceChoice, readTemporaryOwnDeviceSelection, readTemporaryOwnDeviceSelectionFromTransaction,
  beginTemporaryOwnDeviceChoice, settleTemporaryOwnDeviceChoice,
  closeTemporaryOwnDeviceChoice, acknowledgeTemporaryOwnDeviceRevocation, acquireTemporaryOwnDeviceApproval,
};
