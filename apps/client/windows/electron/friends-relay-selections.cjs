'use strict';

const { readPrivateContactCardRoutes } = require('./friends-contact-card.cjs');
const { queueFriendsConsentRevocationsFromTransaction } = require('./friends-consent-revocations.cjs');
const { captureFriendsRelayPolicy, friendsRelayDeniedFromTransaction,
  readFriendsRelayAutoAddFromTransaction } = require('./friends-relay-policy.cjs');
const { readCurrentFriendsRelayAdmissionFromTransaction } = require('./friends-relay-admissions.cjs');

const namespace = 'friends-relay-selection';
const maxRecordBytes = 1024;
const runningByScope = new Map();
const isId = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);

class SelectionRevoked extends Error {}

function normalizeRoute(input) {
  const route = readPrivateContactCardRoutes([input])?.[0];
  return route && isId(route.generationId) ? route : null;
}

function sameRoute(left, right) {
  return left === right || Boolean(left && right && left.relayId === right.relayId && left.generationId === right.generationId &&
    left.origin === right.origin && left.tlsFingerprint === right.tlsFingerprint);
}

function scopeFor(localProfileId, { localDeviceId, peerProfileId } = {}) {
  if (!isId(localDeviceId) || !isId(peerProfileId) || localProfileId === peerProfileId) throw new Error('Invalid Relay selection scope');
  return { localProfileId, localDeviceId, peerProfileId };
}

function keyFor({ localProfileId, localDeviceId, peerProfileId }) {
  return [localProfileId, localDeviceId, peerProfileId].join('.');
}

function encode(record) {
  return Buffer.from(JSON.stringify({ version: 1, ...record }));
}

async function readSelection(tx, scope) {
  const raw = await tx.getState(namespace, keyFor(scope));
  if (raw === null) return Object.freeze({ ...scope, revision: 0, route: null });
  let encoded;
  try {
    if (raw.length > maxRecordBytes) throw new Error('Invalid protected Relay selection');
    const input = JSON.parse(raw.toString('utf8'));
    const route = input?.route === null ? null : normalizeRoute(input?.route);
    if ((input?.route !== null && route === null) || !Number.isSafeInteger(input?.revision) || input.revision < 1) {
      throw new Error('Invalid protected Relay selection');
    }
    const record = Object.freeze({ ...scope, revision: input.revision, route });
    encoded = encode(record);
    if (!raw.equals(encoded)) throw new Error('Invalid protected Relay selection');
    return record;
  } catch {
    throw new Error('Invalid protected Relay selection');
  } finally {
    raw.fill(0);
    encoded?.fill(0);
  }
}

function withSelectionGate(scope, operation) {
  const key = keyFor(scope);
  const previous = runningByScope.get(key) ?? Promise.resolve();
  const running = previous.catch(() => {}).then(operation);
  runningByScope.set(key, running);
  return running.finally(() => {
    if (runningByScope.get(key) === running) runningByScope.delete(key);
  });
}

function readFriendsRelaySelectionFromTransaction(tx, { localProfileId, localDeviceId, peerProfileId }) {
  if (!isId(localProfileId)) throw new Error('Invalid Relay selection scope');
  return readSelection(tx, scopeFor(localProfileId, { localDeviceId, peerProfileId }));
}

// The only automatic writer runs inside the first authenticated local accept
// and its consent intent. An existing row includes the explicit removal fence.
async function selectFirstAcceptedRelayFromTransaction(tx, { localProfileId, localDeviceId, peerProfileId, route, nowMs }) {
  const scope = scopeFor(localProfileId, { localDeviceId, peerProfileId });
  const exact = normalizeRoute(route);
  if (!exact || (await readSelection(tx, scope)).revision !== 0 ||
      await readFriendsRelayAutoAddFromTransaction(tx, localProfileId) !== true ||
      await friendsRelayDeniedFromTransaction(tx, localProfileId, exact.relayId) ||
      !await readCurrentFriendsRelayAdmissionFromTransaction(tx, { profileId: localProfileId, deviceId: localDeviceId, route: exact, nowMs })) return false;
  const raw = encode(Object.freeze({ ...scope, revision: 1, route: exact }));
  try { await tx.insertState(namespace, keyFor(scope), raw); }
  finally { raw.fill(0); }
  return true;
}

// Main calls select for an explicit choice independently of any card import.
// Main supplies the protected storage capability already bound to localProfileId.
class FriendsRelaySelections {
  #storage;
  #localProfileId;
  #clock;

  constructor({ storage, localProfileId, clock = Date.now }) {
    if (typeof storage?.transaction !== 'function' || !isId(localProfileId) || typeof clock !== 'function') {
      throw new Error('Invalid Relay selection store');
    }
    this.#storage = storage;
    this.#localProfileId = localProfileId;
    this.#clock = clock;
  }

  read(input) {
    const scope = scopeFor(this.#localProfileId, input);
    return this.#storage.transaction(tx => readSelection(tx, scope));
  }

  select(input) {
    const route = normalizeRoute(input?.route);
    if (!route) throw new Error('Invalid selected Relay route');
    return this.#change(input, route);
  }

  revoke(input) {
    return this.#change(input, null);
  }

  #change(input, route) {
    const scope = scopeFor(this.#localProfileId, input);
    const { expectedRevision, requireCurrent, authorizeInTransaction } = input;
    if (!Number.isSafeInteger(expectedRevision) || expectedRevision < 0 || typeof requireCurrent !== 'function' ||
        (authorizeInTransaction !== undefined && typeof authorizeInTransaction !== 'function')) {
      throw new Error('Invalid Relay selection change');
    }
    const requireLive = () => {
      if (requireCurrent() !== true) throw new SelectionRevoked();
    };
    return withSelectionGate(scope, () => this.#storage.transaction(async tx => {
      requireLive();
      if (authorizeInTransaction && await authorizeInTransaction(tx) !== true) throw new SelectionRevoked();
      if (route && await friendsRelayDeniedFromTransaction(tx, this.#localProfileId, route.relayId)) throw new SelectionRevoked();
      const current = await readSelection(tx, scope);
      requireLive();
      if (expectedRevision !== current.revision) return { status: 'conflict' };
      if (current.revision !== 0 && sameRoute(current.route, route)) return { status: 'unchanged', selection: current };
      if (current.revision === Number.MAX_SAFE_INTEGER) throw new Error('Relay selection revision exhausted');
      const selection = Object.freeze({ ...scope, revision: current.revision + 1, route });
      const raw = encode(selection);
      try {
        await tx.putState(namespace, keyFor(scope), raw);
        if (current.route) {
          await queueFriendsConsentRevocationsFromTransaction(tx, { ...scope, route: current.route, nowMs: this.#clock() });
        }
        requireLive();
        return { status: route === null ? 'revoked' : 'selected', selection };
      } finally {
        raw.fill(0);
      }
    })).catch(error => {
      if (error instanceof SelectionRevoked) return { status: 'locked' };
      throw error;
    });
  }

  // Acquire only when the caller independently supplies the exact expected
  // route. The lease guards local selection and does not validate admission,
  // the TLS session, possession of device keys or current roster membership.
  async acquire({ route: expected, requireCurrent, ...input }) {
    const route = normalizeRoute(expected);
    if (!route || typeof requireCurrent !== 'function' || requireCurrent() !== true) return null;
    const policy = captureFriendsRelayPolicy(this.#localProfileId);
    const live = () => requireCurrent() === true && policy.current();
    if (!live()) return null;
    const scope = scopeFor(this.#localProfileId, input);
    const selection = await this.#storage.transaction(async tx =>
      await friendsRelayDeniedFromTransaction(tx, this.#localProfileId, route.relayId) ? null : readSelection(tx, scope));
    if (!selection || !sameRoute(selection.route, route) || !live()) return null;
    return Object.freeze({ selection, withCurrent: work => this.withCurrent(selection, work, live),
      policySignal: policy.signal, policyCurrent: live });
  }

  withCurrent(snapshot, work, requireCurrent) {
    const scope = scopeFor(this.#localProfileId, snapshot);
    const route = normalizeRoute(snapshot?.route);
    const { revision } = snapshot;
    if (snapshot.localProfileId !== this.#localProfileId || !route || !Number.isSafeInteger(revision) || revision < 1 ||
        typeof work !== 'function' || typeof requireCurrent !== 'function') return Promise.resolve(null);
    const policy = captureFriendsRelayPolicy(this.#localProfileId);
    const live = () => requireCurrent() === true && policy.current();
    return withSelectionGate(scope, async () => {
      if (!live()) return null;
      const current = await this.#storage.transaction(async tx =>
        await friendsRelayDeniedFromTransaction(tx, this.#localProfileId, route.relayId) ? null : readSelection(tx, scope));
      if (!current || current.revision !== revision || !sameRoute(current.route, route) || !live()) return null;
      // Hold the selection gate, with no writer open, just through the final
      // protected handoff. Work may open its own transaction. It must not wait
      // for a network reply or call another selection operation on this slot.
      return work(current, live);
    });
  }
}

module.exports = { FriendsRelaySelections, readFriendsRelaySelectionFromTransaction, selectFirstAcceptedRelayFromTransaction };
