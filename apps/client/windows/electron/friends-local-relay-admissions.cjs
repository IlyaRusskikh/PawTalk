'use strict';

const { createHash } = require('node:crypto');
const { readTemporaryRoomEnrollmentProof } = require('./friends-relay-capabilities.cjs');
const { validRelayPublicationGrant } = require('./dm-relay-session.cjs');
const { captureFriendsRelayPolicy, friendsRelayDeniedFromTransaction } = require('./friends-relay-policy.cjs');

const namespace = 'friends-temp-relay-admission';
const writes = new Map();
const identifier = value => typeof value === 'string' && value.length === 64 && /^[a-f0-9]{64}$/.test(value);
const time = value => Number.isSafeInteger(value) && value > 0;

function temporaryRelayAuthorityId(endpointId, scope, revision) {
  return createHash('sha256').update('pawtalk-private-temporary-relay-route-v1\0').update(JSON.stringify([
    endpointId, scope, revision,
  ])).digest('hex');
}

function withGrantGate(key, work) {
  const operation = (writes.get(key) ?? Promise.resolve()).catch(() => {}).then(work);
  writes.set(key, operation);
  return operation.finally(() => {
    if (writes.get(key) === operation) writes.delete(key);
  });
}

// No discovery index, address, pin or route card. An independently joined
// Community and a fresh exact temporary capability supply the route again.
function createLocalRelayEnrollmentAdmissions({ storage, profileId, deviceId, community, route, clock = Date.now,
  withCurrentCommunity }) {
  const { serverId, origin, tlsFingerprint, cutoverDigest, anchorDigest } = community;
  const { relayId, generationId } = route;
  if (!identifier(profileId) || !identifier(deviceId) || typeof serverId !== 'string' || serverId.length !== 32 || !/^[a-f0-9]{32}$/.test(serverId) ||
      ![relayId, generationId, tlsFingerprint, cutoverDigest, anchorDigest].every(identifier) || route.origin !== origin ||
      route.tlsFingerprint !== tlsFingerprint || typeof clock !== 'function' || typeof withCurrentCommunity !== 'function') {
    throw new TypeError('Invalid local Relay enrollment scope');
  }
  const key = `${profileId}.${deviceId}.${serverId}`;
  const scope = Object.freeze({ origin, relayId, generationId, fingerprint: tlsFingerprint, profileId, deviceId });
  const binding = createHash('sha256').update('pawtalk-private-temporary-relay-admission-v1\0')
    .update(JSON.stringify([serverId, origin, tlsFingerprint, cutoverDigest, anchorDigest, relayId, generationId])).digest('hex');
  const liveRoute = () => readTemporaryRoomEnrollmentProof(route, origin, tlsFingerprint) === route;

  function matches(target, grantId) {
    const expected = { ...scope, grantId };
    return target && Object.keys(target).length === Object.keys(expected).length &&
      Object.entries(expected).every(([field, value]) => Object.hasOwn(target, field) && target[field] === value);
  }

  async function readRecord(tx) {
    const bytes = await tx.getState(namespace, key);
    if (bytes === null) return { revision: 0 };
    try {
      if (bytes.length > 512) throw new Error('Invalid local Relay enrollment');
      const record = JSON.parse(bytes.toString('utf8'));
      if (!identifier(record?.relayId) || !identifier(record.generationId) || !validRelayPublicationGrant(record.grantId) ||
          !time(record.expiresAtMs) || !time(record.revision) || ![1, 2].includes(record.version) ||
          (record.version === 2 && !identifier(record.binding))) throw new Error('Invalid local Relay enrollment');
      return record;
    } finally {
      bytes.fill(0);
    }
  }

  function currentRecord(record, now) {
    return record.version === 2 && record.binding === binding && record.relayId === relayId && record.generationId === generationId &&
      time(now) && now < record.expiresAtMs;
  }

  function resultFor(record, now) {
    if (!currentRecord(record, now) || !liveRoute()) return null;
    return Object.freeze({ ...scope, grantId: record.grantId, expiresAtMs: record.expiresAtMs });
  }

  function hasAuthority(record, endpointId, authorityId) {
    return temporaryRelayAuthorityId(endpointId, { ...scope, grantId: record.grantId }, record.revision) === authorityId;
  }

  async function acquireLease({ requireCurrent, signal, authorizeRecord }) {
    if (typeof requireCurrent !== 'function') return null;
    const policy = captureFriendsRelayPolicy(profileId);
    const live = () => !signal?.aborted && policy.current() && requireCurrent() === true;
    let observedAt = 0;
    function liveTime() {
      if (!live()) return null;
      const at = clock();
      if (!time(at) || at < observedAt) return null;
      observedAt = at;
      return at;
    }
    if (liveTime() === null) return null;
    const permitted = () => withCurrentCommunity(() => storage.transaction(async tx =>
      await friendsRelayDeniedFromTransaction(tx, profileId, relayId) ? null : readRecord(tx)));
    const record = await permitted();
    if (!record || !currentRecord(record, liveTime()) || !authorizeRecord(record)) return null;
    const result = Object.freeze({ ...scope, grantId: record.grantId, expiresAtMs: record.expiresAtMs });
    const admission = Object.freeze({ result, revision: record.revision });
    return Object.freeze({ admission, policyCurrent: live, policySignal: policy.signal,
      withCurrentGrant(expected, work) {
        if (!matches(expected, result.grantId) || typeof work !== 'function') return Promise.resolve(null);
        return withGrantGate(key, async () => {
          let open = true;
          const requireGrant = () => {
            const now = open ? liveTime() : null;
            return now !== null && now < result.expiresAtMs;
          };
          try {
            if (!requireGrant()) return null;
            const checked = await permitted();
            if (checked?.revision !== admission.revision || checked.binding !== binding || checked.grantId !== result.grantId ||
                checked.expiresAtMs !== result.expiresAtMs || !authorizeRecord(checked) || !requireGrant()) return null;
            // Callers also hold the Community/roster gates at the actual
            // handoff, in the same order as public Relay publication.
            return await work(requireGrant);
          } finally {
            open = false;
          }
        });
      },
    });
  }

  return Object.freeze({
    // A caller already holding a protected writer may check this exact room
    // without opening another transaction. It still needs the live Community
    // authority, current local policy and the original capability object.
    async readCurrentFromTransaction(tx, { requireCurrent, signal } = {}) {
      if (typeof tx?.getState !== 'function' || typeof requireCurrent !== 'function') return null;
      const policy = captureFriendsRelayPolicy(profileId);
      const live = () => !signal?.aborted && policy.current() && requireCurrent() === true && liveRoute();
      if (!live()) return null;
      return withCurrentCommunity(async () => {
        const now = clock();
        const record = await readRecord(tx);
        if (!live() || await friendsRelayDeniedFromTransaction(tx, profileId, relayId)) return null;
        const result = resultFor(record, now);
        return result && live() ? Object.freeze({ result, revision: record.revision }) : null;
      });
    },
    // This local comparison prevents a persisted return route from probing a
    // replacement endpoint. A live capability is still required for use.
    async matchesAuthority({ endpointId, authorityId }) {
      if (!identifier(endpointId) || !identifier(authorityId)) return false;
      return await withCurrentCommunity(() => storage.transaction(async tx => {
        const record = await readRecord(tx);
        if (!currentRecord(record, clock()) || await friendsRelayDeniedFromTransaction(tx, profileId, relayId)) return false;
        return hasAuthority(record, endpointId, authorityId);
      })) === true;
    },
    async read(query) {
      if (query.deviceId !== deviceId || query.relayId !== relayId) throw new Error('Invalid local Relay enrollment scope');
      const snapshot = await withCurrentCommunity(() => storage.transaction(async tx => {
        const record = await readRecord(tx);
        const denied = await friendsRelayDeniedFromTransaction(tx, profileId, relayId);
        return { revision: record.revision, result: denied ? null : resultFor(record, clock()) };
      }));
      return Object.freeze(snapshot ?? { revision: 0, result: null });
    },
    async save({ result, expectedRevision, requireCurrent, signal }) {
      const { expiresAtMs, ...target } = result;
      const current = () => !signal?.aborted && requireCurrent() === true && liveRoute() && time(expiresAtMs) && expiresAtMs > clock();
      if (!matches(target, result.grantId) || !validRelayPublicationGrant(result.grantId) || !current()) return null;
      return withGrantGate(key, () => withCurrentCommunity(() => storage.transaction(async tx => {
        const previous = await readRecord(tx);
        if (previous.revision !== expectedRevision || !current() || await friendsRelayDeniedFromTransaction(tx, profileId, relayId)) return null;
        if (previous.version === 2 && previous.binding === binding && previous.grantId === result.grantId &&
            previous.expiresAtMs === expiresAtMs) return { status: 'unchanged' };
        if (!time(previous.revision + 1)) return null;
        const record = Buffer.from(JSON.stringify({ version: 2, revision: previous.revision + 1,
          relayId, generationId, grantId: result.grantId, expiresAtMs, binding }));
        try {
          await tx.putState(namespace, key, record);
        } finally {
          record.fill(0);
        }
        if (!current()) throw new Error('Local Relay enrollment authority changed');
        return { status: 'saved' };
      }, () => {
        if (!current()) throw new Error('Local Relay enrollment authority changed');
      })));
    },
    async acquire({ scope: supplied, requireCurrent, signal }) {
      if (!matches(supplied, supplied?.grantId) || !validRelayPublicationGrant(supplied.grantId) ||
          typeof requireCurrent !== 'function') return null;
      return acquireLease({ signal, requireCurrent: () => requireCurrent() === true && liveRoute(),
        authorizeRecord: record => record.grantId === supplied.grantId });
    },
    // Used only for preparing protected local work. No capability or TLS
    // authority can be created from a saved grant alone.
    async acquireLocalAuthority({ endpointId, authorityId, requireCurrent, signal }) {
      if (!identifier(endpointId) || !identifier(authorityId)) return null;
      return acquireLease({ requireCurrent, signal, authorizeRecord: record => hasAuthority(record, endpointId, authorityId) });
    },
  });
}

module.exports = { createLocalRelayEnrollmentAdmissions, temporaryRelayAuthorityId };
