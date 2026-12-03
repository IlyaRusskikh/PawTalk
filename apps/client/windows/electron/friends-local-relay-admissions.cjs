'use strict';

const { validRelayPublicationGrant } = require('./dm-relay-session.cjs');

const namespace = 'friends-temp-relay-admission';
const identifier = value => typeof value === 'string' && value.length === 64 && /^[a-f0-9]{64}$/.test(value);
const time = value => Number.isSafeInteger(value) && value > 0;

// No discovery index, origin, private pin or route card. This record remains
// available only under a new explicit activation of the same joined room.
function createLocalRelayEnrollmentAdmissions({ storage, profileId, deviceId, serverId, route, clock }) {
  const key = `${profileId}.${deviceId}.${serverId}`;
  async function readRecord(tx) {
    const bytes = await tx.getState(namespace, key);
    if (bytes === null) return { revision: 0 };
    try {
      if (bytes.length > 512) throw new Error('Invalid local Relay enrollment');
      const record = JSON.parse(bytes.toString('utf8'));
      if (!identifier(record.relayId) || !identifier(record.generationId) || !validRelayPublicationGrant(record.grantId) ||
          !time(record.expiresAtMs) || !time(record.revision) || record.version !== 1) throw new Error('Invalid local Relay enrollment');
      return record;
    } finally {
      bytes.fill(0);
    }
  }
  if (!identifier(profileId) || !identifier(deviceId) || typeof serverId !== 'string' || serverId.length !== 32 || !/^[a-f0-9]{32}$/.test(serverId) ||
      !identifier(route.relayId) || !identifier(route.generationId)) throw new TypeError('Invalid local Relay enrollment scope');
  return Object.freeze({
    async read(scope) {
      if (scope.deviceId !== deviceId || scope.relayId !== route.relayId) throw new Error('Invalid local Relay enrollment scope');
      const { revision } = await storage.transaction(readRecord);
      return { revision };
    },
    async save({ result, expectedRevision, requireCurrent, signal }) {
      const { origin, relayId, generationId, fingerprint, grantId, expiresAtMs } = result;
      const current = () => !signal?.aborted && requireCurrent() === true && time(expiresAtMs) && expiresAtMs > clock();
      if (result.profileId !== profileId || result.deviceId !== deviceId || origin !== route.origin || fingerprint !== route.tlsFingerprint ||
          relayId !== route.relayId || generationId !== route.generationId || !validRelayPublicationGrant(grantId) || !current()) return null;
      return storage.transaction(async tx => {
        const previous = await readRecord(tx);
        if (previous.revision !== expectedRevision || !current()) return null;
        if (previous.relayId === relayId && previous.generationId === generationId && previous.grantId === grantId &&
            previous.expiresAtMs === expiresAtMs) return { status: 'unchanged' };
        if (!time(previous.revision + 1)) return null;
        const record = Buffer.from(JSON.stringify({ version: 1, revision: previous.revision + 1, relayId, generationId, grantId, expiresAtMs }));
        try {
          await tx.putState(namespace, key, record);
        } finally {
          record.fill(0);
        }
        if (!current()) throw new Error('Local Relay enrollment authority changed');
        return { status: 'saved' };
      }, () => {
        if (!current()) throw new Error('Local Relay enrollment authority changed');
      });
    },
  });
}

module.exports = { createLocalRelayEnrollmentAdmissions };
