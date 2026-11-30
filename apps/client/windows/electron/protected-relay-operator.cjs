const { signatureFrame } = require('../../../../shared/membership.cjs');

const relayOperatorView = 1;
const relayOperatorUsersView = 2;
const relayOperatorUsersManage = 4;
const relayOperatorMaxScopes = 63;
const relayOperatorIntentMs = 45_000;

const hex = (value, size) => typeof value === 'string' && value.length === size && /^[0-9a-f]+$/.test(value);
const time = value => Number.isSafeInteger(value) && value > 0;
const grantId = value => typeof value === 'string' && value.length <= 128 && /^[A-Za-z0-9_-]+$/.test(value);
const validCursor = value => typeof value === 'string' && value.length <= 408 && /^[A-Za-z0-9_-]*$/.test(value);
const exact = (value, keys) => value && typeof value === 'object' && !Array.isArray(value) &&
  Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
const hasScope = (access, scope) => (access.scopes & scope) === scope;
const validHead = value => exact(value, ['revision', 'operation', 'digest']) && time(value.revision) &&
  hex(value.operation, 64) && hex(value.digest, 64);
const sameHead = (first, second) => first.revision === second.revision &&
  first.operation === second.operation && first.digest === second.digest;
const sameRelayOperator = (first, second) => ['serverId', 'cutoverDigest', 'relayId', 'generationId',
  'originalProfileId', 'effectiveProfileId', 'deviceId'].every(key => first[key] === second[key]);

function readRelayOperatorAccess(value, connection) {
  const fields = ['serverId', 'cutoverDigest', 'relayId', 'generationId', 'originalProfileId', 'effectiveProfileId', 'deviceId',
    'scopes', 'head', 'observedAtMs'];
  if (!exact(value, fields) || !hex(value.serverId, 32) || value.serverId !== connection.serverId ||
      !hex(value.cutoverDigest, 64) || value.cutoverDigest !== connection.cutoverDigest ||
      !hex(value.relayId, 64) || !hex(value.generationId, 64) || !hex(value.originalProfileId, 64) ||
      !hex(value.effectiveProfileId, 64) || value.effectiveProfileId !== connection.profileId ||
      !hex(value.deviceId, 64) || value.deviceId !== connection.deviceId ||
      !Number.isInteger(value.scopes) || value.scopes < 0 || value.scopes > relayOperatorMaxScopes ||
      !hasScope(value, relayOperatorView) || !validHead(value.head) || !time(value.observedAtMs)) return null;
  return value;
}

function readRelayOperatorPage(value, cursor) {
  if (!exact(value, ['head', 'grants']) || !validHead(value.head)) return null;
  const page = value.grants;
  const fields = page && Object.hasOwn(page, 'next') ? ['version', 'observedAtMs', 'entries', 'next'] : ['version', 'observedAtMs', 'entries'];
  if (!exact(page, fields) || page.version !== 1 || !time(page.observedAtMs) || !Array.isArray(page.entries) ||
      page.entries.length > 8 || page.next !== undefined && (!validCursor(page.next) || !page.next || page.next === cursor || page.entries.length !== 8)) return null;
  let previous = '';
  for (const entry of page.entries) {
    if (!exact(entry, ['profileId', 'grantId', 'source', 'issuedAtMs', 'expiresAtMs']) || !grantId(entry.profileId) ||
        !grantId(entry.grantId) || ![1, 2, 3].includes(entry.source) || !time(entry.issuedAtMs) ||
        entry.issuedAtMs > page.observedAtMs || !time(entry.expiresAtMs) || entry.expiresAtMs <= page.observedAtMs) return null;
    const key = `${entry.profileId}\0${entry.grantId}`;
    if (key <= previous) return null;
    previous = key;
  }
  return value;
}

function prepareRelayOperatorExpiry(access, entry, expiresAtMs, operationId, validUntilMs) {
  if (!hex(entry.profileId, 64) || !grantId(entry.grantId) || !time(entry.expiresAtMs) || !time(expiresAtMs) ||
      expiresAtMs === entry.expiresAtMs || !hex(operationId, 64) || !time(validUntilMs)) return null;
  const body = {
    serverId: access.serverId, cutoverDigest: access.cutoverDigest, relayId: access.relayId, generationId: access.generationId,
    originalProfileId: access.originalProfileId, effectiveProfileId: access.effectiveProfileId, deviceId: access.deviceId,
    headRevision: access.head.revision, headOperation: access.head.operation, headDigest: access.head.digest,
    operationId, grantId: entry.grantId, profileId: entry.profileId, expectedExpiresAtMs: entry.expiresAtMs, expiresAtMs, validUntilMs,
  };
  const frame = signatureFrame('pawtalk-protected-relay-grant-expiry-v1', body.serverId, body.cutoverDigest,
    body.relayId, body.generationId, body.originalProfileId, body.effectiveProfileId, body.deviceId,
    body.headOperation, body.headDigest, String(body.headRevision), body.operationId, body.profileId, body.grantId,
    String(body.expectedExpiresAtMs), String(body.expiresAtMs), String(body.validUntilMs));
  return { body, frame };
}

module.exports = { relayOperatorView, relayOperatorUsersView, relayOperatorUsersManage, relayOperatorIntentMs, hasScope,
  sameHead, sameRelayOperator, validCursor, validHead, readRelayOperatorAccess, readRelayOperatorPage, prepareRelayOperatorExpiry };
