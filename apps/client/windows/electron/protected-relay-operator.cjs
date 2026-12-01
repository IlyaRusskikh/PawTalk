const { signatureFrame } = require('../../../../shared/membership.cjs');

const relayOperatorView = 1;
const relayOperatorUsersView = 2;
const relayOperatorUsersManage = 4;
const relayOperatorPolicyScopes = relayOperatorView | 16;
const relayOperatorAuditView = 32;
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

function operatorMutationBody(access, operationId, profileId, validUntilMs) {
  return {
    serverId: access.serverId, cutoverDigest: access.cutoverDigest, relayId: access.relayId, generationId: access.generationId,
    originalProfileId: access.originalProfileId, effectiveProfileId: access.effectiveProfileId, deviceId: access.deviceId,
    headRevision: access.head.revision, headOperation: access.head.operation, headDigest: access.head.digest,
    operationId, ...(profileId !== undefined && { profileId }), validUntilMs,
  };
}

function operatorMutationScope(body) {
  return [body.serverId, body.cutoverDigest, body.relayId, body.generationId, body.originalProfileId, body.effectiveProfileId,
    body.deviceId, body.headOperation, body.headDigest, String(body.headRevision), body.operationId, body.profileId];
}

function prepareRelayOperatorExpiry(access, entry, expiresAtMs, operationId, validUntilMs) {
  if (!hex(entry.profileId, 64) || !grantId(entry.grantId) || !time(entry.expiresAtMs) || !time(expiresAtMs) ||
      expiresAtMs === entry.expiresAtMs || !hex(operationId, 64) || !time(validUntilMs)) return null;
  const body = { ...operatorMutationBody(access, operationId, entry.profileId, validUntilMs),
    grantId: entry.grantId, expectedExpiresAtMs: entry.expiresAtMs, expiresAtMs };
  const frame = signatureFrame('pawtalk-protected-relay-grant-expiry-v1', ...operatorMutationScope(body), body.grantId,
    String(body.expectedExpiresAtMs), String(body.expiresAtMs), String(body.validUntilMs));
  return { body, frame };
}

function readRelayOperatorProfileStatus(value, profileId) {
  if (!exact(value, ['head', 'profileId', 'banRevision', 'banned']) || !validHead(value.head) ||
      !hex(profileId, 64) || value.profileId !== profileId || !Number.isSafeInteger(value.banRevision) || value.banRevision < 0 ||
      typeof value.banned !== 'boolean' || value.banned && value.banRevision === 0) return null;
  return value;
}

function readRelayOperatorGrantPolicy(value) {
  if (!exact(value, ['head', 'hostMaxGrantLifetimeMs', 'configuredMaxGrantLifetimeMs', 'effectiveMaxGrantLifetimeMs']) ||
      !validHead(value.head) || !time(value.hostMaxGrantLifetimeMs) || !Number.isSafeInteger(value.configuredMaxGrantLifetimeMs) ||
      value.configuredMaxGrantLifetimeMs < 0 || !time(value.effectiveMaxGrantLifetimeMs) || value.effectiveMaxGrantLifetimeMs !==
        Math.min(value.configuredMaxGrantLifetimeMs || value.hostMaxGrantLifetimeMs, value.hostMaxGrantLifetimeMs)) return null;
  return value;
}

function prepareRelayOperatorGrantPolicy(access, { maxGrantLifetimeMs, validUntilMs }, operationId) {
  if (!Number.isSafeInteger(maxGrantLifetimeMs) || maxGrantLifetimeMs < 0 || !time(validUntilMs) || !hex(operationId, 64)) return null;
  const body = { ...operatorMutationBody(access, operationId, undefined, validUntilMs), maxGrantLifetimeMs };
  const frame = signatureFrame('pawtalk-protected-relay-grant-lifetime-policy-v1', body.serverId, body.cutoverDigest,
    body.relayId, body.generationId, body.originalProfileId, body.effectiveProfileId, body.deviceId, body.headOperation,
    body.headDigest, String(body.headRevision), body.operationId, String(maxGrantLifetimeMs), String(validUntilMs));
  return { body, frame };
}

function prepareRelayOperatorAction(access, review, operationId) {
  if (review.kind === 'expiry') {
    const operation = prepareRelayOperatorExpiry(access, review.entry, review.expiresAtMs, operationId, review.validUntilMs);
    return operation && { ...operation, path: 'grants/expiry' };
  }
  if (!hex(review.profileId, 64) || !hex(operationId, 64) || !time(review.validUntilMs)) return null;
  const body = operatorMutationBody(access, operationId, review.profileId, review.validUntilMs);
  const scope = operatorMutationScope(body);
  const deadline = String(body.validUntilMs);
  switch (review.kind) {
    case 'issue': {
      if (!hex(review.grantId, 64) || !time(review.expiresAtMs)) return null;
      return { path: 'grants/issue', body: { ...body, grantId: review.grantId, expiresAtMs: review.expiresAtMs },
        frame: signatureFrame('pawtalk-protected-relay-grant-issue-v1', ...scope, review.grantId, String(review.expiresAtMs), deadline) };
    }
    case 'revoke': {
      if (!grantId(review.entry?.grantId) || !time(review.entry.expiresAtMs) || review.entry.profileId !== review.profileId) return null;
      return { path: 'grants/revoke', body: { ...body, grantId: review.entry.grantId, expectedExpiresAtMs: review.entry.expiresAtMs },
        frame: signatureFrame('pawtalk-protected-relay-grant-revoke-v1', ...scope, review.entry.grantId, String(review.entry.expiresAtMs), deadline) };
    }
    case 'ban':
    case 'lift': {
      if (!Number.isSafeInteger(review.expectedBanRevision) || review.expectedBanRevision < 0) return null;
      const banned = review.kind === 'ban';
      return { path: 'profiles/ban', body: { ...body, expectedBanRevision: review.expectedBanRevision, banned },
        frame: signatureFrame('pawtalk-protected-relay-profile-ban-v1', ...scope, String(review.expectedBanRevision), String(banned), deadline) };
    }
    default: return null;
  }
}

const modes = ['running', 'paused-ingress', 'stopped', 'disabled'];
const metricNames = ['profiles', 'externalProfiles', 'grantRecords', 'connections', 'queueBytes', 'attachmentBytes'];
const countNames = ['started', 'maintenanceFailure', 'authorityUncertain', 'quotaDenied', 'authDenied', 'authRateDenied',
  'requestRateDenied', 'busy', 'grantIssued', 'grantRevoked', 'ingressConstrained', 'ingressRecovered'];
const boundedNumber = value => Number.isSafeInteger(value) && value >= 0;
const timestamp = value => time(value) && value <= 8_640_000_000_000_000;
const object = value => value && typeof value === 'object' && !Array.isArray(value);
const minute = value => value - value % 60_000;

function readRelayOperatorProfileDetails(value, profileId) {
  const required = ['head', 'profileId', 'observedAtMs'];
  const optional = ['deviceCount', 'connections', 'lastActivityAtMs'];
  if (!object(value) || !required.every(key => Object.hasOwn(value, key)) ||
      Object.keys(value).some(key => !required.includes(key) && !optional.includes(key)) ||
      !validHead(value.head) || !hex(profileId, 64) || value.profileId !== profileId || !timestamp(value.observedAtMs) ||
      (Object.hasOwn(value, 'deviceCount') && !boundedNumber(value.deviceCount)) ||
      (Object.hasOwn(value, 'connections') && !boundedNumber(value.connections)) ||
      (Object.hasOwn(value, 'lastActivityAtMs') && (!timestamp(value.lastActivityAtMs) || value.lastActivityAtMs > value.observedAtMs))) return null;
  const { head, ...observation } = value;
  return { head, observation };
}

function readRelayOperatorHealth(value, serverId) {
  if (!exact(value, ['head', 'health', 'diskPressure', 'brokerObservation']) || !validHead(value.head) ||
      !['unknown', 'normal', 'low'].includes(value.diskPressure) || !['unknown', 'observed', 'failed'].includes(value.brokerObservation)) return null;
  const { health, diskPressure, brokerObservation } = value;
  if (!exact(health, ['version', 'serverId', 'observedAtMs', 'desiredMode', 'appliedMode', 'health', 'pressure', 'metrics']) ||
      health.version !== 1 || health.serverId !== serverId || !timestamp(health.observedAtMs) || !modes.includes(health.desiredMode) ||
      (health.appliedMode !== null && !modes.includes(health.appliedMode)) || !['unknown', 'healthy', 'degraded', 'quarantined'].includes(health.health) ||
      !['unknown', 'normal', 'constrained', 'over-limit'].includes(health.pressure) || !object(health.metrics)) return null;
  const metrics = Object.entries(health.metrics);
  if (!metrics.every(([name, metric]) => metricNames.includes(name) && boundedNumber(metric?.value) &&
      (exact(metric, ['value']) || exact(metric, ['value', 'limit']) && boundedNumber(metric.limit))) ||
      (brokerObservation === 'observed') !== Object.hasOwn(health.metrics, 'queueBytes') ||
      (health.pressure === 'over-limit') !== metrics.some(([, metric]) => metric.limit !== undefined && metric.value > metric.limit)) return null;
  return { head: value.head, observation: { observedAtMs: health.observedAtMs, desiredMode: health.desiredMode, appliedMode: health.appliedMode,
    health: health.health, pressure: health.pressure, metrics: health.metrics, diskPressure, brokerObservation } };
}

function readRelayOperatorAudit(value) {
  if (!exact(value, ['head', 'version', 'observedAtMs', 'coverageStartedAtMs', 'earlierWindowsUnavailable', 'windows']) ||
      !validHead(value.head) || value.version !== 1 || !timestamp(value.observedAtMs) || !timestamp(value.coverageStartedAtMs) ||
      value.coverageStartedAtMs > value.observedAtMs || typeof value.earlierWindowsUnavailable !== 'boolean' ||
      !Array.isArray(value.windows) || value.windows.length < 1 || value.windows.length > 2) return null;
  const newest = minute(value.observedAtMs);
  const oldest = newest - (value.windows.length - 1) * 60_000;
  if (oldest < minute(value.coverageStartedAtMs) || value.earlierWindowsUnavailable !== (oldest > minute(value.coverageStartedAtMs))) return null;
  if (!value.windows.every((window, index) => exact(window, ['startMs', 'partial', 'counts']) &&
      window.startMs === oldest + index * 60_000 && typeof window.partial === 'boolean' &&
      ((window.startMs !== newest && window.startMs >= value.coverageStartedAtMs) || window.partial) &&
      object(window.counts) && Object.entries(window.counts).every(([name, count]) => countNames.includes(name) && time(count)))) return null;
  const { observedAtMs, coverageStartedAtMs, earlierWindowsUnavailable, windows } = value;
  return { head: value.head, observation: { observedAtMs, coverageStartedAtMs, earlierWindowsUnavailable, windows } };
}

module.exports = { relayOperatorView, relayOperatorUsersView, relayOperatorUsersManage, relayOperatorPolicyScopes, relayOperatorAuditView, relayOperatorIntentMs, hasScope,
  sameHead, sameRelayOperator, validCursor, validHead, readRelayOperatorAccess, readRelayOperatorPage, readRelayOperatorProfileStatus, prepareRelayOperatorAction,
  readRelayOperatorHealth, readRelayOperatorAudit, readRelayOperatorProfileDetails, readRelayOperatorGrantPolicy, prepareRelayOperatorGrantPolicy };
