const { randomBytes } = require('node:crypto');
const { createInvitationOperatorActions } = require('./protected-relay-invitation-ipc.cjs');
const { invitationScopes } = require('./relay-admission-invitation-wire.cjs');
const { relayOperatorView, relayOperatorUsersView, relayOperatorUsersManage, relayOperatorPolicyScopes, relayOperatorAuditView, relayOperatorIntentMs,
  hasScope, sameHead, sameRelayOperator } = require('./protected-relay-operator.cjs');

const readScope = relayOperatorView | relayOperatorUsersView;
const editScope = readScope | relayOperatorUsersManage;
const idPattern = /^[0-9a-f]{32}$/;
const profilePattern = /^[0-9a-f]{64}$/;
const grantPattern = /^[A-Za-z0-9_-]{1,128}$/;
const validProfile = value => typeof value === 'string' && profilePattern.test(value);
const makeId = () => randomBytes(16).toString('hex');
function fail(code) { throw Object.assign(Error(code), { code, local: true }); }

function createProtectedRelayOperatorActions({ client, getConnection, authorize, copyInvite, clock = Date.now }) {
  const observations = new WeakMap();
  const observationRequests = new WeakMap();
  const sessions = new WeakMap();
  const policyViews = new WeakMap();
  function selectPage(connection, input) {
    const selected = sessions.get(connection);
    if (typeof input.pageId !== 'string' || !idPattern.test(input.pageId) || selected?.pageId !== input.pageId) fail('INVALID_INPUT');
    if (selected.committing) fail('RELAY_PREVIEW_EXPIRED');
    return selected;
  }

  async function verifyAccess(connection, selected, live, scope, mutations) {
    if (!hasScope(selected.access, scope) || (mutations && !selected.access.mutations)) fail('RELAY_OPERATOR_DENIED');
    const access = await client.readProtectedRelayOperator(connection, live);
    if (!live()) fail('NOT_CONNECTED');
    if (!access || !hasScope(access, scope) || (mutations && !access.mutations)) fail('RELAY_OPERATOR_DENIED');
    if (!sameRelayOperator(selected.access, access) || !sameHead(selected.access.head, access.head)) fail('RELAY_GRANT_CHANGED');
    return access;
  }

  async function beginReview(connection, kind, input, current) {
    const selected = selectPage(connection, input);
    const { profileId, grantId, expiresAtMs } = input;
    const inventoryTarget = kind === 'expiry' || kind === 'revoke';
    const dated = kind === 'expiry' || kind === 'issue';
    if (!validProfile(profileId) || (inventoryTarget && (typeof grantId !== 'string' || !grantPattern.test(grantId))) ||
        (dated && !Number.isSafeInteger(expiresAtMs))) fail('INVALID_INPUT');
    if (!hasScope(selected.access, editScope) || (kind !== 'expiry' && !selected.access.mutations)) fail('RELAY_OPERATOR_DENIED');
    const entry = inventoryTarget ? selected.page.entries.find(row => row.profileId === profileId && row.grantId === grantId) : undefined;
    const now = clock();
    if (inventoryTarget && (!entry || entry.expiresAtMs <= now)) fail('RELAY_GRANT_CHANGED');
    if (dated && (expiresAtMs <= now || expiresAtMs === entry?.expiresAtMs)) fail('RELAY_GRANT_EXPIRY_INVALID');
    delete selected.review;
    const intent = {};
    selected.intent = intent;
    const live = () => current() && sessions.get(connection) === selected && selected.intent === intent;
    const access = await verifyAccess(connection, selected, live, editScope, kind !== 'expiry');
    let profile;
    if (!inventoryTarget) {
      profile = await client.readProtectedRelayProfileStatus(connection, access, profileId, live);
      if (kind === 'issue' && profile.banned) fail('RELAY_PROFILE_BANNED');
      if ((kind === 'ban' || kind === 'lift') && profile.banned === (kind === 'ban')) fail('RELAY_PROFILE_BAN_CHANGED');
    }
    if (!live()) fail('NOT_CONNECTED');
    const openedAt = clock();
    const validUntilMs = Math.min(connection.expiresAt, openedAt + relayOperatorIntentMs);
    if (openedAt < now || validUntilMs <= openedAt || (entry && entry.expiresAtMs <= openedAt) ||
        (dated && expiresAtMs <= openedAt)) fail('RELAY_PREVIEW_EXPIRED');
    const previewId = makeId();
    const issuedGrant = kind === 'issue' ? randomBytes(32).toString('hex') : undefined;
    selected.review = { kind, previewId, access, entry, profileId, grantId: issuedGrant, expiresAtMs: dated ? expiresAtMs : undefined,
      expectedBanRevision: profile?.revision, openedAt, validUntilMs };
    return { previewId, profileId, ...(kind !== 'expiry' && { kind }),
      ...(entry && { grantId: entry.grantId, oldExpiresAtMs: entry.expiresAtMs }), ...(issuedGrant && { grantId: issuedGrant }),
      ...(dated && { expiresAtMs }), validUntilMs };
  }

  async function commitReview(connection, input, current, expiry) {
    const selected = sessions.get(connection);
    const review = selected?.review;
    const now = clock();
    if (typeof input.previewId !== 'string' || !idPattern.test(input.previewId) || review?.previewId !== input.previewId ||
        (review.kind === 'expiry') !== expiry || now < review.openedAt || now >= review.validUntilMs) fail('RELAY_PREVIEW_EXPIRED');
    delete selected.review;
    selected.committing = true;
    const live = () => current() && sessions.get(connection) === selected;
    try {
      if (expiry) return await client.changeProtectedRelayGrantExpiry(connection, review, live);
      await client.changeProtectedRelayOperator(connection, review, live);
      if (!live()) fail('NOT_CONNECTED');
      return { kind: review.kind };
    } finally {
      if (sessions.get(connection) === selected) sessions.delete(connection);
    }
  }

  async function cancelReview(connection, input) {
    const selected = sessions.get(connection);
    if (typeof input.previewId === 'string' && selected?.review?.previewId === input.previewId) delete selected.review;
  }

  async function readPolicy(connection, input, current) {
    if (policyViews.get(connection)?.committing) fail('RELAY_PREVIEW_EXPIRED');
    const selected = {};
    policyViews.set(connection, selected);
    const live = () => current() && policyViews.get(connection) === selected;
    try {
      const { access, policy } = await client.readProtectedRelayGrantPolicy(connection, live);
      if (!live()) fail('NOT_CONNECTED');
      const viewId = makeId();
      const { head, ...projection } = policy;
      Object.assign(selected, { access, viewId, projection });
      return { viewId, ...projection };
    } catch (error) {
      if (policyViews.get(connection) === selected) policyViews.delete(connection);
      throw error;
    }
  }

  async function previewPolicy(connection, input, current) {
    const selected = policyViews.get(connection);
    if (typeof input.viewId !== 'string' || !idPattern.test(input.viewId) || selected?.viewId !== input.viewId || selected.committing) {
      fail('RELAY_PREVIEW_EXPIRED');
    }
    const { maxGrantLifetimeMs } = input;
    if (!Number.isSafeInteger(maxGrantLifetimeMs) || maxGrantLifetimeMs < 0 ||
        maxGrantLifetimeMs > selected.projection.hostMaxGrantLifetimeMs || maxGrantLifetimeMs === selected.projection.configuredMaxGrantLifetimeMs) {
      fail('INVALID_INPUT');
    }
    delete selected.review;
    const intent = {};
    selected.intent = intent;
    const startedAt = clock();
    const live = () => current() && policyViews.get(connection) === selected && selected.intent === intent;
    const { access, policy } = await client.readProtectedRelayGrantPolicy(connection, live);
    if (!live()) fail('NOT_CONNECTED');
    const { hostMaxGrantLifetimeMs, configuredMaxGrantLifetimeMs } = policy;
    if (!sameRelayOperator(access, selected.access) || !sameHead(access.head, selected.access.head) ||
        hostMaxGrantLifetimeMs !== selected.projection.hostMaxGrantLifetimeMs ||
        configuredMaxGrantLifetimeMs !== selected.projection.configuredMaxGrantLifetimeMs) fail('RELAY_OPERATOR_HEAD_CHANGED');
    const openedAt = clock();
    const validUntilMs = Math.min(connection.expiresAt, openedAt + relayOperatorIntentMs);
    if (openedAt < startedAt || validUntilMs <= openedAt) fail('RELAY_PREVIEW_EXPIRED');
    const previewId = makeId();
    selected.review = { previewId, access, openedAt, validUntilMs, hostMaxGrantLifetimeMs, configuredMaxGrantLifetimeMs, maxGrantLifetimeMs };
    return { previewId, configuredMaxGrantLifetimeMs, maxGrantLifetimeMs };
  }

  async function commitPolicy(connection, input, current) {
    const selected = policyViews.get(connection);
    const review = selected?.review;
    if (typeof input.previewId !== 'string' || !idPattern.test(input.previewId) || review?.previewId !== input.previewId) fail('RELAY_PREVIEW_EXPIRED');
    delete selected.review;
    const now = clock();
    if (now < review.openedAt || now >= review.validUntilMs) fail('RELAY_PREVIEW_EXPIRED');
    selected.committing = true;
    const live = () => current() && policyViews.get(connection) === selected;
    try {
      await client.changeProtectedRelayGrantPolicy(connection, review, live);
      if (!live()) fail('NOT_CONNECTED');
    } finally {
      if (policyViews.get(connection) === selected) policyViews.delete(connection);
    }
  }

  const actions = {
    ...createInvitationOperatorActions({ client, copyInvite, clock }),
    async 'relay.operator.access'(connection, input, current) {
      const request = {};
      observationRequests.set(connection, request);
      const live = () => current() && observationRequests.get(connection) === request;
      const access = await client.readProtectedRelayOperator(connection, live);
      if (!live()) fail('NOT_CONNECTED');
      if (!access) {
        observations.delete(connection);
        return null;
      }
      const view = { canList: hasScope(access, readScope),
        ...(access.grantPolicy && hasScope(access, relayOperatorPolicyScopes) && { canManageGrantPolicy: true }),
        ...(access.invitations === true && hasScope(access, invitationScopes) && { canManageInvites: true }),
        ...(access.observations.includes('health') && { canViewHealth: true }),
        ...(hasScope(access, relayOperatorAuditView) && access.observations.includes('audit') && { canViewAudit: true }) };
      const previous = observations.get(connection);
      const features = JSON.stringify([view, access.mutations === true, access.profileDetails === true]);
      // Keep the renderer's view stable across ordinary authority-head updates.
      // Scope or identity changes invalidate the old pages and reviews in the UI.
      const viewId = previous && sameRelayOperator(previous.access, access) && previous.access.scopes === access.scopes &&
        previous.features === features ? previous.viewId : makeId();
      observations.set(connection, { access, features, viewId });
      return { ...view, viewId };
    },
    'relay.operator.health': (connection, input, current) => client.readProtectedRelayObservation(connection, 'health', current),
    'relay.operator.audit': (connection, input, current) => client.readProtectedRelayObservation(connection, 'audit', current),
    'relay.operator.grantPolicy.read': readPolicy,
    'relay.operator.grantPolicy.preview': previewPolicy,
    'relay.operator.grantPolicy.commit': commitPolicy,
    async 'relay.operator.grantPolicy.cancel'(connection, input) {
      const selected = policyViews.get(connection);
      if (typeof input.previewId === 'string' && selected?.review?.previewId === input.previewId) delete selected.review;
    },
    async 'relay.operator.grantPolicy.clear'(connection, input) {
      if (typeof input.viewId === 'string' && policyViews.get(connection)?.viewId === input.viewId) policyViews.delete(connection);
    },
    async 'relay.operator.list'(connection, input, current) {
      const previous = sessions.get(connection);
      const more = input.pageId !== undefined;
      if (more && (!idPattern.test(input.pageId) || !previous?.page || previous.pageId !== input.pageId || !previous.page.next)) {
        fail('RELAY_GRANT_CHANGED');
      }
      const pending = {};
      sessions.set(connection, pending);
      const live = () => current() && sessions.get(connection) === pending;
      try {
        const access = await client.readProtectedRelayOperator(connection, live);
        if (!access || !hasScope(access, readScope)) fail('RELAY_OPERATOR_DENIED');
        if (more && (!sameRelayOperator(access, previous.access) || !sameHead(access.head, previous.access.head))) fail('RELAY_GRANT_CHANGED');
        const page = await client.listProtectedRelayGrants(connection, access, more ? previous.page.next : '', live);
        if (!live()) fail('NOT_CONNECTED');
        const pageId = makeId();
        sessions.set(connection, { access, page, pageId });
        return { pageId, entries: page.entries, hasMore: page.next !== undefined, canEdit: hasScope(access, editScope),
          ...(access.mutations && { canReadProfileStatus: true, canMutate: hasScope(access, editScope) }),
          ...(access.profileDetails && { canReadProfileDetails: true }) };
      } catch (error) {
        if (sessions.get(connection) === pending) sessions.delete(connection);
        throw error;
      }
    },
    async 'relay.operator.profileDetails'(connection, input, current) {
      const selected = selectPage(connection, input);
      if (!validProfile(input.profileId)) fail('INVALID_INPUT');
      if (!selected.access.profileDetails) fail('RELAY_OPERATOR_DENIED');
      const live = () => current() && sessions.get(connection) === selected;
      const access = await verifyAccess(connection, selected, live, readScope, false);
      const details = await client.readProtectedRelayProfileDetails(connection, access, input.profileId, live);
      if (!live()) fail('NOT_CONNECTED');
      return details;
    },
    async 'relay.operator.profileStatus'(connection, input, current) {
      const selected = selectPage(connection, input);
      if (!validProfile(input.profileId)) fail('INVALID_INPUT');
      const live = () => current() && sessions.get(connection) === selected;
      const access = await verifyAccess(connection, selected, live, readScope, true);
      const status = await client.readProtectedRelayProfileStatus(connection, access, input.profileId, live);
      if (!live()) fail('NOT_CONNECTED');
      return { profileId: status.profileId, banned: status.banned };
    },
    'relay.operator.previewExpiry': (connection, input, current) => beginReview(connection, 'expiry', input, current),
    async 'relay.operator.previewAction'(connection, input, current) {
      if (!['issue', 'revoke', 'ban', 'lift'].includes(input.kind)) fail('INVALID_INPUT');
      return beginReview(connection, input.kind, input, current);
    },
    'relay.operator.commitExpiry': (connection, input, current) => commitReview(connection, input, current, true),
    'relay.operator.commitAction': (connection, input, current) => commitReview(connection, input, current, false),
    'relay.operator.cancelExpiry': cancelReview,
    'relay.operator.cancelAction': cancelReview,
    async 'relay.operator.clear'(connection, input) {
      const selected = sessions.get(connection);
      if (selected?.pageId && selected.pageId === input.pageId) sessions.delete(connection);
    },
  };
  return Object.fromEntries(Object.entries(actions).map(([name, action]) => [name, async (input, event) => {
    if (typeof input.serverId !== 'string' || !idPattern.test(input.serverId)) fail('INVALID_INPUT');
    const connection = getConnection(input.serverId);
    if (!connection) fail('NOT_CONNECTED');
    const current = () => {
      if (getConnection(input.serverId) !== connection) return false;
      try { authorize(event); } catch { return false; }
      return true;
    };
    return action(connection, input, current);
  }]));
}

module.exports = { createProtectedRelayOperatorActions };
