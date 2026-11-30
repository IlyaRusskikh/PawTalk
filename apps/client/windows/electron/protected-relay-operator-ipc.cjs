const { randomBytes } = require('node:crypto');
const { relayOperatorView, relayOperatorUsersView, relayOperatorUsersManage, relayOperatorIntentMs,
  hasScope, sameHead, sameRelayOperator } = require('./protected-relay-operator.cjs');

const readScope = relayOperatorView | relayOperatorUsersView;
const editScope = readScope | relayOperatorUsersManage;
const idPattern = /^[0-9a-f]{32}$/;
const profilePattern = /^[0-9a-f]{64}$/;
const grantPattern = /^[A-Za-z0-9_-]{1,128}$/;
const makeId = () => randomBytes(16).toString('hex');
function fail(code) { throw Object.assign(Error(code), { code, local: true }); }

function createProtectedRelayOperatorActions({ client, getConnection, authorize, clock = Date.now }) {
  const sessions = new WeakMap();
  const actions = {
    async 'relay.operator.access'(connection, input, current) {
      const access = await client.readProtectedRelayOperator(connection, current);
      if (!current()) fail('NOT_CONNECTED');
      return access ? { canList: hasScope(access, readScope) } : null;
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
        return { pageId, entries: page.entries, hasMore: page.next !== undefined, canEdit: hasScope(access, editScope) };
      } catch (error) {
        if (sessions.get(connection) === pending) sessions.delete(connection);
        throw error;
      }
    },
    async 'relay.operator.previewExpiry'(connection, input, current) {
      const selected = sessions.get(connection);
      if (!idPattern.test(input.pageId) || selected?.pageId !== input.pageId ||
          typeof input.profileId !== 'string' || !profilePattern.test(input.profileId) ||
          typeof input.grantId !== 'string' || !grantPattern.test(input.grantId) || !Number.isSafeInteger(input.expiresAtMs)) fail('INVALID_INPUT');
      if (selected.committing) fail('RELAY_PREVIEW_EXPIRED');
      if (!hasScope(selected.access, editScope)) fail('RELAY_OPERATOR_DENIED');
      const entry = selected.page.entries.find(row => row.profileId === input.profileId && row.grantId === input.grantId);
      const now = clock();
      if (!entry || entry.expiresAtMs <= now) fail('RELAY_GRANT_CHANGED');
      if (input.expiresAtMs <= now || input.expiresAtMs === entry.expiresAtMs) fail('RELAY_GRANT_EXPIRY_INVALID');
      delete selected.review;
      const intent = {};
      selected.intent = intent;
      const live = () => current() && sessions.get(connection) === selected && selected.intent === intent;
      const fresh = await client.readProtectedRelayOperator(connection, live);
      if (!live()) fail('NOT_CONNECTED');
      if (!fresh || !hasScope(fresh, editScope)) fail('RELAY_OPERATOR_DENIED');
      if (!sameRelayOperator(selected.access, fresh) || !sameHead(selected.access.head, fresh.head)) fail('RELAY_GRANT_CHANGED');
      const openedAt = clock();
      const validUntilMs = Math.min(connection.expiresAt, openedAt + relayOperatorIntentMs);
      if (openedAt < now || validUntilMs <= openedAt || Math.min(entry.expiresAtMs, input.expiresAtMs) <= openedAt) fail('RELAY_PREVIEW_EXPIRED');
      const previewId = makeId();
      selected.review = { previewId, access: fresh, entry, expiresAtMs: input.expiresAtMs, openedAt, validUntilMs };
      return { previewId, profileId: entry.profileId, grantId: entry.grantId, oldExpiresAtMs: entry.expiresAtMs,
        expiresAtMs: input.expiresAtMs, validUntilMs };
    },
    async 'relay.operator.commitExpiry'(connection, input, current) {
      const selected = sessions.get(connection);
      const review = selected?.review;
      const now = clock();
      if (!idPattern.test(input.previewId) || review?.previewId !== input.previewId ||
          now < review.openedAt || now >= review.validUntilMs) fail('RELAY_PREVIEW_EXPIRED');
      delete selected.review;
      selected.committing = true;
      const live = () => current() && sessions.get(connection) === selected;
      try {
        const result = await client.changeProtectedRelayGrantExpiry(connection, review, live);
        if (!live()) fail('NOT_CONNECTED');
        return result;
      } finally {
        if (sessions.get(connection) === selected) sessions.delete(connection);
      }
    },
    async 'relay.operator.cancelExpiry'(connection, input) {
      const selected = sessions.get(connection);
      if (typeof input.previewId === 'string' && selected?.review?.previewId === input.previewId) delete selected.review;
    },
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
