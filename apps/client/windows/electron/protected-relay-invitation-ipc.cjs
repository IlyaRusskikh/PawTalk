'use strict';

const { randomBytes } = require('node:crypto');
const { hasScope, sameHead, sameRelayOperator, relayOperatorIntentMs } = require('./protected-relay-operator.cjs');
const { hexId, positiveTime, invitationScopes } = require('./relay-admission-invitation-wire.cjs');

const id = () => randomBytes(16).toString('hex');
function fail(code) { throw Object.assign(new Error(code), { code, local: true }); }

function createInvitationOperatorActions({ client, copyInvite, clock }) {
  const sessions = new WeakMap();
  const hasAccess = access => access?.invitations === true && hasScope(access, invitationScopes);
  const liveView = (connection, selected, current) => () => current() && sessions.get(connection) === selected;

  function selectedPage(connection, pageId) {
    const selected = sessions.get(connection);
    if (!selected?.page || selected.committing || typeof pageId !== 'string' || pageId !== selected.pageId) fail('RELAY_INVITATION_CHANGED');
    return selected;
  }

  async function currentPage(connection, after, live, priorAccess) {
    const access = await client.readProtectedRelayOperator(connection, live);
    if (!live()) fail('NOT_CONNECTED');
    if (!hasAccess(access)) fail('RELAY_OPERATOR_DENIED');
    if (priorAccess && (!sameRelayOperator(priorAccess, access) || !sameHead(priorAccess.head, access.head))) {
      fail('RELAY_OPERATOR_HEAD_CHANGED');
    }
    return { access, page: await client.listProtectedRelayInvitations(connection, access, after, live) };
  }

  return {
    async 'relay.operator.invites.list'(connection, input, current) {
      const previous = input.pageId === undefined ? null : selectedPage(connection, input.pageId);
      if (previous && !previous.page.nextAfter) fail('RELAY_INVITATION_CHANGED');
      const selected = {};
      sessions.set(connection, selected);
      const live = liveView(connection, selected, current);
      try {
        const { access, page } = await currentPage(connection, previous?.page.nextAfter ?? '', live, previous?.access);
        if (!live()) fail('NOT_CONNECTED');
        if (previous && page.assignmentRevision !== previous.page.assignmentRevision) fail('RELAY_INVITATION_CHANGED');
        const pageId = id();
        Object.assign(selected, { access, page, pageId });
        return { pageId, entries: page.invitations, hasMore: page.nextAfter !== '' };
      } catch (error) {
        if (sessions.get(connection) === selected) sessions.delete(connection);
        throw error;
      }
    },
    async 'relay.operator.invites.preview'(connection, input, current) {
      const selected = selectedPage(connection, input.pageId);
      const { kind, profileId, inviteId, expiresAtMs, grantExpiresAtMs } = input;
      if (!hexId(profileId) || !['create', 'revoke'].includes(kind)) fail('INVALID_INPUT');
      const openedAt = clock();
      let entry;
      if (kind === 'create') {
        if (typeof copyInvite !== 'function' || inviteId !== undefined || !positiveTime(expiresAtMs) ||
            expiresAtMs <= openedAt || !positiveTime(grantExpiresAtMs) || grantExpiresAtMs <= expiresAtMs) fail('INVALID_INPUT');
      } else {
        entry = hexId(inviteId) && selected.page.invitations.find(item => item.inviteId === inviteId && item.profileId === profileId);
        if (!entry || entry.state !== 0 || entry.expiresAtMs <= openedAt) fail('RELAY_INVITATION_CHANGED');
      }
      delete selected.review;
      const operation = {};
      selected.operation = operation;
      const live = () => liveView(connection, selected, current)() && selected.operation === operation;
      const { access, page } = await currentPage(connection, '', live, selected.access);
      if (!live() || page.assignmentRevision !== selected.page.assignmentRevision) fail('RELAY_INVITATION_CHANGED');
      const row = { inviteId: entry?.inviteId ?? randomBytes(32).toString('hex'), profileId,
        expiresAtMs: entry?.expiresAtMs ?? expiresAtMs, grantExpiresAtMs: entry?.grantExpiresAtMs ?? grantExpiresAtMs };
      const now = clock();
      const validUntilMs = Math.min(connection.expiresAt, now + relayOperatorIntentMs, row.expiresAtMs);
      if (now < openedAt || validUntilMs <= now) fail('RELAY_PREVIEW_EXPIRED');
      const previewId = id();
      selected.review = { ...row, access, kind, previewId, openedAt, validUntilMs, assignmentRevision: page.assignmentRevision };
      return { ...row, kind, previewId, validUntilMs };
    },
    async 'relay.operator.invites.commit'(connection, input, current) {
      const selected = sessions.get(connection);
      const review = selected?.review;
      const now = clock();
      if (!review || review.previewId !== input.previewId || now < review.openedAt || now >= review.validUntilMs) fail('RELAY_PREVIEW_EXPIRED');
      delete selected.review;
      selected.committing = true;
      const live = liveView(connection, selected, current);
      try {
        const code = await client.changeProtectedRelayInvitation(connection, review, live);
        if (!live()) fail('NOT_CONNECTED');
        if (review.kind === 'create') {
          if (typeof code !== 'string' || !code) fail('INVALID_API_RESPONSE');
          try { await copyInvite(code); } catch { fail('RELAY_INVITATION_COPY_FAILED'); }
        }
        return { kind: review.kind };
      } finally {
        if (sessions.get(connection) === selected) sessions.delete(connection);
      }
    },
    'relay.operator.invites.cancel'(connection, input) {
      const selected = sessions.get(connection);
      if (selected?.review && selected.review.previewId === input.previewId) delete selected.review;
    },
  };
}

module.exports = { createInvitationOperatorActions };
