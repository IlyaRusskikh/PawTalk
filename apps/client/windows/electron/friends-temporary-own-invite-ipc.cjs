'use strict';

const { randomBytes } = require('node:crypto');

const unavailable = Object.freeze({ status: 'unavailable' });
const roomId = value => typeof value === 'string' && /^[a-f0-9]{32}$/.test(value);
const codeId = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);

function registerFriendsTemporaryOwnInviteIPC({ ipcMain, authorized, captureDocument, captureForeground, withSelectionAccess,
  service, activateReception, onIssued }) {
  let state = {};
  let busy = false;
  const clear = () => { state = {}; };

  function handle(channel, argCount, action) {
    ipcMain.handle(channel, async (event, serverId, ...args) => {
      authorized(event);
      if (!service || busy || !roomId(serverId) || args.length !== argCount) return unavailable;
      const session = state;
      busy = true;
      try {
        const document = captureDocument(event);
        const foreground = captureForeground();
        const current = () => {
          try { document(); foreground(); return session === state; }
          catch { return false; }
        };
        const result = await withSelectionAccess(scope => action({ scope, serverId, current, session }, ...args));
        authorized(event);
        return current() ? result ?? unavailable : unavailable;
      } catch {
        authorized(event);
        return unavailable;
      } finally {
        busy = false;
      }
    });
  }

  function pageFor({ session, scope, serverId }) {
    const page = session.page;
    return page?.serverId === serverId && page.profileId === scope.profileId && page.deviceId === scope.localDeviceId ? page : null;
  }

  handle('friends-temp-own-invite-list', 1, async (context, cursor) => {
    const { scope, serverId, current, session } = context;
    const page = pageFor(context);
    if (cursor !== null && (!roomId(cursor) || page?.next?.token !== cursor)) return unavailable;
    session.page = null;
    const found = await service.list({ scope, serverId, current, cursor: cursor === null ? null : page.next.cursor,
      expected: cursor === null ? undefined : page.expected });
    if (!found || !current() || !scope.requireCurrent()) return unavailable;
    const codes = found.items.map(({ codeId, createdAtMs, expiresAtMs }) => ({ codeId, createdAtMs, expiresAtMs }));
    const next = found.nextCursor === null ? null : { token: randomBytes(16).toString('hex'), cursor: found.nextCursor };
    session.page = { serverId, profileId: scope.profileId, deviceId: scope.localDeviceId, expected: found.expected, next,
      codes: new Set(codes.map(item => item.codeId)) };
    return { status: 'ready', codes, nextCursor: next?.token ?? null };
  });

  handle('friends-temp-own-invite-issue', 0, async context => {
    const { scope, serverId, current, session } = context;
    const page = pageFor(context);
    session.page = null;
    const result = await service.issue({ scope, serverId, current, expected: page?.expected, activateReception });
    if (result?.status !== 'issued') return result?.status === 'indeterminate' ? { status: 'indeterminate' } : unavailable;
    try { onIssued?.(); } catch { /* Issuance is already durable. */ }
    if (!current() || !scope.requireCurrent()) return { status: 'indeterminate' };
    const { cardText, friendCode, expiresAtMs, codeId } = result;
    return { status: 'issued', cardText, friendCode, expiresAtMs, codeId };
  });

  handle('friends-temp-own-invite-revoke', 1, async (context, id) => {
    const { scope, serverId, current, session } = context;
    const page = pageFor(context);
    if (!codeId(id) || !page?.codes.has(id)) return unavailable;
    session.page = null;
    const result = await service.revoke({ scope, serverId, codeId: id, current, expected: page.expected });
    return result?.status === 'revoked' || result?.status === 'indeterminate' ? { status: result.status } : unavailable;
  });

  return clear;
}

module.exports = { registerFriendsTemporaryOwnInviteIPC };
