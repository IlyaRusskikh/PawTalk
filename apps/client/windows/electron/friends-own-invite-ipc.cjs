'use strict';

const { randomBytes } = require('node:crypto');

const unavailable = Object.freeze({ status: 'unavailable' });
const profilePattern = /^[a-f0-9]{64}$/;
const cursorPattern = /^[a-f0-9]{32}$/;
const newToken = () => randomBytes(16).toString('hex');

function registerFriendsOwnInviteIPC({ ipcMain, authorized, captureDocument, captureForeground, withSelectionAccess, service }) {
  let session = {};
  let busy = false;
  const clear = () => { session = {}; };

  function handle(channel, argCount, action) {
    ipcMain.handle(channel, async (event, ...args) => {
      authorized(event);
      if (!service || busy || args.length !== argCount) return unavailable;
      const state = session;
      busy = true;
      try {
        const document = captureDocument(event);
        const foreground = captureForeground();
        const current = () => {
          try {
            document();
            foreground();
            return state === session;
          } catch { return false; }
        };
        const result = await withSelectionAccess(async scope => {
          const result = await action({ state, scope, current }, ...args);
          return current() && scope.requireCurrent() ? result : unavailable;
        });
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

  function owns(state, scope) {
    return state.profileId === scope.profileId && state.deviceId === scope.localDeviceId;
  }

  function pageFor(input, cursor) {
    return cursor === null ? null : input && input.token === cursor ? input.page : undefined;
  }

  function nextPage(page) {
    return page === null ? null : { token: newToken(), page };
  }

  handle('friends-own-invite-routes', 2, async ({ state, scope, current }, profileId, cursor) => {
    if (typeof profileId !== 'string' || !profilePattern.test(profileId) || profileId !== scope.profileId ||
        (cursor !== null && (!owns(state, scope) || typeof cursor !== 'string' || !cursorPattern.test(cursor)))) return unavailable;
    const page = pageFor(state.nextRoute, cursor);
    if (page === undefined) return unavailable;
    state.routes = null;
    state.invites = null;
    const result = await service.listRoutes({ scope, cursor: page, current });
    if (!result || !current()) return unavailable;
    const routes = result.routes.map(route => ({ token: newToken(), route }));
    state.profileId = profileId;
    state.deviceId = scope.localDeviceId;
    state.routes = new Map(routes.map(({ token, route }) => [token, route]));
    state.nextRoute = nextPage(result.nextCursor);
    state.invites = null;
    return { status: 'ready', routes, nextCursor: state.nextRoute?.token ?? null };
  });

  handle('friends-own-invite-list', 2, async ({ state, scope, current }, token, cursor) => {
    const route = owns(state, scope) && state.routes?.get(token);
    if (!route || (cursor !== null && state.invites?.routeToken !== token)) return unavailable;
    const page = pageFor(state.invites?.next, cursor);
    if (page === undefined) return unavailable;
    state.invites = { routeToken: token, next: cursor === null ? null : state.invites.next, entries: null };
    const result = await service.list({ scope, route, cursor: page, current });
    if (!result || !current()) return unavailable;
    const entries = result.items.map(({ codeId, createdAtMs, expiresAtMs }) =>
      ({ token: newToken(), codeId, createdAtMs, expiresAtMs }));
    const next = nextPage(result.nextCursor);
    state.invites = { routeToken: token, next, entries: new Map(entries.map(entry => [entry.token, entry.codeId])) };
    return { status: 'ready', invites: entries.map(({ token, createdAtMs, expiresAtMs }) => ({ token, createdAtMs, expiresAtMs })),
      nextCursor: next?.token ?? null };
  });

  handle('friends-own-invite-issue', 1, async ({ state, scope, current }, token) => {
    const route = owns(state, scope) && state.routes?.get(token);
    if (!route || state.invites?.routeToken !== token || !state.invites.entries || !current()) return unavailable;
    // Refresh the issue list before offering revoke actions after a mutation.
    state.invites = null;
    return service.issue({ scope, route, current });
  });

  handle('friends-own-invite-revoke', 1, async ({ state, scope, current }, token) => {
    if (!owns(state, scope) || !current()) return unavailable;
    const codeId = state.invites?.entries?.get(token);
    const route = codeId && state.routes?.get(state.invites.routeToken);
    if (!route) return unavailable;
    state.invites = null;
    return service.revoke({ scope, route, codeId, current });
  });

  return clear;
}

module.exports = { registerFriendsOwnInviteIPC };
