import assert from 'node:assert/strict';
import test from 'node:test';
import ipc from '../electron/friends-own-invite-ipc.cjs';

const { registerFriendsOwnInviteIPC } = ipc;
const id = char => char.repeat(64);
const profileId = id('a');
const route = { origin: 'https://relay.pawtalk.net', relayId: id('c'), generationId: id('d'), tlsFingerprint: id('e') };
const codeId = id('f');
const unavailable = { status: 'unavailable' };

function fixture(t, enabled = true) {
  const handlers = new Map();
  const view = {};
  let foreground = true;
  let activeProfile = profileId;
  let activeDevice = id('b');
  const issueReply = { status: 'issued', friendCode: 'fixture-secret', cardText: 'fixture-routed-card', expiresAtMs: 400 };
  const listRoutes = t.mock.fn(async ({ cursor }) => ({ routes: [route], nextCursor: cursor === null ? 1 : null }));
  const list = t.mock.fn(async () => ({ items: [{ codeId, createdAtMs: 200, expiresAtMs: null }], nextCursor: null }));
  const issue = t.mock.fn(async () => issueReply);
  const revoke = t.mock.fn(async () => ({ status: 'revoked' }));
  const clear = registerFriendsOwnInviteIPC({
    ipcMain: { handle(channel, handler) { handlers.set(channel, handler); } },
    authorized(event) { if (event !== view) throw new Error('unauthorized'); },
    captureDocument: () => () => {},
    captureForeground: () => () => { if (!foreground) throw new Error('locked'); },
    withSelectionAccess: work => work({ profileId: activeProfile, localDeviceId: activeDevice, requireCurrent: () => foreground }),
    service: enabled ? { listRoutes, list, issue, revoke } : null,
  });
  const invoke = (operation, ...args) => handlers.get('friends-own-invite-' + operation)(view, ...args);
  return { invoke, listRoutes, list, issue, revoke, issueReply, clear,
    foreign: () => handlers.get('friends-own-invite-routes')({}, profileId, null),
    lock() { foreground = false; clear(); },
    rotate() { activeDevice = id('9'); },
    switchProfile() { activeProfile = id('0'); } };
}

test('own invitation pages expose only authenticated routes and one-page action tokens', async t => {
  const f = fixture(t);
  await assert.rejects(f.foreign(), /unauthorized/);
  assert.deepEqual(await f.invoke('routes', id('8'), null), unavailable);
  assert.deepEqual(await f.invoke('routes', profileId, null, 'extra'), unavailable);
  assert.deepEqual(await f.invoke('issue', route), unavailable);
  assert.equal(f.listRoutes.mock.callCount(), 0);
  const first = await f.invoke('routes', profileId, null);
  assert.deepEqual(first.routes[0].route, route);
  const second = await f.invoke('routes', profileId, first.nextCursor);
  assert.deepEqual(await f.invoke('routes', profileId, first.nextCursor), unavailable);
  assert.deepEqual(await f.invoke('issue', first.routes[0].token), unavailable);
  const token = second.routes[0].token;
  assert.deepEqual(await f.invoke('issue', token), unavailable);
  assert.equal((await f.invoke('list', token, null)).status, 'ready');
  assert.deepEqual(await f.invoke('issue', token), f.issueReply);
  assert.deepEqual(f.issue.mock.calls[0].arguments[0].route, route);
  const listed = await f.invoke('list', token, null);
  assert.deepEqual(listed.invites, [{ token: listed.invites[0].token, createdAtMs: 200, expiresAtMs: null }]);
  assert.deepEqual(await f.invoke('revoke', codeId), unavailable);
  assert.deepEqual(await f.invoke('revoke', listed.invites[0].token), { status: 'revoked' });
  assert.equal(f.revoke.mock.calls[0].arguments[0].codeId, codeId);
  assert.deepEqual(await f.invoke('revoke', listed.invites[0].token), unavailable);
  f.rotate();
  assert.deepEqual(await f.invoke('issue', token), unavailable);
  f.switchProfile();
  assert.deepEqual(await f.invoke('routes', profileId, null), unavailable);
});

test('an action that finishes after lock exposes neither the code nor the routed card', async t => {
  const f = fixture(t);
  const entered = Promise.withResolvers();
  const finish = Promise.withResolvers();
  f.issue.mock.mockImplementation(async () => {
    entered.resolve();
    await finish.promise;
    return f.issueReply;
  });
  const { routes } = await f.invoke('routes', profileId, null);
  await f.invoke('list', routes[0].token, null);
  const issued = f.invoke('issue', routes[0].token);
  await entered.promise;
  assert.deepEqual(await f.invoke('issue', routes[0].token), unavailable);
  f.lock();
  finish.resolve();
  assert.deepEqual(await issued, unavailable);
  assert.deepEqual(await f.invoke('list', routes[0].token, null), unavailable);
  assert.deepEqual(await fixture(t, false).invoke('routes', profileId, null), unavailable);
});

test('a failed refresh or route switch invalidates earlier action tokens', async t => {
  const f = fixture(t);
  const otherRoute = { ...route, origin: 'https://relay2.pawtalk.net', relayId: id('0') };
  f.listRoutes.mock.mockImplementation(async () => ({ routes: [route, otherRoute], nextCursor: null }));
  const { routes: [first, second] } = await f.invoke('routes', profileId, null);
  const listed = await f.invoke('list', first.token, null);
  f.list.mock.mockImplementation(async () => null);
  assert.deepEqual(await f.invoke('list', second.token, null), unavailable);
  assert.deepEqual(await f.invoke('revoke', listed.invites[0].token), unavailable);
  assert.deepEqual(await f.invoke('issue', first.token), unavailable);
  assert.deepEqual(await f.invoke('issue', second.token), unavailable);
  f.listRoutes.mock.mockImplementation(async () => null);
  assert.deepEqual(await f.invoke('routes', profileId, null), unavailable);
  assert.deepEqual(await f.invoke('list', first.token, null), unavailable);
  assert.equal(f.issue.mock.callCount(), 0);
  assert.equal(f.revoke.mock.callCount(), 0);
});
