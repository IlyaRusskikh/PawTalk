import assert from 'node:assert/strict';
import test from 'node:test';
import binder from '../electron/friends-first-contact-ipc.cjs';
import temporaryInvites from '../electron/friends-temporary-own-invite-ipc.cjs';

const { registerFriendsFirstContactIPC } = binder;
const { registerFriendsTemporaryOwnInviteIPC } = temporaryInvites;
const peerProfileId = '2'.repeat(64);
const route = { origin: 'https://relay.example', relayId: '3'.repeat(64), generationId: '4'.repeat(64), tlsFingerprint: '5'.repeat(64) };
const draft = Object.freeze({ privateProof: 'only available inside main' });
const code = 'A'.repeat(43);

test('room invitations keep authorization and journal cursors inside Main', async t => {
  const event = {};
  const room = 'f'.repeat(32), otherRoom = 'e'.repeat(32);
  const codeId = 'c'.repeat(64), otherCode = 'd'.repeat(64);
  const scope = { profileId: 'a'.repeat(64), localDeviceId: 'b'.repeat(64), requireCurrent: () => true };
  const binding = { endpointId: 'opaque binding' };
  const handlers = new Map();
  const activateReception = () => true;
  const onIssued = t.mock.fn();
  const service = {
    list: t.mock.fn(async args => ({ items: [{ codeId, createdAtMs: 100, expiresAtMs: 200 }],
      nextCursor: args.cursor === null ? 3 : null, expected: binding })),
    issue: t.mock.fn(async () => ({ status: 'issued', friendCode: code, cardText: 'card', expiresAtMs: 200, codeId })),
    revoke: t.mock.fn(async () => ({ status: 'revoked' })),
  };
  const clear = registerFriendsTemporaryOwnInviteIPC({ ipcMain: { handle(name, handler) { handlers.set(name, handler); } },
    authorized(source) { if (source !== event) throw new Error('Unauthorized IPC'); }, captureDocument: () => () => {},
    captureForeground: () => () => {}, withSelectionAccess: work => work(scope), service, activateReception, onIssued });
  const call = (action, ...args) => handlers.get(`friends-temp-own-invite-${action}`)(event, ...args);
  assert.deepEqual(await call('list', 'https://192.168.10.11:9443', null), { status: 'unavailable' });
  const list = await call('list', room, null);
  assert.match(list.nextCursor, /^[a-f0-9]{32}$/);
  assert.deepEqual(list, { status: 'ready', codes: [{ codeId, createdAtMs: 100, expiresAtMs: 200 }], nextCursor: list.nextCursor });
  assert.deepEqual(await call('list', otherRoom, list.nextCursor), { status: 'unavailable' });
  assert.equal((await call('list', room, list.nextCursor)).nextCursor, null);
  assert.equal(service.list.mock.calls[1].arguments[0].cursor, 3);
  assert.equal(service.list.mock.calls[1].arguments[0].expected, binding);
  assert.deepEqual(await call('revoke', room, otherCode), { status: 'unavailable' });
  assert.deepEqual(await call('revoke', room, codeId), { status: 'revoked' });
  assert.deepEqual(await call('revoke', room, codeId), { status: 'unavailable' });
  assert.equal(service.revoke.mock.calls[0].arguments[0].expected, binding);
  await call('list', room, null);
  assert.deepEqual(await call('issue', room), { status: 'issued', cardText: 'card', friendCode: code, expiresAtMs: 200, codeId });
  assert.equal(service.issue.mock.calls[0].arguments[0].activateReception, activateReception);
  assert.equal(onIssued.mock.callCount(), 1);
  await call('list', room, null);
  clear();
  assert.deepEqual(await call('revoke', room, codeId), { status: 'unavailable' });
});

function fixture(t, hooks = {}) {
  const event = {};
  const handlers = new Map();
  const scope = { signal: new AbortController().signal };
  let documentRevision = 0;
  let foregroundRevision = 0;
  const preview = t.mock.fn(hooks.preview ?? (async () => ({ status: 'ready', peerProfileId, route, draft })));
  const queue = t.mock.fn(hooks.queue ?? (async () => ({ status: 'already-queued', requestId: '6'.repeat(64) })));
  const confirm = t.mock.fn(hooks.confirm ?? (async () => true));
  const wake = t.mock.fn();
  const clear = registerFriendsFirstContactIPC({ ipcMain: { handle(name, handler) { handlers.set(name, handler); } },
    authorized(sender) { if (sender !== event) throw new Error('Unauthorized IPC'); },
    captureDocument() { const revision = documentRevision; return () => assert.equal(documentRevision, revision); },
    captureForeground() { const revision = foregroundRevision; return () => assert.equal(foregroundRevision, revision); },
    withSelectionAccess: work => work(scope), dispatch: hooks.disabled ? undefined : { preview, queue },
    confirmRequest: confirm, onQueued: wake });
  return { preview, queue, confirm, wake, scope,
    ask: (...args) => handlers.get('friends-first-contact-preview')(event, ...args),
    askRoom: (...args) => handlers.get('friends-temp-first-contact-preview')(event, ...args),
    apply: (...args) => handlers.get('friends-first-contact-queue')(event, ...args),
    foreign: () => handlers.get('friends-first-contact-preview')({}, 'card', code),
    blur() { foregroundRevision++; clear(); },
    navigate() { documentRevision++; clear(); },
  };
}

test('first-contact IPC returns only a public route and one-use token, then wakes the confirmed durable queue', async t => {
  let broker;
  broker = fixture(t, { confirm: async () => { broker.blur(); return true; } });
  await assert.rejects(broker.foreign(), /Unauthorized IPC/);
  assert.deepEqual(await broker.ask('card', code, true), { status: 'unavailable' });
  const result = await broker.ask('card', code);
  assert.match(result.token, /^[a-f0-9]{32}$/);
  assert.deepEqual(result, { status: 'ready', peerProfileId, route, token: result.token });
  assert.equal(broker.preview.mock.calls[0].arguments[0].friendCode, code);
  assert.equal(broker.queue.mock.callCount(), 0);
  assert.deepEqual(await broker.apply(result.token), { status: 'queued' });
  assert.deepEqual(broker.confirm.mock.calls[0].arguments, [{ peerProfileId, route }]);
  const forwarded = broker.queue.mock.calls[0].arguments[0];
  assert.equal(forwarded.draft, draft);
  assert.equal(forwarded.signal, broker.scope.signal);
  assert.equal(broker.wake.mock.callCount(), 1);
  assert.deepEqual(await broker.apply(result.token), { status: 'unavailable' });
  assert.equal(broker.queue.mock.callCount(), 1);
});

test('a temporary preview returns the selected room without disclosing its route to the renderer', async t => {
  const serverId = 'c'.repeat(32);
  const privateRoute = { ...route, origin: 'https://192.168.10.2:8443' };
  const broker = fixture(t, { preview: async ({ serverId }) => ({ status: 'ready', peerProfileId, route: privateRoute, draft, serverId }) });
  assert.deepEqual(await broker.askRoom('https://192.168.10.2:8443', 'card', code), { status: 'unavailable' });
  assert.equal(broker.preview.mock.callCount(), 0);
  const result = await broker.askRoom(serverId, 'card', code);
  assert.deepEqual(result, { status: 'ready', peerProfileId, serverId, token: result.token });
  assert.deepEqual(await broker.apply(result.token), { status: 'queued' });
  assert.deepEqual(broker.confirm.mock.calls[0].arguments, [{ peerProfileId, route: privateRoute, serverId }]);
  assert.equal(broker.queue.mock.calls[0].arguments[0].draft, draft);
});

test('disabled, declined, cleared or replaced contact previews cannot reach dispatch', async t => {
  const disabled = fixture(t, { disabled: true });
  assert.deepEqual(await disabled.ask('card', code), { status: 'none' });
  assert.equal(disabled.preview.mock.callCount(), 0);
  const declined = fixture(t, { confirm: async () => false });
  const old = await declined.ask('card', code);
  const next = await declined.ask('new card', code);
  assert.deepEqual(await declined.apply(old.token), { status: 'unavailable' });
  assert.deepEqual(await declined.apply(next.token), { status: 'cancelled' });
  assert.equal(declined.queue.mock.callCount(), 0);
  const cleared = await declined.ask('card', code);
  declined.blur();
  assert.deepEqual(await declined.apply(cleared.token), { status: 'unavailable' });
  let navigated;
  navigated = fixture(t, { confirm: async () => { navigated.navigate(); return true; } });
  const pending = await navigated.ask('card', code);
  assert.deepEqual(await navigated.apply(pending.token), { status: 'locked' });
  assert.equal(navigated.queue.mock.callCount(), 0);
});
