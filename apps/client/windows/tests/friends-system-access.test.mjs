import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import test from 'node:test';
import systemAccess from '../electron/friends-system-access.cjs';
import account from '../electron/friends-identity.cjs';
import contactExchange from '../electron/friends-contact-exchange.cjs';

const { createFriendsSystemAccess, registerFriendsSystemAccessIPC } = systemAccess;
const { FriendsIdentity } = account;
const { serializeContactCard } = contactExchange;
const profileId = 'a'.repeat(64);

function fixture(t, { platform = 'win32', identity = {}, onIdentityChanged } = {}) {
  let idleState = 'active';
  let isBound = true;
  let foreground = true;
  let foregroundRevision = 0;
  let blocked = 0;
  const powerMonitor = new EventEmitter();
  const probe = t.mock.fn(seconds => {
    assert.equal(seconds, 1);
    if (idleState instanceof Error) throw idleState;
    return idleState;
  });
  powerMonitor.getSystemIdleState = probe;
  const published = [];
  const access = createFriendsSystemAccess({
    platform, powerMonitor, isBound: () => isBound, onBlocked: () => blocked++,
    publish: state => published.push(state),
  });
  t.after(() => access.dispose());
  const handlers = new Map();
  const invoker = {};
  const copies = [];
  registerFriendsSystemAccessIPC({
    ipcMain: { handle: (channel, handler) => handlers.set(channel, handler) },
    authorized(event) { if (event !== invoker) throw new Error('Unauthorized IPC'); },
    access, identity, onIdentityChanged, clipboard: { writeText: text => copies.push(text) },
    captureForeground() {
      const revision = foregroundRevision;
      const confirm = () => {
        if (!foreground || revision !== foregroundRevision) throw new Error('FRIENDS_CONTACT_CARD_UNAVAILABLE');
      };
      confirm();
      return confirm;
    },
  });
  return {
    access, powerMonitor, published, copies, probe, handlers, blocked: () => blocked,
    setIdle(value) { idleState = value; },
    setBound(value) { isBound = value; },
    setForeground(value) { foreground = value; foregroundRevision++; },
    invoke: (channel, ...args) => Promise.resolve().then(() => handlers.get(channel)(invoker, ...args)),
  };
}

test('concurrent explicit root creation refreshes Paw policy after both callers confirm', async t => {
  let release;
  const pending = new Promise(resolve => { release = resolve; });
  let changes = 0;
  let setup;
  setup = fixture(t, { identity: { create: () => pending },
    onIdentityChanged() { changes++; setup.access.invalidate(); } });
  const first = setup.invoke('friends-identity-create');
  const second = setup.invoke('friends-identity-create');
  await Promise.resolve();
  release({ profileId });
  assert.deepEqual(await Promise.all([first, second]), [{ profileId }, { profileId }]);
  assert.equal(changes, 1);
});

test('Windows lock and suspend events enforce the idle-state probe and publish transport-only status', async t => {
  const setup = fixture(t);
  const state = () => setup.invoke('friends-system-access-get');
  assert.equal(await state(), 'available');
  setup.published.length = 0;
  setup.powerMonitor.emit('lock-screen');
  assert.equal(await state(), 'locked');
  setup.powerMonitor.emit('unlock-screen');
  assert.equal(await state(), 'available');
  setup.powerMonitor.emit('suspend');
  assert.equal(await state(), 'locked');
  setup.setIdle('unknown');
  setup.powerMonitor.emit('resume');
  assert.equal(await state(), 'unavailable');
  setup.setIdle('idle');
  assert.equal(setup.access.refresh(), 'available');
  assert.deepEqual(setup.published, ['locked', 'available', 'locked', 'unavailable', 'available']);
  assert.equal(setup.blocked(), 3);
  setup.setIdle(new Error('synthetic OS probe failure'));
  assert.equal(await state(), 'unavailable');
  setup.setIdle('locked');
  assert.equal(await state(), 'locked', 'the probe covers a lock even without an event');
  await assert.rejects(setup.invoke('friends-system-access-get', undefined), /FRIENDS_SYSTEM_ACCESS_INVALID_INPUT/);
  assert.throws(() => setup.handlers.get('friends-system-access-get')({}), /Unauthorized IPC/);
});

test('an unavailable platform or unbound document gets no publication', async t => {
  const other = fixture(t, { platform: 'linux' });
  assert.equal(await other.invoke('friends-system-access-get'), 'unavailable');
  assert.equal(other.probe.mock.callCount(), 0);
  const setup = fixture(t);
  setup.setBound(false);
  setup.powerMonitor.emit('lock-screen');
  assert.equal(await setup.invoke('friends-system-access-get'), 'unavailable');
  assert.deepEqual(setup.published, []);
  setup.setBound(true);
  assert.equal(setup.access.refresh(), 'locked');
  setup.access.dispose();
  setup.powerMonitor.emit('unlock-screen');
  assert.equal(await setup.invoke('friends-system-access-get'), 'unavailable');
  assert.deepEqual(setup.published, ['locked']);
});

test('unlock and resume retry a transient unavailable probe without polling or surviving a later lock', t => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const setup = fixture(t);
  assert.equal(setup.access.status(), 'available');
  setup.published.length = 0;
  setup.powerMonitor.emit('suspend');
  setup.setIdle('unknown');
  setup.powerMonitor.emit('resume');
  t.mock.timers.tick(250);
  assert.deepEqual(setup.published, ['locked', 'unavailable']);
  setup.setIdle('active');
  t.mock.timers.tick(1000);
  assert.deepEqual(setup.published, ['locked', 'unavailable', 'available']);

  setup.powerMonitor.emit('lock-screen');
  setup.setIdle('unknown');
  setup.powerMonitor.emit('unlock-screen');
  t.mock.timers.tick(250);
  t.mock.timers.tick(1000);
  const before = setup.probe.mock.callCount();
  t.mock.timers.tick(10_000);
  assert.equal(setup.probe.mock.callCount(), before, 'unavailable probes are bounded');

  setup.powerMonitor.emit('unlock-screen');
  setup.powerMonitor.emit('lock-screen');
  const locked = setup.probe.mock.callCount();
  t.mock.timers.tick(2000);
  assert.equal(setup.probe.mock.callCount(), locked, 'a new lock cancels an earlier recovery');
});

test('lock followed by unlock invalidates an in-flight identity read and blocks new identity calls while locked',
  { timeout: 3000 }, async t => {
    const entered = Promise.withResolvers();
    const released = Promise.withResolvers();
    const get = t.mock.fn(async () => ({ profileId, profileKey: 'synthetic private fixture' }));
    get.mock.mockImplementationOnce(async () => {
      entered.resolve();
      await released.promise;
      return { profileId, profileKey: 'stale fixture' };
    });
    const create = t.mock.fn(get);
    const setup = fixture(t, { identity: { get, create } });
    const pending = setup.invoke('friends-identity-get');
    await entered.promise;
    setup.powerMonitor.emit('lock-screen');
    await assert.rejects(setup.invoke('friends-identity-get'), /FRIENDS_SYSTEM_LOCKED/);
    await assert.rejects(setup.invoke('friends-identity-create'), /FRIENDS_SYSTEM_LOCKED/);
    assert.equal(create.mock.callCount(), 0);
    assert.equal(get.mock.callCount(), 1);
    setup.powerMonitor.emit('unlock-screen');
    released.resolve();
    await assert.rejects(pending, /FRIENDS_SYSTEM_UNAVAILABLE/);
    assert.deepEqual(await setup.invoke('friends-identity-get'), { profileId });
  });

test('document replacement invalidates an accepted request even if the platform remains available', async t => {
  const setup = fixture(t);
  const confirm = setup.access.capture();
  setup.setBound(false);
  setup.access.invalidate();
  setup.access.refresh();
  setup.setBound(true);
  setup.access.refresh();
  assert.throws(confirm, /FRIENDS_SYSTEM_UNAVAILABLE/);
  assert.doesNotThrow(setup.access.capture());
});

test('copying a Friends ID checks the exact local profile and the captured unlocked session', { timeout: 3000 }, async t => {
  const entered = Promise.withResolvers();
  const released = Promise.withResolvers();
  const get = t.mock.fn(async () => ({ profileId }));
  get.mock.mockImplementationOnce(async () => {
    entered.resolve();
    await released.promise;
    return { profileId };
  });
  const setup = fixture(t, { identity: { get } });
  const copy = id => setup.invoke('friends-profile-id-copy', id);
  await assert.rejects(copy('invalid'), /FRIENDS_PROFILE_ID_INVALID_INPUT/);
  const pending = copy(profileId);
  await entered.promise;
  setup.powerMonitor.emit('lock-screen');
  await assert.rejects(copy(profileId), /FRIENDS_SYSTEM_LOCKED/);
  setup.powerMonitor.emit('unlock-screen');
  released.resolve();
  await assert.rejects(pending, /FRIENDS_SYSTEM_UNAVAILABLE/);
  await assert.rejects(copy('b'.repeat(64)), /FRIENDS_PROFILE_ID_UNAVAILABLE/);
  assert.deepEqual(setup.copies, []);
  await copy(profileId);
  assert.deepEqual(setup.copies, [profileId]);
});

test('contact cards cannot be inspected on lock or copied by an operation started before suspension',
  { timeout: 3000 }, async t => {
    const persisted = new Map();
    const real = new FriendsIdentity({
      async load(key) { return persisted.get(key) ?? null; },
      async save(key, value) { persisted.set(key, value); },
    });
    const { profileId } = await real.create();
    const entered = Promise.withResolvers();
    const released = Promise.withResolvers();
    const issue = t.mock.fn(args => real.issuePrivateContactCard(args));
    issue.mock.mockImplementationOnce(async args => {
      entered.resolve();
      await released.promise;
      return real.issuePrivateContactCard(args);
    });
    const setup = fixture(t, { identity: { issuePrivateContactCard: issue } });
    const pending = setup.invoke('friends-contact-card-copy', profileId);
    await entered.promise;
    setup.powerMonitor.emit('suspend');
    await assert.rejects(setup.invoke('friends-contact-card-inspect', 'fixture'), /FRIENDS_SYSTEM_LOCKED/);
    await assert.rejects(setup.invoke('friends-contact-card-copy', profileId), /FRIENDS_SYSTEM_LOCKED/);
    setup.powerMonitor.emit('resume');
    released.resolve();
    await assert.rejects(pending, /FRIENDS_SYSTEM_UNAVAILABLE/);
    assert.deepEqual(setup.copies, []);
    await setup.invoke('friends-contact-card-copy', profileId);
    assert.equal(setup.copies.length, 1);
    assert.deepEqual(await setup.invoke('friends-contact-card-inspect', setup.copies[0]), {
      status: 'verified-card', profileId,
    });
  });

test('the own-card viewer returns and copies exactly the authenticated identity-only card in the current foreground scope', async t => {
  async function makeIdentity() {
    const records = new Map();
    const identity = new FriendsIdentity({
      async load(key) { return records.get(key) ?? null; },
      async save(key, value) { records.set(key, value); },
    });
    return { identity, profileId: (await identity.create()).profileId };
  }
  const local = await makeIdentity();
  const other = await makeIdentity();
  const entered = Promise.withResolvers();
  const release = Promise.withResolvers();
  let delay = false;
  const setup = fixture(t, { identity: {
    issuePrivateContactCard: input => local.identity.issuePrivateContactCard(input),
    async get() {
      if (delay) { entered.resolve(); await release.promise; }
      return local.identity.get();
    },
  } });
  const foreign = fixture(t, { identity: other.identity });
  const show = () => setup.invoke('friends-contact-card-show', local.profileId);
  const copy = text => setup.invoke('friends-contact-card-copy-shown', local.profileId, text);
  const shown = await show();
  const decoded = JSON.parse(Buffer.from(shown.text.split(':').at(-1), 'base64url'));
  assert.equal(decoded.profileId, local.profileId);
  assert.equal(decoded.expiresAtMs, shown.expiresAtMs);
  assert.equal(decoded.purpose, 'identity-only');
  assert.deepEqual(decoded.routes, []);
  assert.deepEqual(setup.copies, []);
  const otherCard = await foreign.invoke('friends-contact-card-show', other.profileId);
  await assert.rejects(copy(otherCard.text), /FRIENDS_CONTACT_CARD_UNAVAILABLE/);
  await assert.rejects(copy(shown.text + ' '), /FRIENDS_CONTACT_CARD_UNAVAILABLE/);
  const past = Date.now() - 10_000;
  const issued = expiry => ({ expectedProfileId: local.profileId, selectedRoutes: [],
    purpose: 'identity-only', expiresAtMs: expiry, maxLifetimeMs: 60_000, clock: () => past });
  const expiredCard = await local.identity.issuePrivateContactCard(issued(past + 1000));
  const requestCard = await local.identity.issuePrivateContactCard({ ...issued(past + 60_000), purpose: 'friend-request' });
  await assert.rejects(copy(serializeContactCard(expiredCard.card)), /FRIENDS_CONTACT_CARD_UNAVAILABLE/);
  await assert.rejects(copy(serializeContactCard(requestCard.card)), /FRIENDS_CONTACT_CARD_UNAVAILABLE/);
  await assert.rejects(setup.invoke('friends-contact-card-show', other.profileId), /FRIENDS_CONTACT_CARD_UNAVAILABLE/);
  await copy(shown.text);
  assert.deepEqual(setup.copies, [shown.text]);
  delay = true;
  const pending = copy(shown.text);
  await entered.promise;
  setup.setForeground(false);
  await assert.rejects(show(), /FRIENDS_CONTACT_CARD_UNAVAILABLE/);
  setup.setForeground(true);
  release.resolve();
  await assert.rejects(pending, /FRIENDS_CONTACT_CARD_UNAVAILABLE/);
  assert.deepEqual(setup.copies, [shown.text]);
});
