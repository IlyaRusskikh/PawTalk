import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { setImmediate } from 'node:timers/promises';
import test from 'node:test';
import notifications from '../electron/friends-windows-notifications.cjs';

const target = { profileId: 'a'.repeat(64), peerId: 'b'.repeat(64), messageId: 'c'.repeat(64) };

function fixture(platform = 'win32') {
  const native = [];
  const opened = [];
  let allowed = true;
  let policy = { silent: true };
  let supported = true;
  let focus = async () => true;
  let lookup = async () => policy;
  class Notification extends EventEmitter {
    static isSupported() { return supported; }
    constructor(options) {
      super();
      this.options = options;
      this.closed = 0;
      native.push(this);
    }
    show() { this.shown = true; }
    close() { this.closed++; this.emit('close', { reason: 'applicationHidden' }); }
  }
  const service = notifications.createFriendsWindowsNotifications({ Notification, platform, mayShow: () => allowed,
    focusForClick: () => focus(), readTarget: input => lookup(input), openConversation: input => opened.push(input),
    title: () => 'PawTalk', body: () => 'New direct message' });
  return { service, native, opened, lock: () => { allowed = false; }, changePolicy: value => { policy = value; },
    setFocus: callback => { focus = callback; }, setLookup: callback => { lookup = callback; }, disable: () => { supported = false; } };
}

test('native notification contains only generic text, retires previous events and can explicitly close timed-out toasts', async () => {
  const f = fixture();
  assert.equal(await f.service.offer(target), true);
  assert.equal(await f.service.offer(target), false);
  const [first] = f.native;
  assert.deepEqual(first.options, { title: 'PawTalk', body: 'New direct message', silent: true });
  assert.equal(first.shown, true);
  const newer = { ...target, messageId: 'd'.repeat(64) };
  f.changePolicy({ silent: false });
  assert.equal(await f.service.offer(newer), true);
  assert.equal(first.closed, 1);
  first.emit('click');
  const second = f.native[1];
  assert.equal(second.options.silent, false);
  second.emit('close', { reason: 'timedOut' });
  f.changePolicy(null);
  await f.service.refresh();
  assert.equal(second.closed, 1);
  second.emit('show');
  assert.equal(second.closed, 2, 'a delayed native show is removed after the read');
  second.emit('click');
  await setImmediate();
  assert.deepEqual(f.opened, []);
});

test('click must regain foreground, recheck unread authority, and survive the same live toast', async () => {
  const f = fixture();
  let resolveTarget;
  await f.service.offer(target);
  f.setLookup(() => new Promise(resolve => { resolveTarget = resolve; }));
  f.native[0].emit('click');
  await setImmediate();
  f.lock();
  f.service.clear();
  resolveTarget({ silent: true });
  await setImmediate();
  assert.deepEqual(f.opened, []);
  assert.equal(f.native[0].closed, 1);

  const current = fixture();
  current.setLookup(async checked => { assert.deepEqual(checked, target); return { silent: true }; });
  await current.service.offer(target);
  current.native[0].emit('click');
  current.native[0].emit('click');
  await setImmediate();
  assert.deepEqual(current.opened, [target]);
  assert.equal(current.native[0].closed, 1);
});

test('unsupported platforms, disabled Windows notifications, invalid targets, and lost foreground suppress native work', async () => {
  const unsupported = fixture('linux');
  assert.equal(await unsupported.service.offer(target), false);
  const f = fixture();
  assert.equal(await f.service.offer({ ...target, peerId: target.profileId }), false);
  f.disable();
  assert.equal(await f.service.offer(target), false);
  assert.deepEqual(f.native, []);
  const click = fixture();
  click.setFocus(async () => false);
  await click.service.offer(target);
  click.native[0].emit('click');
  await setImmediate();
  assert.deepEqual(click.opened, []);
});

test('a late unread snapshot cannot offer a toast after a read refresh or lock invalidation', async () => {
  const f = fixture();
  let resolveTarget;
  f.setLookup(() => new Promise(resolve => { resolveTarget = resolve; }));
  const late = f.service.offer(target);
  await f.service.refresh();
  resolveTarget({ silent: false });
  assert.equal(await late, false);
  assert.deepEqual(f.native, []);
  const locked = f.service.offer(target);
  f.lock();
  f.service.clear();
  resolveTarget({ silent: true });
  assert.equal(await locked, false);
  assert.deepEqual(f.native, []);
});
