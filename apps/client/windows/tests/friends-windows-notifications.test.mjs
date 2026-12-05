import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { setImmediate } from 'node:timers/promises';
import test from 'node:test';
import notifications from '../electron/friends-windows-notifications.cjs';

const target = { profileId: 'a'.repeat(64), peerId: 'b'.repeat(64), messageId: 'c'.repeat(64) };

function fixture(platform = 'win32', enableMarkRead = false) {
  const native = [];
  const opened = [];
  const marked = [];
  let allowed = true;
  let foregroundRevision = 0;
  let policy = { silent: true };
  let supported = true;
  let focus = async () => true;
  let lookup = async () => policy;
  let mark = async (target, current) => { if (current()) marked.push(target); };
  class Notification extends EventEmitter {
    static isSupported() { return supported; }
    constructor(options) {
      super();
      this.options = options;
      this.closed = 0;
      native.push(this);
    }
    show() { this.shown = true; }
    get actions() { return this.options.actions ?? []; }
    close() { this.closed++; this.emit('close', { reason: 'applicationHidden' }); }
  }
  const service = notifications.createFriendsWindowsNotifications({ Notification, platform, mayShow: () => allowed,
    captureForeground() {
      const revision = foregroundRevision;
      return () => { if (!allowed || revision !== foregroundRevision) throw Error('Foreground retired'); };
    },
    focusForClick: () => focus(), readTarget: input => lookup(input), openConversation: input => opened.push(input),
    ...(enableMarkRead && { markRead: (target, current) => mark(target, current), markReadLabel: () => 'Mark as read' }),
    title: () => 'PawTalk', body: () => 'New direct message' });
  return { service, native, opened, marked, setMark: next => { mark = next; }, lock: () => { allowed = false; foregroundRevision++; },
    focusAgain: () => { allowed = true; }, changePolicy: value => { policy = value; },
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

test('an active gallery notice coalesces later members of that same friendship and preserves generic payload', async () => {
  const f = fixture('win32', true);
  const first = { ...target, kind: 'attachment', groupId: 'd'.repeat(64), friendSinceMs: 5 };
  const other = { ...first, messageId: 'e'.repeat(64) };
  assert.equal(await f.service.offer(first), true);
  assert.equal(await f.service.offer(other), false);
  assert.equal(f.native.length, 1);
  assert.deepEqual(f.native[0].options, { title: 'PawTalk', body: 'New direct message', silent: true });
  assert.equal(await f.service.offer({ ...other, friendSinceMs: 8 }), true);
  assert.equal(f.native[0].closed, 1);
  f.lock();
  f.service.clear();
  f.native[1].emit('click');
  await setImmediate();
  assert.deepEqual(f.opened, []);
});

test('a later gallery member replaces a notice already read in protected history before refresh', async () => {
  const f = fixture();
  const first = { ...target, kind: 'attachment', groupId: 'd'.repeat(64), friendSinceMs: 5, pairRevision: 1 };
  const next = { ...first, messageId: 'e'.repeat(64) };
  assert.equal(await f.service.offer(first), true);
  f.setLookup(async notice => notice.messageId === first.messageId ? null : { silent: false });
  assert.equal(await f.service.offer(next), true);
  assert.equal(f.native[0].closed, 1);
  assert.equal(f.native[1].options.silent, false);
  f.native[1].emit('click');
  await setImmediate();
  assert.deepEqual(f.opened, [next]);
});

test('Windows read action is generic and one-use, and it never opens or focuses a conversation', async () => {
  const f = fixture('win32', true);
  f.setFocus(async () => { assert.fail('Marking read must not focus Paw'); });
  assert.deepEqual(f.service.capabilities(), { available: true, markRead: true });
  f.changePolicy({ silent: false, canMarkRead: true });
  assert.equal(await f.service.offer(target), true);
  const [notice] = f.native;
  assert.deepEqual(notice.options, { title: 'PawTalk', body: 'New direct message', silent: false,
    actions: [{ type: 'button', text: 'Mark as read' }] });
  notice.emit('action', { actionIndex: 2, selectionIndex: -1 });
  notice.emit('action', { actionIndex: 0, selectionIndex: 0 });
  await setImmediate();
  assert.deepEqual(f.marked, []);
  notice.emit('action', { actionIndex: 0, selectionIndex: -1 });
  notice.emit('action', { actionIndex: 0, selectionIndex: -1 });
  await setImmediate();
  assert.deepEqual(f.marked, [target]);
  assert.deepEqual(f.opened, []);
  assert.equal(notice.closed, 1);

  f.changePolicy({ silent: true, canMarkRead: false });
  assert.equal(await f.service.offer({ ...target, messageId: '4'.repeat(64) }), true);
  assert.deepEqual(f.native[1].actions, []);
  f.disable();
  assert.deepEqual(f.service.capabilities(), { available: false, markRead: false });
});

test('a replaced or locked native toast cannot mark a protected message across an await', async () => {
  const f = fixture('win32', true);
  f.changePolicy({ silent: true, canMarkRead: true });
  let resume;
  let allowedAfterAwait;
  f.setMark(async (expected, current) => {
    assert.deepEqual(expected, target);
    await new Promise(resolve => { resume = resolve; });
    allowedAfterAwait = current();
  });
  assert.equal(await f.service.offer(target), true);
  f.native[0].emit('action', { actionIndex: 0, selectionIndex: -1 });
  await setImmediate();
  const newer = { ...target, messageId: 'e'.repeat(64) };
  assert.equal(await f.service.offer(newer), true);
  resume();
  await setImmediate();
  assert.equal(allowedAfterAwait, false);
  assert.equal(f.native[0].closed, 1);
  assert.equal(f.native[1].closed, 0);
  let deniedCalls = 0;
  f.setMark(async () => { deniedCalls++; });
  f.lock();
  f.native[1].emit('action', { actionIndex: 0, selectionIndex: -1 });
  await setImmediate();
  assert.equal(deniedCalls, 0);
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

test('a concurrent badge refresh rechecks the exact unread target under its current policy', async () => {
  const other = { ...target, peerId: 'd'.repeat(64), messageId: 'e'.repeat(64) };
  const f = fixture();
  assert.equal(await f.service.offer(other), true);
  const unread = Promise.withResolvers();
  let reads = 0;
  f.setLookup(checked => {
    if (checked.peerId === other.peerId) return Promise.resolve(null);
    assert.deepEqual(checked, target);
    if (++reads === 1) return unread.promise;
    return Promise.resolve({ silent: true });
  });
  const offer = f.service.offer(target);
  await f.service.refresh();
  unread.resolve({ silent: false });
  assert.equal(await offer, true);
  assert.equal(reads, 2);
  assert.equal(f.native[0].closed, 1);
  assert.deepEqual(f.native[1].options, { title: 'PawTalk', body: 'New direct message', silent: true });
});

test('a gallery offer checks both current policies again if a refresh interrupts coalescing', async () => {
  const f = fixture();
  const first = { ...target, kind: 'attachment', groupId: 'd'.repeat(64), friendSinceMs: 5, pairRevision: 1 };
  const next = { ...first, messageId: 'e'.repeat(64) };
  assert.equal(await f.service.offer(first), true);
  const stalePrevious = Promise.withResolvers();
  let firstReads = 0;
  let nextReads = 0;
  f.setLookup(checked => {
    if (checked.messageId === next.messageId) return Promise.resolve({ silent: ++nextReads === 2 });
    assert.deepEqual(checked, first);
    return ++firstReads === 1 ? stalePrevious.promise : Promise.resolve({ silent: true });
  });
  const offer = f.service.offer(next);
  await setImmediate();
  assert.equal(firstReads, 1);
  await f.service.refresh();
  stalePrevious.resolve({ silent: true });
  assert.equal(await offer, false, 'the refreshed silent policy is covered by the first notice');
  assert.equal(firstReads, 3);
  assert.equal(nextReads, 2);
  assert.equal(f.native.length, 1);
  assert.equal(f.native[0].closed, 0);
});

test('one recheck suppresses a late unread result after a read or a mute and is bounded under repeated updates', async () => {
  for (const repeatedRefresh of [false, true]) {
    const f = fixture();
    const first = Promise.withResolvers();
    const recheck = Promise.withResolvers();
    let reads = 0;
    f.setLookup(checked => {
      assert.deepEqual(checked, target);
      return ++reads === 1 ? first.promise : recheck.promise;
    });
    const offer = f.service.offer(target);
    await f.service.refresh();
    first.resolve({ silent: false });
    await setImmediate();
    assert.equal(reads, 2);
    if (repeatedRefresh) await f.service.refresh();
    recheck.resolve(repeatedRefresh ? { silent: false } : null);
    assert.equal(await offer, false);
    assert.equal(reads, 2);
    assert.deepEqual(f.native, []);
  }
});

test('neither clear nor a foreground loss permits an old offer to cross into a new access window', async () => {
  for (const transition of ['clear', 'foreground']) {
    const f = fixture();
    const blocked = Promise.withResolvers();
    let reads = 0;
    f.setLookup(() => { reads++; return blocked.promise; });
    const offer = f.service.offer(target);
    await f.service.refresh();
    if (transition === 'clear') f.service.clear();
    else {
      f.lock();
      f.focusAgain();
    }
    blocked.resolve({ silent: true });
    assert.equal(await offer, false);
    assert.equal(reads, 1);
    assert.deepEqual(f.native, []);
  }
});

test('a held older offer cannot replace or revive after a newer published notice', async () => {
  for (const dismiss of [false, true]) {
    const f = fixture();
    const waiting = Promise.withResolvers();
    const newer = { ...target, messageId: 'd'.repeat(64) };
    f.setLookup(checked => checked.messageId === target.messageId ? waiting.promise : Promise.resolve({ silent: true }));
    const olderOffer = f.service.offer(target);
    assert.equal(await f.service.offer(newer), true);
    if (dismiss) f.native[0].emit('close', { reason: 'userCanceled' });
    else f.native[0].emit('click');
    await setImmediate();
    assert.deepEqual(f.opened, dismiss ? [] : [newer]);
    waiting.resolve({ silent: false });
    assert.equal(await olderOffer, false);
    assert.equal(f.native.length, 1);
  }
});
