import assert from 'node:assert/strict';
import test from 'node:test';
import setupIPC from '../electron/friends-first-device-setup-ipc.cjs';

const { registerFriendsFirstDeviceSetupIPC } = setupIPC;
const profileId = 'a'.repeat(64);
const token = 'b'.repeat(32);
const at = 1_800_000_000_000;
const offer = { status: 'setup-required', token, expiresAtMs: at + 1000, writerValidUntilMs: at + 2000 };

function fixture(t) {
  const handlers = new Map();
  const event = { authorized: true };
  let visible = true;
  let windowRevision = 0;
  let documentRevision = 0;
  let now = at;
  let approval = async () => true;
  let provide = async () => offer;
  let perform = async () => ({ status: 'ready', deviceKey: 'private-fixture-key' });
  const changes = [];
  const previewSetup = t.mock.fn(input => {
    assert.equal(input.profileId, profileId);
    assert.equal(input.requireCurrent(), true);
    assert.equal(input.documentCurrent(), true);
    return provide(input);
  });
  const applySetup = t.mock.fn(input => {
    assert.equal(input.profileId, profileId);
    assert.equal(input.token, token);
    assert.equal(input.requireCurrent(), true);
    return perform(input);
  });
  const confirmSetup = t.mock.fn(input => {
    assert.deepEqual(input, { profileId, expiresAtMs: offer.expiresAtMs, writerValidUntilMs: offer.writerValidUntilMs });
    return approval();
  });
  registerFriendsFirstDeviceSetupIPC({
    ipcMain: { handle(channel, handle) { handlers.set(channel, handle); } },
    authorized(sender) { if (!sender.authorized) throw new Error('Unauthorized IPC'); },
    captureForeground() {
      if (!visible) throw new Error('Window is not foreground');
      const at = windowRevision;
      return () => { if (!visible || at !== windowRevision) throw new Error('Stale foreground'); };
    },
    captureDocument() {
      const at = documentRevision;
      return () => { if (at !== documentRevision) throw new Error('Stale document'); };
    },
    setup: { preview: previewSetup, apply: applySetup }, confirmSetup,
    onCompleted(status) { changes.push(status); }, clock: () => now,
  });
  return { event, previewSetup, applySetup, confirmSetup, changes,
    preview: (...args) => handlers.get('friends-first-device-setup-preview')(event, ...args),
    apply: (...args) => handlers.get('friends-first-device-setup-apply')(event, ...args),
    show() { visible = true; }, blur() { visible = false; windowRevision++; },
    changeDocument() { documentRevision++; }, expire() { now = offer.expiresAtMs; },
    confirmWith(callback) { approval = callback; }, previewWith(callback) { provide = callback; }, applyWith(callback) { perform = callback; },
  };
}

test('first-device IPC keeps deadlines in the native prompt and applies only after explicit approval', async t => {
  const f = fixture(t);
  assert.deepEqual(await f.preview(profileId), { status: 'setup-required', token });
  assert.equal(f.applySetup.mock.callCount(), 0);
  assert.equal(f.confirmSetup.mock.callCount(), 0);
  assert.deepEqual(await f.apply(token, { expiresAtMs: 1 }), { status: 'unavailable' });
  assert.deepEqual(await f.apply(profileId), { status: 'unavailable' });
  f.confirmWith(async () => {
    assert.equal(f.applySetup.mock.callCount(), 0);
    f.blur();
    f.show();
    return true;
  });
  assert.deepEqual(await f.apply(token), { status: 'ready' });
  assert.deepEqual(f.changes, ['ready']);
  assert.deepEqual(await f.apply(token), { status: 'unavailable' });
  assert.equal(f.applySetup.mock.callCount(), 1);
});

test('declined, expired, replaced and unfocused previews cannot enter first-device setup', async t => {
  for (const reason of ['declined', 'expired', 'blurred', 'locked', 'navigated', 'hidden-after-modal']) {
    await t.test(reason, async subtest => {
      const f = fixture(subtest);
      await f.preview(profileId);
      if (reason === 'expired') f.expire();
      if (reason === 'blurred') { f.blur(); f.show(); }
      f.confirmWith(async () => {
        if (reason === 'locked' || reason === 'navigated') f.changeDocument();
        if (reason === 'hidden-after-modal') f.blur();
        return reason !== 'declined';
      });
      const status = reason === 'declined' ? 'cancelled' : reason === 'expired' ? 'roster-expired' : 'locked';
      assert.deepEqual(await f.apply(token), { status });
      assert.deepEqual(await f.apply(token), { status: 'unavailable' });
      assert.equal(f.applySetup.mock.callCount(), 0);
      assert.equal(f.confirmSetup.mock.callCount(), ['expired', 'blurred'].includes(reason) ? 0 : 1);
      assert.deepEqual(f.changes, []);
    });
  }
});

test('late setup or preview replies lose authority and the public status never carries key fields', async t => {
  const f = fixture(t);
  f.previewWith(async () => ({ status: 'policy-required', profileKey: 'private-fixture-root' }));
  assert.deepEqual(await f.preview(profileId), { status: 'policy-required' });
  assert.deepEqual(await f.apply(token), { status: 'unavailable' });
  f.previewWith(async () => { f.changeDocument(); return offer; });
  assert.deepEqual(await f.preview(profileId), { status: 'locked' });
  f.previewWith(async () => offer);
  await f.preview(profileId);
  f.applyWith(async ({ requireCurrent }) => {
    f.blur();
    assert.equal(requireCurrent(), false);
    f.show();
    assert.equal(requireCurrent(), false);
    return { status: 'ready' };
  });
  assert.deepEqual(await f.apply(token), { status: 'locked' });
  assert.deepEqual(f.changes, []);
  f.event.authorized = false;
  await assert.rejects(f.preview(profileId), /Unauthorized IPC/);
  await assert.rejects(f.apply(token), /Unauthorized IPC/);
});
