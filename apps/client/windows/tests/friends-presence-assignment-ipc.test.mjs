import assert from 'node:assert/strict';
import test from 'node:test';
import { registerFriendsPresenceAssignmentIPC } from '../electron/friends-presence-assignment-ipc.cjs';

const profile = 'a'.repeat(64), target = 'b'.repeat(64), roster = 'c'.repeat(64);
const at = 1_800_000_000_000;
const privateOffer = Object.freeze({ commitment: 'private-test-offer' });

function fixture(issuer, confirmAssignment) {
  const handlers = new Map();
  const event = {};
  let document = 0, foreground = 0, access = 0, now = at;
  function guard(read) {
    const expected = read();
    return () => { if (expected !== read()) throw new Error('Scope changed'); };
  }
  registerFriendsPresenceAssignmentIPC({ ipcMain: { handle: (name, handler) => handlers.set(name, handler) },
    authorized: input => assert.equal(input, event), captureDocument: () => guard(() => document),
    captureForeground: () => guard(() => foreground), captureAccess: () => guard(() => access),
    issuer, confirmAssignment, clock: () => now,
  });
  return {
    available: (...args) => handlers.get('friends-presence-assignment-available')(event, ...args),
    assign: (...args) => handlers.get('friends-presence-assignment-set')(event, ...args),
    blur: () => { foreground++; },
    navigate: () => { document++; },
    lock: () => { access++; },
    setTime: value => { now = value; },
  };
}

test('publisher assignment is unavailable before qualified configuration and validates exact IDs', async t => {
  const safe = fixture(undefined, () => assert.fail('inactive provider prompted'));
  assert.equal(await safe.available(profile), false);
  assert.deepEqual(await safe.assign(profile, target, roster), { status: 'unavailable' });

  const preview = t.mock.fn(() => assert.fail('invalid operation reached issuance planning'));
  const api = fixture({ canIssue: ({ profileId, requireCurrent }) => profileId === profile && requireCurrent(),
    preview, apply: () => assert.fail('invalid operation committed'),
  }, () => assert.fail('invalid operation prompted'));
  assert.equal(await api.available(profile), true);
  assert.equal(await api.available(profile, 'extra'), false);
  assert.equal(await api.available('e'.repeat(64)), false);
  for (const parameters of [[profile, target, '', {}], [profile, 'short', roster],
    [profile, target, roster, { minimumRevision: 0 }]]) {
    assert.deepEqual(await api.assign(...parameters), { status: 'unavailable' });
  }
  assert.equal(preview.mock.callCount(), 0);
});

test('native approval commits only the protected offer and stops on lock, clock, or document change', async t => {
  const plans = t.mock.fn(async input => {
    assert.equal(input.profileId, profile);
    assert.equal(input.targetDeviceId, target);
    assert.equal(input.expectedRosterHead, roster);
    assert.equal(input.requireCurrent(), true);
    return { startsAtMs: at + 100, expiresAtMs: at + 1000, expectedOffer: privateOffer };
  });
  const applies = t.mock.fn(async input => {
    assert.equal(input.expectedOffer, privateOffer);
    assert.equal(input.requireCurrent(), true);
    assert.equal(input.profileId, profile);
    assert.equal(input.targetDeviceId, target);
    assert.equal(input.expectedRosterHead, roster);
    return { status: 'assigned', proof: 'must stay private' };
  });
  let confirm;
  const api = fixture({ preview: plans, apply: applies }, shown => {
    assert.deepEqual(shown, { targetDeviceId: target, startsAtMs: at + 100, expiresAtMs: at + 1000 });
    return confirm();
  });

  confirm = () => false;
  assert.deepEqual(await api.assign(profile, target, roster), { status: 'cancelled' });
  confirm = () => { api.navigate(); return true; };
  assert.deepEqual(await api.assign(profile, target, roster), { status: 'locked' });
  confirm = () => { api.lock(); return true; };
  assert.deepEqual(await api.assign(profile, target, roster), { status: 'locked' });
  confirm = () => { api.setTime(at + 1000); return true; };
  assert.deepEqual(await api.assign(profile, target, roster), { status: 'unavailable' });
  assert.equal(applies.mock.callCount(), 0);

  api.setTime(at);
  const dialog = Promise.withResolvers();
  const entered = Promise.withResolvers();
  confirm = () => { entered.resolve(); api.blur(); return dialog.promise; };
  const accepted = api.assign(profile, target, roster);
  await entered.promise;
  assert.deepEqual(await api.assign(profile, target, roster), { status: 'unavailable' });
  dialog.resolve(true);
  assert.deepEqual(await accepted, { status: 'assigned', startsAtMs: at + 100, expiresAtMs: at + 1000 });
  assert.equal(plans.mock.callCount(), 5);
  assert.equal(applies.mock.callCount(), 1);
});
