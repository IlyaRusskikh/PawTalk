import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import test from 'node:test';
import { friendsRosterRecordFrame, friendsRosterWriterFrame } from '../../../../shared/friends-device-roster.mjs';
import { DMRosterCheckpointStore } from '../electron/dm-roster-checkpoint-store.cjs';
import { DMRosterReader } from '../electron/dm-roster-reader.cjs';
import { friendsProfileIdForRoot } from '../electron/friends-root-public.cjs';
import { registerFriendsOwnPresenceReviewIPC } from '../electron/friends-own-presence-review-ipc.cjs';

function key() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const deviceKey = publicKey.export({ format: 'jwk' }).x;
  return { privateKey, deviceKey, deviceId: createHash('sha256').update(Buffer.from(deviceKey, 'base64url')).digest('hex') };
}

async function fixture() {
  let now = 1_800_000_000_000;
  let visible = true;
  let canReview = true;
  const root = key(), owner = key(), requester = key();
  const profileKey = root.deviceKey;
  const profileId = friendsProfileIdForRoot(profileKey);
  const scope = { localProfileId: profileId, pinnedRoot: profileKey };
  const approval = { writerDevice: owner.deviceId, writerKey: owner.deviceKey, afterRevision: 0, afterDigest: null,
    formerAuthority: null, validUntilMs: now + 90_000 };
  const frame = friendsRosterWriterFrame(profileKey, approval);
  const signature = sign(null, frame, root.privateKey);
  approval.signature = signature.toString('base64url');
  const authority = createHash('sha256').update(frame).update(signature).digest('hex');
  const records = new Map();
  const rosters = new DMRosterReader(new DMRosterCheckpointStore({
    load: slot => records.get(slot) ?? null, save: (slot, value) => records.set(slot, value),
  }));
  let headProof;
  async function observe(revision, predecessor, devices) {
    const record = { revision, predecessor, expiresAtMs: now + 40_000,
      devices: devices.map(({ deviceId, deviceKey }) => ({ deviceId, deviceKey })).sort((a, b) => a.deviceId.localeCompare(b.deviceId)) };
    record.signature = sign(null, friendsRosterRecordFrame(profileKey, authority, record), owner.privateKey).toString('base64url');
    const proof = { version: 2, root: profileKey, approval, record };
    const result = await rosters.observe({ ...scope, proof, headProof, nowMs: now });
    if (result.decision === 'accepted') headProof = proof;
    return result;
  }
  const initial = await observe(1, null, [owner, requester]);
  const rosterHead = initial.head.digest;
  const calls = [];
  let pending = { status: 'pending', expiresAtMs: now + 25_000,
    request: { requestId: '4'.repeat(32), expectedRevision: 0, mode: 'invisible', shareLastActivity: false } };
  let beforeConfirm;
  const hooks = new Map();
  const event = {};
  const capture = () => {
    if (!visible) throw Error('locked');
    return () => { if (!visible) throw Error('locked'); };
  };
  const clear = registerFriendsOwnPresenceReviewIPC({
    ipcMain: { handle: (name, handler) => hooks.set(name, handler) }, authorized: candidate => assert.equal(candidate, event),
    captureDocument: capture, captureForeground: capture, captureAccess: capture, clock: () => now,
    identity: { get: () => ({ profileId, profileKey }) },
    devices: { get: () => ({ profileId, deviceKey: owner.deviceKey, deviceId: owner.deviceId }) },
    rosters, provider: {
      canReview: ({ profileId: id, current }) => canReview && id === profileId && current(),
      readRequest(args) {
        calls.push(['read', args.profileId, args.requesterId, args.expectedRosterHead]);
        return canReview && args.current() ? pending : { status: 'unavailable' };
      },
      async confirmRequest(args) {
        await beforeConfirm?.();
        if (!canReview || !args.current()) return { status: 'unavailable' };
        calls.push(['confirm', args.profileId, args.requesterId, args.expectedRosterHead, args.requestId]);
        return { status: 'confirmed', policy: { notForRenderer: true } };
      },
    },
  });
  return { calls, clear, profileId, owner, requester, rosterHead, invoke: (action, ...args) => hooks.get('friends-own-presence-' + action)(event, ...args),
    revoke: () => observe(2, rosterHead, [owner]),
    advance(ms) { now += ms; }, foreground(value) { visible = value; }, author(value) { canReview = value; },
    changeRequest() { pending = { ...pending, request: { ...pending.request, mode: 'away' } }; },
    deferConfirm() {
      let entered, resume;
      const start = new Promise(resolve => { entered = resolve; });
      const hold = new Promise(resolve => { resume = resolve; });
      beforeConfirm = async () => { entered(); await hold; };
      return { start, resume };
    },
  };
}

const unavailable = { status: 'unavailable' };
const locked = { status: 'locked' };
const ready = value => {
  assert.equal(value.status, 'ready');
  assert.deepEqual(Object.keys(value).sort(), ['expiresAtMs', 'mode', 'shareLastActivity', 'status', 'token']);
  assert.equal(value.mode, 'invisible');
  assert.equal(value.shareLastActivity, false);
  return value.token;
};

test('only an explicitly reviewed roster device exposes pending parameters and exactly one confirmation', async () => {
  const f = await fixture();
  assert.equal(await f.invoke('available', f.profileId), true);
  assert.equal(await f.invoke('available', '0'.repeat(64)), false);
  assert.deepEqual(f.calls, []);
  assert.deepEqual(await f.invoke('review', f.profileId, f.owner.deviceId, f.rosterHead), unavailable);
  assert.deepEqual(await f.invoke('review', f.profileId, '0'.repeat(64), f.rosterHead), unavailable);
  assert.deepEqual(await f.invoke('review', f.profileId, f.requester.deviceId, '0'.repeat(64)), unavailable);
  assert.deepEqual(await f.invoke('review', f.profileId, f.requester.deviceId, f.rosterHead, true), unavailable);
  const selected = ready(await f.invoke('review', f.profileId, f.requester.deviceId, f.rosterHead));
  assert.deepEqual(await f.invoke('confirm', selected), { status: 'confirmed' });
  assert.deepEqual(await f.invoke('confirm', selected), unavailable);
  assert.deepEqual(f.calls, [['read', f.profileId, f.requester.deviceId, f.rosterHead], ['read', f.profileId, f.requester.deviceId, f.rosterHead],
    ['confirm', f.profileId, f.requester.deviceId, f.rosterHead, '4'.repeat(32)]]);
  f.author(false);
  assert.equal(await f.invoke('available', f.profileId), false);
  assert.deepEqual(await f.invoke('review', f.profileId, f.requester.deviceId, f.rosterHead), unavailable);
});

test('changed parameters, roster revocation, expired tokens and privacy clearing cancel approval', async () => {
  for (const change of ['parameters', 'revoked', 'expiry', 'foreground', 'clear', 'author']) {
    const f = await fixture();
    const selected = ready(await f.invoke('review', f.profileId, f.requester.deviceId, f.rosterHead));
    if (change === 'parameters') f.changeRequest();
    if (change === 'revoked') assert.equal((await f.revoke()).decision, 'accepted');
    if (change === 'expiry') f.advance(25_000);
    if (change === 'foreground') f.foreground(false);
    if (change === 'clear') f.clear();
    if (change === 'author') f.author(false);
    assert.deepEqual(await f.invoke('confirm', selected), change === 'foreground' ? locked : unavailable, change);
    assert.equal(f.calls.some(([kind]) => kind === 'confirm'), false, change);
  }
});

test('closing a review invalidates in-flight approval at its protected commit fence', async () => {
  const f = await fixture();
  const selected = ready(await f.invoke('review', f.profileId, f.requester.deviceId, f.rosterHead));
  const fence = f.deferConfirm();
  const confirmation = f.invoke('confirm', selected);
  await fence.start;
  assert.deepEqual(await f.invoke('confirm', selected), unavailable);
  await f.invoke('cancel', selected);
  fence.resume();
  assert.deepEqual(await confirmation, unavailable);
  assert.equal(f.calls.some(([kind]) => kind === 'confirm'), false);
});
