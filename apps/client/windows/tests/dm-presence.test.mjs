import assert from 'node:assert/strict';
import test from 'node:test';
import { decodeDMPresenceEnvelope, dmPresencePayloadCeiling, encodeDMPresenceEnvelope,
  projectDMLocalPresence } from './fixtures/presence-prototype/dm-presence-envelope.cjs';
import { createDMPresenceState } from './fixtures/presence-prototype/dm-presence-state.cjs';

const id = digit => digit.repeat(64);
const profileId = id('1');
const deviceId = id('2');
const peerId = id('3');
const phone = id('4');
const laptop = id('5');
const wrong = id('6');
const unavailable = { status: 'unavailable' };
const body = { sequence: 1, observedAtMs: 100, expiresAtMs: 170, status: 'available' };
const bindingFor = digit => ({ originAuthorization: id(digit), recipientAuthorization: id('a') });
const leaseFor = digit => ({ ...bindingFor(digit), validThroughMs: 220 });
const target = (peerDeviceId, envelopeId = id('7')) => ({
  senderProfileId: peerId, senderDeviceId: peerDeviceId, recipientProfileId: profileId, recipientDeviceId: deviceId, envelopeId,
});

test('presence payload has a single exact encoding and excludes invisible and private profile metadata', () => {
  const address = target(phone);
  const binding = bindingFor('b');
  const bytes = encodeDMPresenceEnvelope(address, { ...body, lastActivityAtMs: 92 }, binding);
  assert(bytes.length <= dmPresencePayloadCeiling);
  assert.deepEqual(decodeDMPresenceEnvelope(address, bytes, binding), { ...body, lastActivityAtMs: 92 });
  assert.throws(() => decodeDMPresenceEnvelope(target(laptop), bytes, binding), { code: 'DM_PRESENCE_ENVELOPE_INVALID' });
  assert.throws(() => decodeDMPresenceEnvelope(address, bytes, bindingFor('c')), { code: 'DM_PRESENCE_ENVELOPE_INVALID' });
  for (const input of [{ ...body, status: 'invisible' }, { ...body, status: 'unavailable' },
    { ...body, lastActivityAtMs: 101 }, { ...body, expiresAtMs: 100 }, { ...body, sequence: 0 },
    { ...body, communityId: id('c') }, { ...body, shareLastActivity: false }, { ...body, lastActivityAtMs: undefined }]) {
    assert.throws(() => encodeDMPresenceEnvelope(address, input, binding), { code: 'DM_PRESENCE_ENVELOPE_INVALID' });
  }
  for (const alternate of [Buffer.concat([bytes, Buffer.of(0x20)]),
    Buffer.from(JSON.stringify({ ...JSON.parse(bytes), invisible: true })),
    Buffer.alloc(dmPresencePayloadCeiling + 1, 0x20)]) {
    assert.throws(() => decodeDMPresenceEnvelope(address, alternate, binding), { code: 'DM_PRESENCE_ENVELOPE_INVALID' });
  }
});

test('invisible and unavailable have identical no-signal output without a status or activity marker', () => {
  const { sequence, observedAtMs, expiresAtMs } = body;
  const fields = { sequence, observedAtMs, expiresAtMs, shareLastActivity: true };
  const activity = { status: 'available', lastActivityAtMs: 92, lastActivityVerified: true };
  assert.equal(projectDMLocalPresence({ ...fields, mode: 'invisible', activity }), null);
  assert.equal(projectDMLocalPresence({ ...fields, mode: 'available', activity: null }), null);
  assert.deepEqual(projectDMLocalPresence({ ...fields, mode: 'away', activity }), { ...body, status: 'away', lastActivityAtMs: 92 });
  assert.deepEqual(projectDMLocalPresence({ ...fields, mode: 'dnd', activity, shareLastActivity: false }), { ...body, status: 'dnd' });
  assert.deepEqual(projectDMLocalPresence({ ...fields, mode: 'available', activity: { ...activity, lastActivityVerified: false } }), body);
  assert.deepEqual(projectDMLocalPresence({ ...fields, mode: 'dnd', activity: { status: 'offline' } }), { ...body, status: 'offline' });
});

function fixture() {
  let records = new Map();
  let now = 105;
  let clockReads = [];
  let current = true;
  let authority = { friendshipEpoch: 70,
    devices: [{ peerDeviceId: phone, lease: leaseFor('b') }, { peerDeviceId: laptop, lease: leaseFor('c') }] };
  const requireCurrent = () => current;
  let revokeBeforeCommit = false;
  const storage = { async transaction(work, beforeCommit) {
    const next = new Map(records);
    const result = await work({
      getState(namespace, key) {
        const value = next.get(namespace + '.' + key);
        return value ? Buffer.from(value) : null;
      },
      putState(namespace, key, bytes) { next.set(namespace + '.' + key, Buffer.from(bytes)); },
    });
    if (revokeBeforeCommit) current = false;
    beforeCommit?.();
    records = next;
    return result;
  } };
  const open = () => createDMPresenceState({ profileId, deviceId, storage, authorize: () => authority,
    maxAgeMs: 75, maxFutureSkewMs: 5, maxActivityAgeMs: 35, clock: () => clockReads.shift() ?? now });
  let state = open();
  return {
    get authority() { return authority; },
    setAuthority: value => { authority = value; },
    setNow: value => { now = value; },
    setClockReads: values => { clockReads = [...values]; },
    setCurrent: value => { current = value; },
    revokeBeforeCommit: value => { revokeBeforeCommit = value; },
    reopen: () => { state = open(); },
    size: () => records.size,
    project: () => state.project({ peerId, requireCurrent }),
    stage(device, packet, { expiresAtMs = packet.expiresAtMs, envelopeId, binding = bindingFor(device === phone ? 'b' : 'c') } = {}) {
      const address = target(device, envelopeId);
      const plaintext = encodeDMPresenceEnvelope(address, packet, binding);
      return storage.transaction(tx => state.stageFromTransaction(tx, { address, plaintext, expiresAtMs, requireCurrent }),
        () => { if (!requireCurrent()) throw new Error('test owner retired'); });
    },
  };
}

test('latest trusted device signals aggregate DND, online and away, while partial or expired offline evidence is unavailable', async () => {
  const f = fixture();
  assert.deepEqual(await f.project(), unavailable);
  assert.deepEqual(await f.stage(wrong, body), unavailable);
  assert.equal(f.size(), 0);
  assert.deepEqual(await f.stage(phone, { ...body, status: 'offline' }), { status: 'applied' });
  assert.deepEqual(await f.project(), unavailable);
  assert.deepEqual(await f.stage(laptop, { ...body, status: 'offline', lastActivityAtMs: 93 }), { status: 'applied' });
  assert.deepEqual(await f.project(), { status: 'offline', lastActivityAtMs: 93 });
  await f.stage(phone, { ...body, sequence: 2, status: 'away', lastActivityAtMs: 96 });
  assert.deepEqual(await f.project(), { status: 'away', lastActivityAtMs: 96 });
  await f.stage(laptop, { ...body, sequence: 2, status: 'available', lastActivityAtMs: 98 });
  assert.deepEqual(await f.project(), { status: 'available', lastActivityAtMs: 98 });
  await f.stage(phone, { ...body, sequence: 3, status: 'dnd' });
  assert.deepEqual(await f.project(), { status: 'dnd', lastActivityAtMs: 98 });
  f.setNow(145);
  assert.deepEqual(await f.project(), { status: 'dnd' });
  f.setNow(110);
  assert.deepEqual(await f.project(), unavailable, 'the clock cannot revive activity that has expired');
  f.setNow(170);
  assert.deepEqual(await f.project(), unavailable);
  f.reopen();
  f.setNow(150);
  assert.deepEqual(await f.project(), unavailable, 'an observed expiry survives wall-clock rollback and reopening');
  f.setAuthority({ ...f.authority, devices: [] });
  assert.deepEqual(await f.project(), unavailable);
});

test('revoked leases and friendship rollback cannot recover stale, conflicting, or replaced presence', async () => {
  const f = fixture();
  const known = { ...body, sequence: 2, status: 'dnd' };
  assert.deepEqual(await f.stage(phone, known), { status: 'applied' });
  assert.deepEqual(await f.stage(phone, known), { status: 'duplicate' });
  assert.deepEqual(await f.stage(phone, body), { status: 'stale' });
  await assert.rejects(f.stage(phone, { ...known, status: 'away' }), { code: 'DM_PRESENCE_STATE_INVALID' });
  assert.deepEqual(await f.stage(phone, { ...known, sequence: 3, observedAtMs: 99 }), { status: 'stale' });
  assert.deepEqual(await f.project(), { status: 'dnd' });
  const old = f.authority;
  f.setAuthority({ ...old, devices: [{ peerDeviceId: phone, lease: null }, old.devices[1]] });
  assert.deepEqual(await f.project(), unavailable);
  assert.deepEqual(await f.stage(phone, known), unavailable);
  f.setAuthority({ ...old, devices: [{ peerDeviceId: phone, lease: leaseFor('d') }, old.devices[1]] });
  assert.deepEqual(await f.project(), unavailable);
  await assert.rejects(f.stage(phone, known, { binding: bindingFor('d') }), { code: 'DM_PRESENCE_STATE_INVALID' });
  await f.stage(phone, { ...body, sequence: 3, status: 'away' }, { binding: bindingFor('d') });
  assert.deepEqual(await f.project(), { status: 'away' });
  f.setAuthority({ ...f.authority, friendshipEpoch: 90 });
  assert.deepEqual(await f.project(), unavailable);
  assert.deepEqual(await f.stage(phone, body, { binding: bindingFor('d') }), unavailable, 'new friendship needs a new exact consent');
  f.setAuthority(old);
  assert.deepEqual(await f.project(), unavailable);
  assert.deepEqual(await f.stage(phone, known), unavailable);
});

test('freshness binds authenticated expiry and trusted policy and cancellation leaves no committed observation', async () => {
  const f = fixture();
  await assert.rejects(f.stage(phone, body, { expiresAtMs: 169 }), { code: 'DM_PRESENCE_STATE_INVALID' });
  await assert.rejects(f.stage(phone, { ...body, observedAtMs: 111 }), { code: 'DM_PRESENCE_STATE_INVALID' });
  await assert.rejects(f.stage(phone, { ...body, expiresAtMs: 177 }), { code: 'DM_PRESENCE_STATE_INVALID' });
  f.revokeBeforeCommit(true);
  await assert.rejects(f.stage(phone, body), /test owner retired/);
  assert.equal(f.size(), 0);
  f.revokeBeforeCommit(false);
  f.setCurrent(true);
  assert.deepEqual(await f.project(), unavailable);
  assert.deepEqual(await f.stage(phone, { ...body, observedAtMs: 110 }), { status: 'applied' });
  assert.deepEqual(await f.project(), { status: 'available' });
  f.setCurrent(false);
  assert.deepEqual(await f.project(), unavailable);
});

test('expiry crossed during projection cannot revive presence or last activity on clock rollback', async () => {
  for (const [before, after, expected] of [[169, 170, unavailable], [127, 128, { status: 'available' }]]) {
    const f = fixture();
    await f.stage(phone, { ...body, lastActivityAtMs: 92 });
    f.setNow(after);
    f.setClockReads([before, before, after]);
    assert.deepEqual(await f.project(), expected);
    f.reopen();
    f.setNow(before);
    assert.deepEqual(await f.project(), unavailable, 'observed expiry must survive rollback and reopen');
  }
});
