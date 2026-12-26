import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import test from 'node:test';
import adapter from '../electron/friends-preaccept-mailbox-prototype.cjs';

const { createPreacceptEpisode, wireBytes, maxEventsPerDevice } = adapter;
const id = () => randomBytes(32).toString('hex');

function fixture() {
  const sender = { profileId: id(), deviceId: id() };
  const profileId = id();
  const recipients = [{ profileId, deviceId: id() }, { profileId, deviceId: id() }];
  let blocked = false;
  let current = true;
  let nowMs = 100;
  let sealCalls = 0;
  const authority = async () => ({ blocked, current, scope: 'pending-friend-episode', expiresAtMs: 1000,
    devices: recipients.map(item => item.profileId + item.deviceId) });
  const seal = async () => { sealCalls++; return { wireType: 'PreKey', ciphertext: randomBytes(wireBytes) }; };
  const episode = createPreacceptEpisode({ sender, recipients, requestId: id(), originalExpiresAtMs: 1000,
    authority, seal, now: () => nowMs });
  return { episode, recipients, setBlocked: value => { blocked = value; }, setCurrent: value => { current = value; },
    setTime: value => { nowMs = value; }, getSealCalls: () => sealCalls };
}

function visible(packets) {
  return packets.map(packet => ({ fields: Object.keys(packet).sort(), recipientId: packet.recipientId,
    recipientDeviceId: packet.recipientDeviceId, expiry: packet.expiresAtMs, size: packet.ciphertext.length }));
}

test('real shortening and withdrawal use the same visible per-device envelope and original TTL', async () => {
  const { episode, recipients } = fixture();
  const shortened = await episode.prepare({ kind: 'shorten', payload: Buffer.from('new deadline 700'), logicalId: id() });
  const withdrawn = await episode.prepare({ kind: 'withdraw', payload: Buffer.from('cancel'), logicalId: id() });
  assert.equal(shortened.length, 2);
  assert.deepEqual(visible(shortened), visible(withdrawn));
  assert.deepEqual(shortened.map(packet => packet.recipientDeviceId), recipients.map(item => item.deviceId));
  assert.equal(shortened[0].expiresAtMs, 1000);
  assert.equal(Object.keys(shortened[0]).includes('kind'), false);
});

test('exact retry retains bytes and IDs even at quota; block, loss of grant and expiry stop both kinds', async () => {
  const f = fixture();
  const logicalId = id();
  const payload = Buffer.from('shorten to 700');
  const first = await f.episode.prepare({ kind: 'shorten', payload, logicalId });
  for (let n = 1; n < maxEventsPerDevice; n++) {
    assert.ok(await f.episode.prepare({ kind: 'withdraw', payload: Buffer.from(`withdraw ${n}`), logicalId: id() }));
  }
  assert.strictEqual(await f.episode.prepare({ kind: 'shorten', payload, logicalId }), first);
  assert.equal(await f.episode.prepare({ kind: 'withdraw', payload: Buffer.from('one more'), logicalId: id() }), null);
  assert.equal(await f.episode.prepare({ kind: 'shorten', payload: Buffer.from('one more'), logicalId: id() }), null);
  assert.equal(await f.episode.prepare({ kind: 'shorten', payload: Buffer.from('changed'), logicalId }), null);
  f.setBlocked(true);
  assert.equal(await f.episode.prepare({ kind: 'shorten', payload, logicalId }), null);
  f.setBlocked(false);
  f.setCurrent(false);
  assert.equal(await f.episode.prepare({ kind: 'shorten', payload, logicalId }), null);
  f.setCurrent(true);
  f.setTime(1000);
  assert.equal(await f.episode.prepare({ kind: 'shorten', payload, logicalId }), null);
  assert.equal(await f.episode.prepare({ kind: 'withdraw', payload, logicalId: id() }), null);
});

test('ordinary DM kinds, wrong wire class and partial fanout cannot publish', async () => {
  const f = fixture();
  for (const kind of ['text', 'attachment', 'typing', 'presence']) {
    assert.equal(await f.episode.prepare({ kind, payload: Buffer.from('x'), logicalId: id() }), null);
  }
  assert.equal(f.getSealCalls(), 0);
  const recipients = [{ profileId: id(), deviceId: id() }, { profileId: id(), deviceId: id() }];
  let calls = 0;
  const episode = createPreacceptEpisode({ sender: { profileId: id(), deviceId: id() }, recipients,
    requestId: id(), originalExpiresAtMs: 1000, now: () => 100,
    authority: async () => ({ blocked: false, current: true, scope: 'pending-friend-episode', expiresAtMs: 1000,
      devices: recipients.map(item => item.profileId + item.deviceId) }),
    seal: async () => (++calls === 2 ? { wireType: 'Whisper', ciphertext: randomBytes(wireBytes) } :
      { wireType: 'PreKey', ciphertext: randomBytes(wireBytes) }) });
  assert.equal(await episode.prepare({ kind: 'withdraw', payload: Buffer.from('x'), logicalId: id() }), null);
});

test('full synthetic recipient continuation is identical only with common polling and opaque application receipts', async () => {
  const trace = async kind => {
    const f = fixture();
    const packets = await f.episode.prepare({ kind, payload: Buffer.from(kind), logicalId: id() });
    return [
      { op: 'credential', scope: 'pending-friend-episode', devices: packets.length },
      ...visible(packets).map(packet => ({ op: 'submit', ...packet, reply: 'stored' })),
      ...packets.map(packet => ({ op: 'poll', device: packet.recipientDeviceId, count: 1 })),
      ...packets.map(packet => ({ op: 'fetch', device: packet.recipientDeviceId, size: packet.ciphertext.length })),
      ...packets.map(packet => ({ op: 'transport-ack', device: packet.recipientDeviceId })),
      ...packets.map(packet => ({ op: 'opaque-application-receipt', device: packet.recipientDeviceId, size: wireBytes })),
    ].map(row => Object.fromEntries(Object.entries(row).map(([field, value]) =>
      field === 'device' || field === 'recipientDeviceId' || field === 'recipientId' ? [field, 'opaque-address'] : [field, value])));
  };
  assert.deepEqual(await trace('shorten'), await trace('withdraw'));
  // Neither polling nor the receipt schedule above exists in production.
});
