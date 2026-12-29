// Isolated protocol qualification. This deliberately has no production import or network listener.
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import test from 'node:test';

const id = () => randomBytes(32).toString('hex');
const ciphertext = () => randomBytes(512);

// The Relay sees the complete episode, including issuance, all requests, responses,
// queue state and receipts. The semantic label exists only in the test's private input.
function episode(secondKind, { allowRevision }) {
  const allowed = allowRevision ? new Set(['revision', 'withdraw']) : new Set(['withdraw']);
  if (!allowed.has(secondKind)) throw new Error('No legitimate second sender event');
  const credential = id();
  const device = id();
  const packets = [ciphertext(), ciphertext()];
  const transcript = [
    { op: 'issue', sender: 'A/1', recipient: `B/${device}`, scope: 'pending-episode', credential },
    ...packets.flatMap((packet, index) => [
      { op: 'submit', sender: 'A/1', recipient: `B/${device}`, credential,
        event: id(), bytes: packet.length, wire: 'PreKey', expiry: 1000, queue: index },
      { op: 'publish-ack', outcome: 'stored', queue: index + 1 },
    ]),
    { op: 'list', recipient: `B/${device}`, count: 2 },
    { op: 'fetch', recipient: `B/${device}`, sequence: [1, 2], bytes: [512, 512] },
    { op: 'transport-ack', recipient: `B/${device}`, sequence: [1, 2] },
  ];
  return { transcript, allowed };
}

function observableShape(transcript) {
  const opaque = new Map();
  return transcript.map(row => Object.fromEntries(Object.entries(row).map(([key, value]) => {
    if (key === 'credential' || key === 'event' || key === 'recipient') {
      if (!opaque.has(value)) opaque.set(value, `opaque-${opaque.size}`);
      return [key, opaque.get(value)];
    }
    return [key, value];
  })));
}

test('current public episode determines withdrawal from the second sender event', () => {
  const current = episode('withdraw', { allowRevision: false });
  assert.deepEqual([...current.allowed], ['withdraw']);
  assert.throws(() => episode('revision', { allowRevision: false }));
  assert.equal(current.transcript[3].op, 'submit');
});

test('a genuine optional revision could share the full observable skeleton, if specified and implemented', () => {
  const revision = episode('revision', { allowRevision: true });
  const withdrawal = episode('withdraw', { allowRevision: true });
  assert.deepEqual(observableShape(revision.transcript), observableShape(withdrawal.transcript));
  assert.deepEqual([...revision.allowed], [...withdrawal.allowed]);
  // This is a necessary structural test, not a ciphertext or live Relay proof.
});

test('current acceptance continuation has no equal withdrawal response', () => {
  const revision = episode('revision', { allowRevision: true }).transcript;
  const withdrawal = episode('withdraw', { allowRevision: true }).transcript;
  // The current Client uses a visible submitFriendResolution operation for
  // acceptance. After this sole device applies the second event, acceptance
  // remains possible following shortening but withdrawal has no paired
  // same-shaped no-accept response. This demonstrates a missing equality
  // contract, not classification of every racing transcript.
  revision.push({ op: 'submitFriendResolution', sender: 'B/1', outcome: 'opaque', queue: 3 });
  assert.notDeepEqual(observableShape(revision), observableShape(withdrawal));
  // Equal transport ACKs do not repair a differing later application trace.
  assert.equal(revision.at(-2).op, withdrawal.at(-1).op);
});

class EpisodeModel {
  constructor(devices) {
    this.devices = new Map(devices.map(device => [device, { queue: [], seen: new Map(), terminal: null }]));
    this.blocked = false;
    this.grants = true;
    this.expiry = 1000;
  }
  submit({ device, event, bytes, now = 1, sender = 'A', recipient = 'B' }) {
    if (sender !== 'A' || recipient !== 'B' || !this.devices.has(device) || this.blocked || !this.grants ||
        now >= this.expiry || bytes.length !== 512) return 'denied';
    const target = this.devices.get(device);
    const old = target.seen.get(event);
    if (old) return old.equals(bytes) ? 'duplicate' : 'conflict';
    target.seen.set(event, Buffer.from(bytes));
    target.queue.push({ event, bytes: Buffer.from(bytes) });
    return 'stored';
  }
  fetch(device) { return this.devices.get(device).queue.map(item => item.event); }
  // Only the recipient can inspect the decrypted semantic kind. A malicious
  // sender can store opaque bytes; storage must never confer application access.
  applyAfterDecrypt(kind) { return ['request', 'revision', 'withdraw'].includes(kind) ? 'eligible' : 'denied'; }
  transportAck(device, event) {
    const target = this.devices.get(device);
    target.queue = target.queue.filter(item => item.event !== event);
  }
  terminal(device, decision) {
    const target = this.devices.get(device);
    target.terminal = decision === 'accepted' ? 'accepted' : target.terminal === 'accepted' ? 'accepted' : 'no-accept';
  }
  outcome() {
    const states = [...this.devices.values()].map(device => device.terminal);
    return states.includes('accepted') ? 'accepted' : states.every(state => state === 'no-accept') ? 'withdrawn' : 'unknown';
  }
}

test('model denies ordinary DM and wrong authority; exact retry cannot replace ciphertext', () => {
  const model = new EpisodeModel(['B/1', 'B/2']);
  const bytes = ciphertext();
  for (const kind of ['text', 'attachment', 'typing', 'presence']) {
    assert.equal(model.applyAfterDecrypt(kind), 'denied');
  }
  assert.equal(model.submit({ device: 'B/3', event: id(), bytes }), 'denied');
  const event = id();
  assert.equal(model.submit({ device: 'B/1', event, bytes }), 'stored');
  assert.equal(model.submit({ device: 'B/1', event, bytes }), 'duplicate');
  assert.equal(model.submit({ device: 'B/1', event, bytes: ciphertext() }), 'conflict');
  model.blocked = true;
  assert.equal(model.submit({ device: 'B/2', event: id(), bytes }), 'denied');
  model.blocked = false;
  model.grants = false;
  assert.equal(model.submit({ device: 'B/2', event: id(), bytes }), 'denied');
  model.grants = true;
  assert.equal(model.submit({ device: 'B/2', event: id(), bytes, now: 1000 }), 'denied');
});

test('model retains offline device queue; transport ACK and one sibling do not prove closure', () => {
  const model = new EpisodeModel(['B/1', 'B/2']);
  const events = ['B/1', 'B/2'].map(device => {
    const event = id();
    assert.equal(model.submit({ device, event, bytes: ciphertext() }), 'stored');
    return event;
  });
  model.transportAck('B/1', events[0]);
  assert.deepEqual(model.fetch('B/2'), [events[1]]);
  assert.equal(model.outcome(), 'unknown');
  model.terminal('B/1', 'no-accept');
  assert.equal(model.outcome(), 'unknown');
  model.terminal('B/2', 'accepted');
  assert.equal(model.outcome(), 'accepted');
  model.terminal('B/2', 'no-accept');
  assert.equal(model.outcome(), 'accepted');
  const other = new EpisodeModel(['B/1', 'B/2']);
  other.terminal('B/1', 'no-accept');
  other.terminal('B/2', 'no-accept');
  assert.equal(other.outcome(), 'withdrawn');
});
