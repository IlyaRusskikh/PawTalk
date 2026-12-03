import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { createHmac } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';
import { createInterface } from 'node:readline';
import net from 'node:net';
import { signatureFrame } from '../../../../shared/framing.mjs';
const require = createRequire(import.meta.url);
const { SelfHost, publicIPv4, checkPorts, childReady } = require('../electron/selfhost.cjs');
const { prepareRoomRelayAuthority } = require('../electron/selfhost-relay-authority.cjs');

test('selfhost rejects malformed settings and port ranges before starting processes', async () => {
 const host = new SelfHost('unused');
 for (const input of [null, {name:42,port:18443}, {name:'',port:18443}, {name:'x'.repeat(81),port:18443},
  { port: 443 }, { port: 65533 }, { port: 18443.5 }, { port: 18443, protocol: 3 }, { port: 18443, protocol: 4 },
  { port: 18443, protocol: 2, temporaryRelay: true }, { port: 18443, temporaryRelay: 'true' }]) {
  await assert.rejects(host.start(input));
 }
 assert.equal(host.status().running, false);
});

test('CGNAT and local addresses are never presented as public invitations', () => {
 for (const ip of ['10.0.0.1', '127.0.0.1', '192.168.1.1', '172.16.0.1', '100.64.0.1', '100.127.255.254', '169.254.1.1', '224.0.0.1', '::1', '']) assert.equal(publicIPv4(ip), false, ip);
 assert.equal(publicIPv4('8.8.8.8'), true);
});

test('occupied room ports are rejected without launching or mapping anything', async () => {
 const server = net.createServer();
 await new Promise(resolve => server.listen(0, '0.0.0.0', resolve));
 try { await assert.rejects(checkPorts(server.address().port), /заняты/); }
 finally { await new Promise(resolve => server.close(resolve)); }
});

const now = 15_000;
const firstDigest = 'a'.repeat(64);
const createRelayAuthority = () => prepareRoomRelayAuthority('unused', { clock: () => now,
  plan: async (_executable, _binding, operation) => ({ revision: 1, operation, digest: firstDigest }) });

function signedRelayHostRequest(config, kind, value) {
  const domain = `pawtalk-relay-host-${kind === 'observe' ? 'observation' : kind}`;
  const nonce = 'b'.repeat(64);
  const head = record => [String(record.revision), record.operation, record.digest];
  const fields = [...Object.values(config.binding), nonce, ...(kind === 'transition'
    ? [value.action, ...head(value.predecessor), ...head(value.successor)] : head(value.head)), String(now), String(now + 5000)];
  const mac = purpose => createHmac('sha256', Buffer.from(config.secret, 'hex'))
    .update(signatureFrame(`${domain}-${purpose}-v1`, ...fields)).digest('hex');
  return { frame: { kind, request: { ...config.binding, ...value, nonce, issuedAtMs: now, expiresAtMs: now + 5000, mac: mac('request') } },
    response: { mac: mac('response') } };
}

test('temporary room owner authenticates the exact memory-only Host authority lifecycle', async () => {
  const relay = await createRelayAuthority();
  const otherRoom = await createRelayAuthority();
  const config = relay.configuration();
  const initial = { revision: 1, operation: config.genesis, digest: firstDigest };
  const next = { revision: 2, operation: 'c'.repeat(64), digest: 'd'.repeat(64) };
  const storage = { relayId: config.binding.relayId, generation: config.binding.generation, storage: 'volatile' };
  const genesis = signedRelayHostRequest(config, 'genesis', { head: initial });
  const observeInitial = signedRelayHostRequest(config, 'observe', { head: initial });
  const prepare = signedRelayHostRequest(config, 'transition', { action: 'prepare', predecessor: initial, successor: next });
  const finalize = signedRelayHostRequest(config, 'transition', { action: 'finalize', predecessor: initial, successor: next });
  const observeNext = signedRelayHostRequest(config, 'observe', { head: next });

  assert.equal(relay.confirms(storage), false);
  assert.equal(await relay.respond(observeInitial.frame), null);
  assert.equal(await otherRoom.respond(genesis.frame), null);
  assert.equal(await relay.respond({ ...genesis.frame, request: { ...genesis.frame.request, mac: 'e'.repeat(64) } }), null);
  assert.deepEqual(await relay.respond(genesis.frame), genesis.response);
  assert.equal(await relay.respond(genesis.frame), null);
  assert.deepEqual(await relay.respond(observeInitial.frame), observeInitial.response);
  assert.equal(await relay.respond(finalize.frame), null);
  assert.deepEqual(await relay.respond(prepare.frame), prepare.response);
  assert.equal(await relay.respond(observeInitial.frame), null);
  assert.equal(relay.confirms(storage), false);
  assert.deepEqual(await relay.respond(finalize.frame), finalize.response);
  assert.deepEqual(await relay.respond(finalize.frame), finalize.response);
  assert.equal(await relay.respond(prepare.frame), null);
  assert.equal(await relay.respond(observeInitial.frame), null);
  assert.deepEqual(await relay.respond(observeNext.frame), observeNext.response);
  assert.equal(relay.confirms(storage), true);
  assert.equal(relay.confirms({ ...storage, storage: 'persistent' }), false);
  relay.close();
  otherRoom.close();
  assert.equal(relay.confirms(storage), false);
  assert.equal(await relay.respond(observeNext.frame), null);
});

test('temporary room authenticates a slightly early frame only after its signed window begins', async () => {
  let observed = now - 1;
  const relay = await prepareRoomRelayAuthority('unused', { clock: () => observed,
    plan: async (_executable, _binding, operation) => ({ revision: 1, operation, digest: firstDigest }) });
  try {
    const config = relay.configuration();
    const head = { revision: 1, operation: config.genesis, digest: firstDigest };
    const request = signedRelayHostRequest(config, 'genesis', { head });
    assert.equal(await relay.respond(request.frame), null);
    const pending = relay.respond(request.frame);
    observed = now;
    assert.deepEqual(await pending, request.response);
  } finally {
    relay.close();
  }
});

test('protected room private control remains bound to its child after readiness', async () => {
  const child = Object.assign(new EventEmitter(), { stdin: new PassThrough(), stdout: new PassThrough() });
  const reads = createInterface({ input: child.stdin })[Symbol.asyncIterator]();
  const send = value => child.stdout.write(JSON.stringify(value) + '\n');
  const read = async () => JSON.parse((await reads.next()).value);
  const fingerprint = 'f'.repeat(64);
  const relay = await createRelayAuthority();
  const handshake = {
    authorize(offer) {
      assert.equal(offer.protected.owner, 'owner');
      return { signed: true };
    },
    confirm(receipt) {
      assert.equal(receipt.protected.owner, 'owner');
      return { owner: 'owner' };
    },
  };
  try {
    const ready = childReady(child, { Protected: {} }, handshake, relay);
    const { TemporaryRelay: config } = await read();
    const head = { revision: 1, operation: config.genesis, digest: firstDigest };
    send({ fingerprint, protected: { owner: 'owner' } });
    assert.deepEqual(await read(), { signed: true });
    const genesis = signedRelayHostRequest(config, 'genesis', { head });
    send({ relayHost: genesis.frame });
    assert.deepEqual(await read(), genesis.response);
    send({ fingerprint, protected: { owner: 'owner' }, temporaryRelay: {
      relayId: config.binding.relayId, generation: config.binding.generation, storage: 'volatile',
    } });
    assert.deepEqual(await ready, { fingerprint, protectedBootstrap: { owner: 'owner' }, relayStorage: 'volatile' });
    const observation = signedRelayHostRequest(config, 'observe', { head });
    send({ relayHost: observation.frame });
    assert.deepEqual(await read(), observation.response);
  } finally {
    child.stdin.end();
    child.stdout.end();
  }
});

test('a protected room stays ready when its requested Relay has no verified activation', async () => {
  const child = Object.assign(new EventEmitter(), { stdin: new PassThrough(), stdout: new PassThrough() });
  const reads = createInterface({ input: child.stdin })[Symbol.asyncIterator]();
  const send = value => child.stdout.write(JSON.stringify(value) + '\n');
  const fingerprint = 'f'.repeat(64);
  const relay = await createRelayAuthority();
  try {
    const ready = childReady(child, { Protected: {} }, {
      authorize: () => ({ signed: true }), confirm: () => ({ owner: 'owner' }),
    }, relay);
    const { TemporaryRelay: config } = JSON.parse((await reads.next()).value);
    send({ fingerprint, protected: {} });
    assert.deepEqual(JSON.parse((await reads.next()).value), { signed: true });
    send({ fingerprint, protected: {}, temporaryRelay: {
      relayId: config.binding.relayId, generation: config.binding.generation, storage: 'volatile',
    } });
    assert.deepEqual(await ready, { fingerprint, protectedBootstrap: { owner: 'owner' }, relayStorage: 'unavailable' });
    assert.throws(() => relay.configuration(), /closed/);
  } finally {
    child.stdin.end();
    child.stdout.end();
  }
});
