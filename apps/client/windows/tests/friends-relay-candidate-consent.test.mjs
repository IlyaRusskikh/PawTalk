import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import test from 'node:test';
import { createFriendsRelayCandidateConsent } from '../electron/friends-relay-candidate-consent.cjs';
import { prepareRelayRouteProposal } from '../electron/dm-relay-route-proposal.cjs';
import { friendsProfileIdForRoot } from '../electron/friends-root-public.cjs';

const id = value => value.toString(16).padStart(64, '0');
const route = { relayId: id(1), generationId: id(2), origin: 'https://candidate.pawtalk.net', tlsFingerprint: id(3) };
const time = 1_700_000_000_000;
const digest = id(4);

function fixture({ durable = false } = {}) {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const root = publicKey.export({ format: 'jwk' }).x;
  const address = { senderProfileId: friendsProfileIdForRoot(root), senderDeviceId: id(7),
    recipientProfileId: id(8), recipientDeviceId: id(9), envelopeId: id(10) };
  const frame = prepareRelayRouteProposal({ address, episodeId: id(11), carrier: id(12), route, revision: 1,
    issuedAtMs: time - 100, expiresAtMs: time + 10_000, root, rendezvous: { id: id(13), expiresAtMs: time + 8_000 } });
  const proof = { ...frame.proof, signature: sign(null, frame.frame, privateKey).toString('base64url') };
  const joined = new Set(), confirmed = new Set();
  const operations = [];
  let at = time;
  const options = { beforeJoin: null, wrongMailbox: false, malformedLookup: false, loseConfirm: false,
    lostLookup: false, inactive: false, primaryUnavailable: false, durableDenied: false };
  const anchor = { proof, primary: { ...route, origin: 'https://primary.pawtalk.net', relayId: id(50) },
    primaryRevision: 1, pin: Buffer.concat([Buffer.of(5), Buffer.alloc(32, 1)]).toString('base64url'), pairRevision: 1,
    friendSinceMs: time - 200, localRosterHead: id(51), peerRosterHead: id(52), policyRevision: 'initial',
    grantId: 'fixture-durable-grant', grantRevision: 1, grantExpiresAtMs: time + 10_000 };

  function side(profileId, deviceId, peerId, peerDeviceId) {
    const records = new Map();
    let active = true;
    let binding = id(14);
    function stateKey(namespace, key) {
      assert.match(namespace, /^[a-z][a-z0-9-]{0,31}$/);
      assert.match(key, /^[A-Za-z0-9._:-]{1,400}$/);
      return `${namespace}/${key}`;
    }
    const tx = { getState: (namespace, key) => {
      const value = records.get(stateKey(namespace, key));
      return value ? Buffer.from(value) : null;
    }, putState: (namespace, key, value) => records.set(stateKey(namespace, key), Buffer.from(value)) };
    const storage = { transaction: work => work(tx) };
    const request = { profileId, deviceId, peerId, peerDeviceId, route, revision: 1, signal: new AbortController().signal,
      storage,
      expected: { proof: proof.signature, route, revision: 1 },
      requireCurrent: () => active };
    function scope(expiresAtMs) {
      const acquired = binding;
      const current = () => active && acquired === binding;
      return { proof, binding: acquired, expiresAtMs, ...(durable && { anchor, carrier: {}, verify: current }),
        async withCurrent(work) {
          return current() ? work(tx) : null;
        } };
    }
    const acquireCandidate = async () => options.primaryUnavailable ? null : scope(time + 5_000);
    async function handoff(guard, work) {
      guard.beforeSend?.();
      let output, sent = false;
      await guard.withSend(() => { sent = true; output = work(); });
      if (!sent) throw new Error('Current guard refused handoff');
      return output;
    }
    function open() {
      return createFriendsRelayCandidateConsent({ acquireCandidate, clock: () => at,
        ...(durable && { acquireDurable: input => input.binding === binding && !options.durableDenied ? scope(time + 9_000) : null }),
        authenticateMailbox: mailbox => mailbox.valid,
        async openMailbox(input) {
          assert.deepEqual(input.route, route);
          assert.equal(input.profileId, profileId);
          assert.equal(input.deviceId, deviceId);
          assert.equal([...records.keys()].filter(key => key.startsWith('friends-relay-candidate-consent/')).length, 1,
            'No credential handoff before durable explicit approval');
          await handoff(input, () => operations.push([deviceId, 'open']));
          return { valid: !options.wrongMailbox,
            async joinRouteCandidateConsent(value, guard) {
              assert.equal(guard.beforeSend, undefined, 'Mailbox only accepts one handoff policy');
              assert.deepEqual(value, { rendezvousId: proof.rendezvous.id, peerProfileId: peerId, peerDeviceId,
                expiresAtMs: proof.rendezvous.expiresAtMs });
              await options.beforeJoin?.();
              return handoff(guard, () => {
                operations.push([deviceId, 'join']);
                joined.add(deviceId);
                return joined.size === 1 ? { status: 'waiting' }
                  : { status: 'ready', digest, challengeExpiresAtMs: time + 4_000, routeExpiresAtMs: time + 9_000 };
              });
            },
            async confirmDirectConsent(value, guard) {
              assert.deepEqual(value, { digest });
              return handoff(guard, () => {
                operations.push([deviceId, 'confirm']);
                confirmed.add(deviceId);
                if (options.loseConfirm) throw new Error('Reply lost after confirmation');
                return { committed: confirmed.size === 2 };
              });
            },
            async lookupDirectConsent(value, guard) {
              assert.deepEqual(value, { digest });
              return handoff(guard, () => {
                operations.push([deviceId, 'lookup']);
                if (options.lostLookup) throw new Error('Lookup reply lost');
                return options.malformedLookup ? { active: true, expiresAtMs: time + 9_001, sendRevision: 1, receiveRevision: 1 }
                  : options.inactive || confirmed.size < 2 ? { active: false }
                    : { active: true, expiresAtMs: time + (durable ? 8_500 : 8_000), sendRevision: 1, receiveRevision: 1 };
              });
            }, close() {},
          };
        } });
    }
    return { request, open, refuse: () => { active = false; }, change: () => { binding = id(15); } };
  }
  return { options, operations, clock: value => { at = value; },
    sender: side(address.senderProfileId, address.senderDeviceId, address.recipientProfileId, address.recipientDeviceId),
    recipient: side(address.recipientProfileId, address.recipientDeviceId, address.senderProfileId, address.senderDeviceId) };
}

test('two durable local approvals and both authenticated confirmations are required across reopen', async () => {
  const { operations, options, sender, recipient } = fixture();
  assert.equal((await sender.open().read(sender.request)).status, 'ready-to-confirm');
  assert.equal((await sender.open().advance(sender.request)).status, 'unavailable');
  assert.deepEqual(operations, []);
  assert.equal((await sender.open().approve(sender.request)).status, 'awaiting-peer-confirmation');
  assert.equal((await recipient.open().advance(recipient.request)).status, 'unavailable');
  assert.deepEqual(operations.map(([, op]) => op), ['open', 'join']);
  assert.equal((await recipient.open().approve(recipient.request)).status, 'awaiting-peer-confirmation');
  options.loseConfirm = true;
  assert.equal((await sender.open().advance(sender.request)).status, 'awaiting-peer-confirmation');
  options.loseConfirm = false;
  options.malformedLookup = true;
  assert.equal((await recipient.open().advance(recipient.request)).status, 'unavailable');
  options.malformedLookup = false;
  for (const actor of [sender, recipient]) {
    const done = await actor.open().advance(actor.request);
    assert.deepEqual(done, { status: 'confirmed-standby', route, revision: 1, expiresAtMs: time + 5_000 });
    assert.deepEqual(await actor.open().read(actor.request), done);
  }
});

test('a confirmed B must look up live permission, and retired approval cannot confirm again', async () => {
  const { operations, options, sender, recipient } = fixture();
  await sender.open().approve(sender.request);
  await recipient.open().approve(recipient.request);
  assert.equal((await sender.open().advance(sender.request)).status, 'confirmed-standby');
  const confirmations = operations.filter(([, operation]) => operation === 'confirm').length;
  options.lostLookup = true;
  assert.equal((await sender.open().advance(sender.request)).status, 'unavailable');
  options.lostLookup = false;
  assert.equal((await sender.open().advance(sender.request)).status, 'confirmed-standby');
  options.inactive = true;
  assert.equal((await sender.open().advance(sender.request)).status, 'unavailable');
  const afterRetirement = operations.length;
  assert.equal((await sender.open().read(sender.request)).status, 'unavailable');
  assert.equal((await sender.open().approve(sender.request)).status, 'unavailable');
  assert.equal((await sender.open().advance(sender.request)).status, 'unavailable');
  assert.equal(operations.length, afterRetirement);
  assert.equal(operations.filter(([, operation]) => operation === 'confirm').length, confirmations);
});

test('durable B resolves an exact device pair after A and the rendezvous expire, without rejoining', async () => {
  const { operations, options, sender, recipient, clock } = fixture({ durable: true });
  await sender.open().approve(sender.request);
  await recipient.open().approve(recipient.request);
  assert.equal((await sender.open().advance(sender.request)).status, 'confirmed-standby');
  assert.equal((await recipient.open().advance(recipient.request)).status, 'confirmed-standby');
  options.primaryUnavailable = true;
  clock(time + 8_100);
  const { route: _route, revision: _revision, expected: _expected, ...exactPair } = recipient.request;
  const startsAt = operations.length;
  assert.deepEqual(await recipient.open().listAnchors(exactPair), [{ peerId: exactPair.peerId, peerDeviceId: exactPair.peerDeviceId,
    route, digest, expiresAtMs: time + 8_500 }]);
  assert.equal(await recipient.open().withActiveScope(exactPair, lease => lease.routeBinding.digest), digest);
  assert.equal(operations.length, startsAt, 'Local route targeting and staging must not open B');
  const result = await recipient.open().withActiveMailbox(exactPair, lease => ({ route: lease.route, digest: lease.routeBinding.digest }));
  assert.deepEqual(result, { route, digest });
  assert.deepEqual(operations.slice(startsAt).map(([, op]) => op), ['open', 'lookup']);
  options.durableDenied = true;
  assert.equal((await recipient.open().withActiveMailbox(exactPair, () => assert.fail('denied lease'))).status, 'unavailable');
  assert.equal(operations.length, startsAt + 2);
});

test('rebound authority cannot reuse approval, and revocation during wire yield prevents join', async () => {
  const { operations, options, sender } = fixture();
  options.beforeJoin = sender.change;
  assert.equal((await sender.open().approve(sender.request)).status, 'unavailable');
  assert.deepEqual(operations.map(([, op]) => op), ['open']);
  assert.equal((await sender.open().advance(sender.request)).status, 'unavailable');
  options.beforeJoin = sender.refuse;
  assert.equal((await sender.open().approve(sender.request)).status, 'unavailable');
  assert.deepEqual(operations.map(([, op]) => op), ['open', 'open']);
  assert.equal((await sender.open().read(sender.request)).status, 'unavailable');
});

test('route substitution, expired or regressed clocks and unrecognized B session stay closed', async () => {
  const { operations, options, clock, sender } = fixture();
  const controller = sender.open();
  assert.equal((await controller.approve({ ...sender.request, route: { ...route, generationId: id(16) } })).status, 'unavailable');
  assert.equal((await controller.approve({ ...sender.request, expected: undefined })).status, 'unavailable');
  assert.equal((await controller.approve({ ...sender.request, peerDeviceId: id(16) })).status, 'unavailable');
  assert.deepEqual(operations, []);
  options.wrongMailbox = true;
  assert.equal((await controller.approve(sender.request)).status, 'unavailable');
  assert.deepEqual(operations.map(([, op]) => op), ['open']);
  options.wrongMailbox = false;
  clock(time + 5_001);
  assert.equal((await controller.advance(sender.request)).status, 'unavailable');
  clock(time + 100);
  assert.equal((await controller.advance(sender.request)).status, 'unavailable');
  assert.deepEqual(operations.map(([, op]) => op), ['open']);
});
