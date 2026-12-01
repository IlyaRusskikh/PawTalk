import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import test from 'node:test';
import { applyFriendshipEvent } from '../../../../shared/dm-friendship.mjs';
import { acceptedFriendsEpisode } from '../electron/friends-accepted-episode.cjs';
import { DMTransactionalState } from '../electron/dm-transactional-state.cjs';
import { FriendsPairStore } from '../electron/friends-pair-store.cjs';
import { FriendsRelayAdmissions } from '../electron/friends-relay-admissions.cjs';
import { FriendsRelaySelections } from '../electron/friends-relay-selections.cjs';
import { createFriendsRelayCandidates } from '../electron/friends-relay-candidates.cjs';
import { friendsRelayCapabilityFeatures } from '../electron/friends-relay-capabilities.cjs';
import { captureFriendsRelayPolicy, changeFriendsRelayDenylist, setFriendsRelayAutoAddFromTransaction }
  from '../electron/friends-relay-policy.cjs';
import { acceptedConsentBinding, noteFriendsDirectRouteFromTransaction, trackFriendsConsentFromTransaction }
  from '../electron/friends-consent-revocations.cjs';
import { createNativeFriendsRouteProposal } from '../electron/friends-native-route-proposal.cjs';
import { nativeInteractiveScope } from '../electron/friends-native-interactive-scope.cjs';
import { friendsProfileIdForRoot } from '../electron/friends-root-public.cjs';
import { decodeRelayRouteProposal, encodeRelayRouteProposal, prepareRelayRouteProposal, readSignedRelayRouteProposal }
  from '../electron/dm-relay-route-proposal.cjs';
import { createFriendsRelayProposalReceiver, readCurrentFriendsRelayProposal, readCurrentFriendsRelayProposalFromTransaction, readRelayRouteProposalReceipt }
  from '../electron/friends-relay-route-proposals.cjs';

const id = value => value.toString(16).padStart(64, '0');
const now = 1_700_000_000_000;
const candidate = { relayId: id(1), generationId: id(2), origin: 'https://candidate.pawtalk.net', tlsFingerprint: id(3) };
const carrierRoute = { ...candidate, relayId: id(4), origin: 'https://carrier.pawtalk.net' };
const carrier = id(5);
const digest = value => createHash('sha256').update(value).digest('hex');

function root() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const key = publicKey.export({ format: 'jwk' }).x;
  return { privateKey, key, profileId: friendsProfileIdForRoot(key) };
}

function openStorage(profileId, records) {
  let writing;
  return new DMTransactionalState({
    begin() { writing = new Map(records); },
    commit() {
      records.clear();
      for (const [key, value] of writing) records.set(key, value);
    },
    rollback() { writing = undefined; },
    get(key) { return writing.has(key) ? Buffer.from(writing.get(key)) : null; },
    put(key, value, insertOnly) {
      if (insertOnly && writing.has(key)) throw new Error('test duplicate');
      writing.set(key, Buffer.from(value));
    },
    remove(key) { writing.delete(key); },
    close() {},
  }, profileId);
}

async function fixture(t) {
  const sender = root(), recipient = root();
  const address = { envelopeId: id(6), senderProfileId: sender.profileId, senderDeviceId: id(7),
    recipientProfileId: recipient.profileId, recipientDeviceId: id(8) };
  const request = { requestId: id(9), requestDigest: id(10), senderProfileId: sender.profileId,
    recipientProfileId: recipient.profileId, issuedAtMs: now - 100, expiresAtMs: now + 30_000, status: 'accepted' };
  const pair = { localProfileId: recipient.profileId, peerProfileId: sender.profileId, blocked: false, closedThroughMs: 0,
    revision: 1, changedAtMs: now - 50, friendSinceMs: now - 50, requests: [request] };
  const episodeId = acceptedFriendsEpisode(pair, recipient.profileId, sender.profileId);
  assert.match(episodeId, /^[0-9a-f]{64}$/);
  const persisted = new Map();
  let storage = openStorage(recipient.profileId, persisted);
  t.after(() => storage.close());
  const snapshot = { peerRoot: sender.key, peerTrust: 'tofu', pair };
  const pairStore = () => new FriendsPairStore({ storage, localProfileId: recipient.profileId });
  assert.equal(await storage.transaction(tx =>
    pairStore().compareAndSetPairFromTransaction(tx, recipient.profileId, sender.profileId, null, snapshot)), true);
  let clock = now;
  let allowed = true;
  const requireCurrent = () => allowed;
  const offer = (extra = {}) => ({ address, episodeId, carrier, route: candidate,
    revision: 1, issuedAtMs: now, expiresAtMs: now + 6000, root: sender.key, ...extra });
  function signed(extra) {
    const prepared = prepareRelayRouteProposal(offer(extra));
    return { ...prepared.proof, signature: sign(null, prepared.frame, sender.privateKey).toString('base64url') };
  }
  const receiverFor = (target, options) => createFriendsRelayProposalReceiver({ storage, address: target, carrier, carrierRoute, requireCurrent,
    verifyPair: () => true, clock: () => clock, ...options });
  function stage(proof, target = proof.address, options) {
    const body = encodeRelayRouteProposal(proof);
    return storage.transaction(tx => receiverFor(target, options).stage(tx, target, body, digest(body), now + 2000));
  }
  const read = () => readCurrentFriendsRelayProposal({ storage, profileId: recipient.profileId, deviceId: address.recipientDeviceId,
    peerId: sender.profileId, peerDeviceId: address.senderDeviceId, requireCurrent, clock: () => clock });
  return { offer, signed, stage, read, address, receiverFor, recipient, episodeId, storage: () => storage, clock: () => clock,
    transaction: (...args) => storage.transaction(...args), limit: time => { clock = time; }, authorize: value => { allowed = value; },
    async reopen() { await storage.close(); storage = openStorage(recipient.profileId, persisted); },
    async block() {
      const { decision, nextState } = applyFriendshipEvent({ localProfileId: recipient.profileId, peerProfileId: sender.profileId,
        previous: pair, event: { kind: 'block', actorProfileId: recipient.profileId, expectedRevision: pair.revision },
        nowMs: now, maximumRequests: 8 });
      assert.equal(decision, 'blocked');
      assert.equal(await storage.transaction(tx => pairStore().compareAndSetPairFromTransaction(tx, recipient.profileId, sender.profileId,
        snapshot, { ...snapshot, pair: nextState })), true);
    },
  };
}

async function candidateFixture(t) {
  const f = await fixture(t);
  const { senderProfileId: peerId, senderDeviceId: peerDeviceId, recipientProfileId: profileId,
    recipientDeviceId: deviceId } = f.address;
  const selection = { localDeviceId: deviceId, peerProfileId: peerId };
  const requireCurrent = () => true;
  const signal = new AbortController().signal;
  const input = () => ({ storage: f.storage(), profileId, deviceId, peerId, peerDeviceId, requireCurrent, signal });
  const choices = () => new FriendsRelaySelections({ storage: f.storage(), localProfileId: profileId, clock: f.clock });
  const expiry = now + 8000;
  const job = { peerProfileId: peerId, localDeviceId: deviceId, peerDeviceId, requestId: id(9), requestDigest: id(10),
    acceptanceDigest: id(76), returnBinding: id(77), pairRevision: 1, friendSinceMs: now - 50, expiresAtMs: expiry,
    direction: 'incoming', route: carrierRoute, selectionRevision: 1 };
  const context = { localProfileId: profileId, ...job };
  const pin = Buffer.concat([Buffer.of(5), Buffer.alloc(32, 7)]).toString('base64url');
  const authority = { grantId: 'carrier-grant', grantRevision: 1, localRosterHead: id(78), peerRosterHead: id(79) };
  const lease = { context, pin, peerDevice: { deviceId: peerDeviceId, peerProfileId: peerId, rosterHead: authority.peerRosterHead },
    routeBinding: { digest: id(80), sendRevision: 2, receiveRevision: 3 }, expiresAtMs: expiry,
    requireCurrent, verifyPair: () => true, withCurrent: work => work() };
  assert.equal((await choices().select({ ...selection, route: carrierRoute, expectedRevision: 0, requireCurrent })).status, 'selected');
  const admit = (route, grantId, expectedRevision = 0) => {
    const { tlsFingerprint: fingerprint, ...scope } = route;
    return new FriendsRelayAdmissions({ storage: f.storage(), profileId, clock: f.clock }).save({ expectedRevision, requireCurrent,
      result: { ...scope, fingerprint, profileId, deviceId, grantId, expiresAtMs: expiry } });
  };
  assert.equal((await admit(carrierRoute, authority.grantId)).status, 'saved');
  const binding = acceptedConsentBinding(profileId, job);
  assert.equal(await f.transaction(tx => trackFriendsConsentFromTransaction(tx, { localProfileId: profileId, job,
    digest: lease.routeBinding.digest, routeExpiresAtMs: expiry, nowMs: now, direct: { context, binding, pin, authority } })), true);
  assert.equal(await f.transaction(tx => noteFriendsDirectRouteFromTransaction(tx, { localProfileId: profileId,
    ...lease.routeBinding, binding, observedAtMs: now, expiresAtMs: expiry })), true);
  const signedCarrier = nativeInteractiveScope(lease, false).recipientAuthorization;
  const stage = extra => {
    const proof = f.signed({ carrier: signedCarrier, ...extra });
    return f.stage(proof, proof.address, { carrier: signedCarrier });
  };
  assert.equal((await stage()).duplicate, false);
  const acquireCarrier = t.mock.fn(async args => {
    assert.equal(args.localOnly, true);
    assert.deepEqual(args.route, carrierRoute);
    return lease;
  });
  const build = (probe, supportsRendezvous) => createFriendsRelayCandidates({ acquireCarrier, probe, supportsRendezvous, clock: f.clock });
  return { ...f, input, build, stage, admit, lease, selection: () => choices().read(selection),
    toggle: enabled => f.transaction(tx => setFriendsRelayAutoAddFromTransaction(tx, profileId, enabled)),
    deny: denied => changeFriendsRelayDenylist({ storage: f.storage(), profileId, relayId: candidate.relayId, denied, requireCurrent }),
    profileId };
}

test('candidate consent binds a verified v2 proposal to persistent local permission', async t => {
  const f = await candidateFixture(t);
  await f.admit(candidate, 'candidate-grant');
  const rendezvous = { id: id(451), expiresAtMs: now + 3000 };
  const proposal = { revision: 2, address: { ...f.address, envelopeId: id(452) }, rendezvous };
  const result = await f.stage(proposal);
  assert.equal(result.duplicate, false);
  const probe = async ({ route, withSend }) => {
    await withSend(() => {});
    return { version: 1, route, candidateConsent: true, features: friendsRelayCapabilityFeatures };
  };
  let enabled = false;
  const build = () => f.build(probe, () => enabled);
  const input = { ...f.input(), route: candidate, revision: 2 };
  assert.equal(await build().checkBound(input), null);
  enabled = true;
  const first = build();
  assert.equal((await first.checkBound(input)).candidateConsent, true);
  const before = await first.acquireConsent(input);
  assert.deepEqual(before.proof.rendezvous, rendezvous);
  enabled = false;
  assert.equal(await before.withCurrent(() => assert.fail('the reserved operation outlived v2 policy')), null);
  enabled = true;
  assert.equal(await f.toggle(false), 'updated');
  assert.equal(await f.toggle(true), 'updated');
  await f.reopen();
  const after = build();
  const reopened = { ...input, storage: f.storage() };
  assert.equal((await after.checkBound(reopened)).candidateConsent, true);
  const replacement = await after.acquireConsent(reopened);
  assert.notEqual(replacement.binding, before.binding);
  assert.equal(replacement.proof.signature, before.proof.signature);
  assert.equal((await f.selection()).route.relayId, carrierRoute.relayId);
});

test('a candidate requires local admission and explicit checked compatibility without changing the saved route', async t => {
  const f = await candidateFixture(t);
  const start = t.mock.fn();
  const probe = t.mock.fn(async offer => {
    assert.deepEqual(Object.keys(offer).sort(), ['requireCurrent', 'route', 'signal', 'withSend']);
    assert.deepEqual(offer.route, candidate);
    assert.equal(offer.requireCurrent(), true);
    await offer.withSend(start);
    await offer.withSend(() => assert.fail('second handoff'));
    return { route: candidate, version: 1, features: friendsRelayCapabilityFeatures };
  });
  const service = f.build(probe);
  const expected = { route: candidate, revision: 1, expiresAtMs: now + 6000 };
  assert.deepEqual(await service.check(f.input()), { ...expected, status: 'pending-admission' });
  assert.equal(probe.mock.callCount(), 0);
  assert.equal((await f.admit(candidate, 'candidate-grant')).status, 'saved');
  assert.deepEqual(await service.read(f.input()), { ...expected, status: 'pending-compatibility' });
  assert.equal(probe.mock.callCount(), 0);
  const bound = await service.readBound(f.input());
  assert.deepEqual(bound.candidate, { ...expected, status: 'pending-compatibility' });
  assert.equal(await service.check({ ...f.input(), expected: { ...bound.candidate, proof: 'other-proof' } }), null);
  assert.equal(probe.mock.callCount(), 0);
  assert.deepEqual(await service.check({ ...f.input(), expected: { ...bound.candidate, proof: bound.proof } }),
    { ...expected, status: 'ready-to-confirm' });
  assert.equal(start.mock.callCount(), 1);
  await f.reopen();
  assert.deepEqual(await service.read(f.input()), { ...expected, status: 'pending-compatibility' });
  assert.deepEqual(await f.selection(), { route: carrierRoute, revision: 1, localProfileId: f.profileId,
    localDeviceId: f.address.recipientDeviceId, peerProfileId: f.address.senderProfileId });
  f.limit(now + 6000);
  assert.equal(await service.read(f.input()), null);
  await f.reopen();
  f.limit(now + 1);
  assert.equal(await service.read(f.input()), null);
  assert.equal(probe.mock.callCount(), 1);
});

test('auto-add checks the exact admitted proposal once and retires its result on opt-out or authority change', async t => {
  const f = await candidateFixture(t);
  const start = t.mock.fn();
  const probe = t.mock.fn(async offer => {
    assert.deepEqual(Object.keys(offer).sort(), ['requireCurrent', 'route', 'signal', 'withSend']);
    assert.deepEqual(offer.route, candidate);
    await offer.withSend(start);
    return { route: candidate, version: 1, features: friendsRelayCapabilityFeatures };
  });
  const service = f.build(probe);
  assert.equal((await service.automatic(f.input())).candidate.status, 'pending-admission');
  assert.equal(probe.mock.callCount(), 0);
  assert.equal((await f.admit(candidate, 'candidate-grant')).status, 'saved');
  assert.equal(await f.toggle(false), 'updated');
  assert.equal(await service.automatic(f.input()), null);
  assert.equal(probe.mock.callCount(), 0);
  assert.equal(await f.toggle(true), 'updated');
  assert.equal((await service.automatic(f.input())).candidate.status, 'ready-to-confirm');
  assert.equal((await service.automatic(f.input())).candidate.status, 'ready-to-confirm');
  assert.equal(start.mock.callCount(), 1);
  assert.equal((await f.admit(candidate, 'new-grant', 1)).status, 'saved');
  assert.equal((await service.automatic(f.input())).candidate.status, 'pending-compatibility');
  assert.equal(start.mock.callCount(), 1);
  const next = f.build(probe);
  assert.equal((await next.automatic(f.input())).candidate.status, 'ready-to-confirm');
  assert.equal(await f.toggle(false), 'updated');
  assert.equal(await f.toggle(true), 'updated');
  assert.equal((await next.automatic(f.input())).candidate.status, 'pending-compatibility');
  assert.equal(start.mock.callCount(), 2);
  assert.deepEqual((await f.selection()).route, carrierRoute);
});

test('candidate handoff is denied by changed proof, device authority, and opt-out followed by opt-in', async t => {
  const f = await candidateFixture(t);
  assert.equal((await f.admit(candidate, 'candidate-grant')).status, 'saved');
  const start = t.mock.fn();
  const normalA = captureFriendsRelayPolicy(f.profileId);
  const legacy = f.build(async () => ({ route: candidate, version: 1, features: friendsRelayCapabilityFeatures }));
  assert.equal((await legacy.check(f.input())).status, 'pending-compatibility');
  const wrongGeneration = f.build(async ({ withSend }) => {
    await withSend(start);
    return { route: { ...candidate, generationId: id(99) }, version: 1, features: friendsRelayCapabilityFeatures };
  });
  assert.equal((await wrongGeneration.check(f.input())).status, 'pending-compatibility');
  start.mock.resetCalls();
  const cancelled = f.build(async ({ signal, requireCurrent, withSend }) => {
    assert.equal(await f.toggle(false), 'updated');
    assert.equal(await f.toggle(true), 'updated');
    assert.equal(signal.aborted, true);
    assert.equal(requireCurrent(), false);
    assert.equal(normalA.current(), true);
    await withSend(start);
    return { route: candidate, version: 1, features: friendsRelayCapabilityFeatures };
  });
  assert.equal(await cancelled.check(f.input()), null);
  assert.equal(start.mock.callCount(), 0);
  assert.equal((await cancelled.read(f.input())).status, 'pending-compatibility');
  const newer = f.build(async ({ withSend }) => {
    assert.equal((await f.stage({ revision: 2, address: { ...f.address, envelopeId: id(92) } })).duplicate, false);
    await withSend(start);
    return { route: candidate, version: 1, features: friendsRelayCapabilityFeatures };
  });
  assert.equal(await newer.check(f.input()), null);
  assert.equal(start.mock.callCount(), 0);
  assert.equal((await newer.read(f.input())).revision, 2);
  const replaced = f.build(async ({ withSend }) => {
    assert.equal((await f.admit(candidate, 'replacement-grant', 1)).status, 'saved');
    assert.equal((await f.admit(candidate, 'candidate-grant', 2)).status, 'saved');
    await withSend(start);
    return { route: candidate, version: 1, features: friendsRelayCapabilityFeatures };
  });
  assert.equal(await replaced.check(f.input()), null);
  assert.equal(start.mock.callCount(), 0);
  const probe = t.mock.fn();
  const local = f.build(probe);
  f.lease.routeBinding.receiveRevision++;
  assert.equal(await local.check(f.input()), null);
  f.lease.routeBinding.receiveRevision--;
  assert.equal(await f.deny(true), 'updated');
  assert.equal(await local.check(f.input()), null);
  assert.equal(probe.mock.callCount(), 0);
  assert.deepEqual((await f.selection()).route, carrierRoute);
});

test('a purpose-bound signed proposal rejects unsafe routes, altered proof, and noncanonical packets', async t => {
  const f = await fixture(t);
  const proof = f.signed();
  assert.deepEqual(decodeRelayRouteProposal(encodeRelayRouteProposal(proof)), proof);
  assert.equal(readSignedRelayRouteProposal({ ...proof, route: { ...candidate, tlsFingerprint: id(20) } }), null);
  assert.equal(readSignedRelayRouteProposal({ ...proof, episodeId: id(20) }), null);
  assert.equal(readSignedRelayRouteProposal({ ...proof, address: { ...proof.address, recipientDeviceId: id(20) } }), null);
  assert.equal(prepareRelayRouteProposal(f.offer({ route: { ...candidate, origin: 'https://127.0.0.1' } })), null);
  assert.equal(prepareRelayRouteProposal(f.offer({ route: { ...candidate, origin: 'https://169.254.169.254' } })), null);
  assert.equal(prepareRelayRouteProposal(f.offer({ route: { ...candidate, origin: 'https://candidate.pawtalk.net/path' } })), null);
  assert.equal(decodeRelayRouteProposal(Buffer.concat([encodeRelayRouteProposal(proof), Buffer.from(' ')])), null);
});

test('a versioned private proposal preserves an independent rendezvous nonce and exact deadline across reopen', async t => {
  const f = await fixture(t);
  const proof = f.signed({ rendezvous: { id: id(90), expiresAtMs: now + 2500 } });
  const body = encodeRelayRouteProposal(proof);
  assert.equal(JSON.parse(body).version, 2);
  assert.deepEqual(decodeRelayRouteProposal(body), proof);
  assert.equal(readSignedRelayRouteProposal({ ...proof, rendezvous: { ...proof.rendezvous, expiresAtMs: now + 3000 } }), null);
  assert.equal(prepareRelayRouteProposal(f.offer({ rendezvous: { ...proof.rendezvous, id: f.address.envelopeId } })), null);
  assert.equal(prepareRelayRouteProposal(f.offer({ rendezvous: { ...proof.rendezvous, expiresAtMs: now + 6001 } })), null);
  assert.equal(decodeRelayRouteProposal(Buffer.from(body.toString().replace('"version":2', '"version":1'))), null);
  assert.equal((await f.stage(proof)).duplicate, false);
  await f.reopen();
  const stored = await f.transaction(tx => readCurrentFriendsRelayProposalFromTransaction(tx, {
    storage: f.storage(), profileId: f.recipient.profileId, deviceId: f.address.recipientDeviceId,
    peerId: f.address.senderProfileId, peerDeviceId: f.address.senderDeviceId, requireCurrent: () => true, clock: f.clock,
  }));
  assert.deepEqual(stored, proof);
  assert.equal(Object.hasOwn(await f.read(), 'rendezvous'), false);
});

test('observed expiry of a prepared proposal survives reopening and rollback without a stale carrier handoff', async t => {
  const f = await fixture(t);
  const signal = new AbortController().signal;
  const context = { localProfileId: f.recipient.profileId, localDeviceId: f.address.recipientDeviceId,
    peerProfileId: f.address.senderProfileId, peerDeviceId: f.address.senderDeviceId, route: carrierRoute };
  const lease = { context, routeBinding: { digest: id(99), sendRevision: 1 }, requireCurrent: () => true,
    verifyPair: () => true, withCurrent: work => work() };
  const binding = nativeInteractiveScope(lease, true);
  const expiry = now + 2000;
  const prepared = prepareRelayRouteProposal({ address: { envelopeId: id(100), senderProfileId: context.localProfileId,
    senderDeviceId: context.localDeviceId, recipientProfileId: context.peerProfileId, recipientDeviceId: context.peerDeviceId },
    episodeId: f.episodeId, carrier: binding.recipientAuthorization, route: candidate,
    root: f.recipient.key, revision: 1, issuedAtMs: now, expiresAtMs: now + 6000 });
  const proof = { ...prepared.proof, signature: sign(null, prepared.frame, f.recipient.privateKey).toString('base64url') };
  const requireCurrent = () => true;
  const key = [context.localProfileId, context.localDeviceId, context.peerProfileId, context.peerDeviceId].join('.');
  await f.transaction(tx => tx.putState('friends-relay-proposal-outbox', key, Buffer.from(JSON.stringify({
    v: 1, proof, expiresAtMs: expiry, observedAtMs: now, accepted: false, ciphertext: Buffer.of(2, 8).toString('base64'),
  }))));
  const admission = { profileId: context.localProfileId, deviceId: context.localDeviceId, origin: candidate.origin,
    relayId: candidate.relayId, generationId: candidate.generationId, fingerprint: candidate.tlsFingerprint,
    grantId: 'fixture-proposal-only', expiresAtMs: now + 6000 };
  assert.equal((await new FriendsRelayAdmissions({ storage: f.storage(), profileId: context.localProfileId, clock: f.clock })
    .save({ expectedRevision: 0, requireCurrent, result: admission })).status, 'saved');
  let carrierOpens = 0;
  const sender = () => createNativeFriendsRouteProposal({ clock: f.clock, api: {}, devices: {},
    policy: { identity: { issueRelayRouteProposal() {} }, ttlMs: 2000, supportsPeer: () => true, mayDisclose: () => true },
    acquireRoute({ localOnly }) {
      if (localOnly) return lease;
      carrierOpens++;
      return null;
    },
  });
  const args = () => ({ storage: f.storage(), profileId: context.localProfileId, peerId: context.peerProfileId,
    peerDeviceId: context.peerDeviceId, signal, requireCurrent });
  assert.deepEqual(await sender().submit(args()), { status: 'unavailable' });
  assert.equal(carrierOpens, 1, 'the current prepared record reaches carrier acquisition before expiry');
  f.limit(expiry + 1);
  assert.deepEqual(await sender().submit(args()), { status: 'unavailable' });
  const observed = await f.transaction(async tx => JSON.parse((await tx.getState('friends-relay-proposal-outbox', key)).toString()));
  assert.equal(observed.observedAtMs, expiry + 1);
  await f.reopen();
  f.limit(expiry - 1);
  assert.deepEqual(await sender().submit(args()), { status: 'unavailable' });
  assert.equal(carrierOpens, 1, 'an earlier clock cannot reopen the authenticated carrier for an elapsed packet');
});

test('only the current exact friendship episode and carrier can store dormant proposals; replay never lowers version', async t => {
  const f = await fixture(t);
  const proof = f.signed({ revision: 2 });
  await assert.rejects(f.stage(f.signed({ episodeId: id(90) })), /Invalid protected/);
  await assert.rejects(f.stage(f.signed({ carrier: id(90) })), /Invalid protected/);
  await assert.rejects(f.stage(f.signed({ route: carrierRoute })), /Invalid protected/);
  await assert.rejects(f.stage(proof, { ...f.address, recipientDeviceId: id(90) }), /Invalid protected/);
  assert.equal(await f.read(), null);
  assert.deepEqual(await f.stage(proof), { kind: 'friends-relay-route-proposal', duplicate: false });
  await f.reopen();
  const checked = { route: candidate, revision: 2, expiresAtMs: now + 6000 };
  assert.deepEqual(await f.read(), checked);
  const receipt = await f.transaction(tx => readRelayRouteProposalReceipt(tx, f.address));
  const receiver = f.receiverFor(f.address);
  assert.deepEqual(await f.transaction(tx => receiver.retry(tx, f.address, receipt, digest(encodeRelayRouteProposal(proof)), now + 2000)),
    { kind: 'friends-relay-route-proposal', duplicate: true });
  await assert.rejects(f.transaction(tx => receiver.retry(tx, f.address, receipt, id(91), now + 2000)), /Invalid protected/);
  const olderAddress = { ...f.address, envelopeId: id(92) };
  assert.equal((await f.stage(f.signed({ address: olderAddress, revision: 1 }))).duplicate, false);
  assert.deepEqual(await f.read(), checked);
  await assert.rejects(f.stage(f.signed({ address: { ...f.address, envelopeId: id(93) }, revision: 2 })), /Invalid protected/);
  f.authorize(false);
  assert.equal(await f.read(), null);
  f.authorize(true);
  f.limit(now + 6000);
  assert.equal(await f.read(), null);
  f.limit(now);
  assert.equal(await f.read(), null);
  await f.block();
  assert.equal(await f.read(), null);
});

test('retrying a sent Relay offer keeps the original signed rendezvous and exact envelope', async t => {
  const f = await fixture(t);
  const local = { profileId: f.recipient.profileId, deviceId: f.address.recipientDeviceId };
  const requireCurrent = () => true;
  const peerId = f.address.senderProfileId, peerDeviceId = f.address.senderDeviceId;
  const context = { localProfileId: local.profileId, localDeviceId: local.deviceId, peerProfileId: peerId, peerDeviceId, route: carrierRoute };
  const selection = new FriendsRelaySelections({ storage: f.storage(), localProfileId: local.profileId, clock: f.clock });
  const result = await selection.select({ localDeviceId: local.deviceId, peerProfileId: peerId,
    expectedRevision: 0, route: carrierRoute, requireCurrent });
  assert.equal(result.status, 'selected');
  const current = await selection.read({ localDeviceId: local.deviceId, peerProfileId: peerId });
  const admissions = new FriendsRelayAdmissions({ storage: f.storage(), profileId: local.profileId, clock: f.clock });
  assert.equal((await admissions.save({ expectedRevision: 0, requireCurrent, result: {
    origin: candidate.origin, relayId: candidate.relayId, generationId: candidate.generationId, fingerprint: candidate.tlsFingerprint,
    grantId: 'fixture-proposal-only', profileId: local.profileId, deviceId: local.deviceId, expiresAtMs: now + 6000,
  } })).status, 'saved');
  const lease = { context, routeBinding: { digest: id(99), sendRevision: 1 }, expiresAtMs: now + 4000,
    requireCurrent, verifyPair: () => true, withCurrent: work => work() };
  const prepared = prepareRelayRouteProposal({ address: { envelopeId: id(100), senderProfileId: local.profileId,
    senderDeviceId: local.deviceId, recipientProfileId: peerId, recipientDeviceId: peerDeviceId }, episodeId: f.episodeId,
    carrier: nativeInteractiveScope(lease, true).recipientAuthorization, route: candidate,
    root: f.recipient.key, revision: 1, issuedAtMs: now, expiresAtMs: now + 6000,
    rendezvous: { id: id(101), expiresAtMs: now + 2000 } });
  const proof = { ...prepared.proof, signature: sign(null, prepared.frame, f.recipient.privateKey).toString('base64url') };
  const key = [local.profileId, local.deviceId, peerId, peerDeviceId].join('.');
  const packet = Buffer.from(JSON.stringify({ v: 1, proof, expiresAtMs: now + 2000, observedAtMs: now,
    accepted: true, ciphertext: Buffer.of(2, 8).toString('base64'), selectionRevision: current.revision }));
  await f.transaction(tx => tx.putState('friends-relay-proposal-outbox', key, packet));
  const issueRelayRouteProposal = t.mock.fn(() => assert.fail('A retained offer must keep its signed rendezvous'));
  const sender = () => createNativeFriendsRouteProposal({ clock: f.clock, api: {}, devices: { get: async () => local },
    policy: { identity: { issueRelayRouteProposal }, ttlMs: 2000, supportsPeer: () => true, mayDisclose: () => true,
      candidateConsent: { ttlMs: 2000, supportsPeer: () => true },
      prepareCapability: async () => ({ expiresAtMs: now + 4000, verify: async () => true }) },
    acquireRoute: () => lease });
  const retry = () => sender().sendOffer({ storage: f.storage(), profileId: local.profileId, peerId, requireCurrent,
    signal: new AbortController().signal }, { ...context, deviceId: local.deviceId, peerDeviceId, route: candidate,
    carrierRoute, selectionRevision: current.revision, expiresAtMs: now + 4000 });
  assert.deepEqual(await retry(), { status: 'submitted' });
  await f.reopen();
  assert.deepEqual(await retry(), { status: 'submitted' });
  assert.deepEqual(await f.transaction(tx => tx.getState('friends-relay-proposal-outbox', key)), packet);
  assert.equal(issueRelayRouteProposal.mock.callCount(), 0);
  const readSubmitted = () => f.transaction(tx => sender().readSubmitted(tx, {
    storage: f.storage(), lease, requireCurrent, clock: f.clock,
  }));
  assert.deepEqual(await readSubmitted(), proof);
  const reopened = new FriendsRelaySelections({ storage: f.storage(), localProfileId: local.profileId, clock: f.clock });
  const choice = { localDeviceId: local.deviceId, peerProfileId: peerId, requireCurrent };
  assert.equal((await reopened.revoke({ ...choice, expectedRevision: current.revision })).status, 'revoked');
  assert.equal((await reopened.select({ ...choice, expectedRevision: current.revision + 1, route: carrierRoute })).status, 'selected');
  assert.equal(await readSubmitted(), null);
});
