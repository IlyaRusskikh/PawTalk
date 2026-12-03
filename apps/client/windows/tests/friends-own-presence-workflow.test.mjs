import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import test from 'node:test';
import { decodeOwnPresencePolicyEnvelope, encodeOwnPresencePolicyEnvelope, encodeOwnPresenceRequestEnvelope,
  encodeOwnPresenceActivityEnvelope, decodeOwnPresenceActivityEnvelope } from '../electron/presence/dm-own-presence-policy-envelope.cjs';
import { createFriendsOwnPresencePolicy } from '../electron/presence/friends-own-presence-policy.cjs';
import { createFriendsOwnPresenceActivityState } from '../electron/presence/friends-own-presence-activity-state.cjs';
import { createDMOwnDeviceSync } from '../electron/dm-own-device-sync.cjs';
import { createFriendsOwnPresenceProvider } from '../electron/presence/friends-own-presence-provider.cjs';
import { dispatchFriendsOwnPresence } from '../electron/presence/friends-own-presence-dispatch.cjs';
import { encodePresencePublisherPredecessors, observePresencePublisher, presencePublisherFrame, readSignedPresencePublisher,
  verifyPresencePublisher, verifyPresencePublisherChain } from '../electron/presence/friends-presence-publisher.cjs';
import { createFriendsOwnDeviceSyncAuthority, readOwnDeviceSyncAuthority } from '../electron/friends-own-device-sync-authority.cjs';
import { friendsProfileIdForRoot } from '../electron/friends-root-public.cjs';
import { signFriendsSignalIdentityProof } from '../electron/friends-signal-identity.cjs';
import { DMRosterReader } from '../electron/dm-roster-reader.cjs';
import { DMRosterCheckpointStore } from '../electron/dm-roster-checkpoint-store.cjs';
import { friendsRosterRecordFrame, friendsRosterWriterFrame } from '../../../../shared/friends-device-roster.mjs';

const start = 1_800_000_000_000;
const id = value => value.repeat(64);
const active = () => true;
const unavailable = { status: 'unavailable' };
const invalid = { code: 'DM_OWN_PRESENCE_POLICY_INVALID' };
const scopeLost = { code: 'DM_OWN_PRESENCE_POLICY_SCOPE_LOST' };

function createFixtureStorage() {
  let records = new Map();
  let failNextCommit;
  let afterNextPut;
  let tail = Promise.resolve();
  return {
    beforeNextCommit(work) { failNextCommit = work; },
    afterNextPut(work) { afterNextPut = work; },
    transaction(work, guard) {
      const task = tail.catch(() => {}).then(async () => {
        const copy = new Map(records);
        const result = await work({ getState(namespace, key) {
          const value = copy.get(`${namespace}.${key}`);
          return value ? Buffer.from(value) : null;
        }, putState(namespace, key, bytes) {
          copy.set(`${namespace}.${key}`, Buffer.from(bytes));
          const after = afterNextPut;
          afterNextPut = undefined;
          after?.();
        } });
        const invalidate = failNextCommit;
        failNextCommit = null;
        invalidate?.();
        guard?.();
        records = copy;
        return result;
      });
      tail = task;
      return task;
    },
  };
}

function keyPair() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const deviceKey = publicKey.export({ format: 'jwk' }).x;
  const deviceId = createHash('sha256').update(Buffer.from(deviceKey, 'base64url')).digest('hex');
  return { privateKey, deviceKey, deviceId };
}

async function fixture() {
  let now = start;
  let lease = true;
  let authorizationCurrent = true;
  const clock = () => now;
  const root = keyPair();
  const writer = keyPair();
  const reader = keyPair();
  const profileKey = root.deviceKey;
  const profileId = friendsProfileIdForRoot(profileKey);
  const approval = { writerDevice: writer.deviceId, writerKey: writer.deviceKey, afterRevision: 0, afterDigest: null,
    formerAuthority: null, validUntilMs: start + 6000 };
  const frame = friendsRosterWriterFrame(profileKey, approval);
  const signed = sign(null, frame, root.privateKey);
  approval.signature = signed.toString('base64url');
  const authority = createHash('sha256').update(frame).update(signed).digest('hex');
  const devices = [writer, reader].map(({ deviceId, deviceKey }) => ({ deviceId, deviceKey }))
    .sort((left, right) => left.deviceId.localeCompare(right.deviceId));
  const record = { revision: 1, predecessor: null, expiresAtMs: start + 5000, devices };
  record.signature = sign(null, friendsRosterRecordFrame(profileKey, authority, record), writer.privateKey).toString('base64url');
  const credentialRecords = new Map();
  const rosters = new DMRosterReader(new DMRosterCheckpointStore({ load: slot => credentialRecords.get(slot) ?? null,
    save: (slot, value) => credentialRecords.set(slot, value) }));
  const proof = { version: 2, root: profileKey, approval, record };
  const observed = await rosters.observe({ localProfileId: profileId, pinnedRoot: profileKey, proof, nowMs: now });
  const context = { profileId, senderDeviceId: writer.deviceId, recipientDeviceId: reader.deviceId,
    rosterHead: observed.head.digest, route: { origin: 'https://relay.pawtalk.net', relayId: id('1'), generationId: id('2'),
      tlsFingerprint: id('3') }, routeRevision: 1, expiresAtMs: start + 4000 };
  const authorization = { profileId, writerDeviceId: writer.deviceId, rosterHead: context.rosterHead, authorizationId: id('4'),
    authorizationRevision: 1, minimumRevision: 0, validUntilMs: start + 3000 };
  const api = { PublicKey: { deserialize: bytes => ({ serialize: () => bytes }) } };
  const signal = new AbortController().signal;
  async function acquire(role, selectedContext = context) {
    const localId = role === 'sender' ? selectedContext.senderDeviceId : selectedContext.recipientDeviceId;
    const [local, peer] = localId === writer.deviceId ? [writer, reader] : [reader, writer];
    const peerSignalProof = signFriendsSignalIdentityProof({ profileId, deviceId: peer.deviceId, rosterHead: selectedContext.rosterHead,
      signalPublicKey: Buffer.concat([Buffer.of(5), Buffer.alloc(32, 56)]).toString('base64url'), devicePrivateKey: peer.privateKey });
    const resolver = createFriendsOwnDeviceSyncAuthority({ identity: { get: () => ({ profileId, profileKey }) },
      devices: { get: () => ({ profileId, deviceId: local.deviceId, deviceKey: local.deviceKey }) }, rosters, api, clock,
      readPermission: () => ({ context: selectedContext, peerSignalProof, requireCurrent: () => lease,
        withCurrent: work => lease ? work() : null }) });
    return resolver.acquire({ profileId, role, signal, requireCurrent: active });
  }
  const writerCapability = await acquire('sender');
  const readerCapability = await acquire('recipient');
  assert.ok(writerCapability && readerCapability);
  const writerStorage = createFixtureStorage();
  const readerStorage = createFixtureStorage();
  function open(role, auth = authorization, requireAuthorizationCurrent = () => authorizationCurrent) {
    const storage = role === 'sender' ? writerStorage : readerStorage;
    const deviceId = role === 'sender' ? writer.deviceId : reader.deviceId;
    return createFriendsOwnPresencePolicy({ storage, profileId, deviceId, authorization: auth, requireAuthorizationCurrent, clock });
  }
  let envelopeCounter = 0;
  function referenceFor(selectedContext = context) {
    return { address: { senderProfileId: profileId, senderDeviceId: writer.deviceId, recipientProfileId: profileId,
      recipientDeviceId: reader.deviceId, envelopeId: (++envelopeCounter).toString(16).padStart(64, '0') },
    expiresAtMs: start + 2000, routeRevision: selectedContext.routeRevision };
  }
  async function receive(state, policy, { capability = readerCapability, reference = referenceFor(), requireCurrent = active } = {}) {
    const plaintext = encodeOwnPresencePolicyEnvelope(capability.context, state.authorization, reference, policy);
    try {
      const transport = readOwnDeviceSyncAuthority(capability);
      const work = () => readerStorage.transaction(tx => state.stageReceivedFromTransaction(tx,
        { capability, reference, plaintext, requireCurrent }), () =>
        state.assertTransportCurrent(capability, 'recipient', requireCurrent, reference.expiresAtMs));
      return await (transport ? transport.withCurrent(work) : work());
    } finally { plaintext.fill(0); }
  }
  return { authorization, context, root, proof, writer, reader, open, referenceFor, receive, acquire, rosters, clock,
    writerCapability, readerCapability, writerStorage, readerStorage,
    setNow(value) { now = value; }, setLease(value) { lease = value; }, setAuthorization(value) { authorizationCurrent = value; } };
}

test('a root-signed publisher lease has exact roster and non-overlapping monotone epochs', async () => {
  const { root, proof, writer, reader, context } = await fixture();
  const initial = { version: 1, profileId: context.profileId, writerDeviceId: writer.deviceId, rosterHead: context.rosterHead,
    epoch: 1, previous: null, minimumRevision: 0, validFromMs: start, validUntilMs: start + 2000 };
  const signed = (fields, key = root.privateKey) => ({ ...fields, signature: sign(null, presencePublisherFrame(fields), key).toString('base64url') });
  const verify = (claim, nowMs = start) => verifyPresencePublisher({ proof: claim, profileKey: root.deviceKey, roster: proof, nowMs });
  assert.equal(verify(signed(initial, writer.privateKey)), null, 'the roster author has no implicit publisher assignment');
  assert.equal(verify(signed({ ...initial, writerDeviceId: id('a') })), null);
  assert.equal(verify(signed({ ...initial, rosterHead: id('a') })), null);
  assert.equal(verify(signed({ ...initial, validUntilMs: start + 6000 })), null);
  assert.equal(verify(signed(initial), initial.validUntilMs), null);
  const first = verify(signed(initial));
  assert.ok(first);
  const secondFields = { ...initial, epoch: 2, previous: first.digest, writerDeviceId: reader.deviceId,
    validFromMs: initial.validUntilMs, validUntilMs: start + 4000 };
  const second = verify(signed(secondFields), secondFields.validFromMs);
  const overlap = verify(signed({ ...secondFields, validFromMs: start + 1000 }), start + 1000);
  assert.ok(second && overlap);
  const storage = createFixtureStorage();
  const observe = (claim, save = true) => storage.transaction(tx => observePresencePublisher(tx, claim, save));
  assert.equal(await observe({ ...first }), false);
  assert.equal(await observe(second), false, 'a newer epoch without a retained predecessor cannot become current');
  assert.equal(await observe(first, false), false, 'a read-only profile projection does not install an assignment');
  assert.equal(await observe(first), true);
  assert.equal(await observe(overlap), false);
  assert.equal(await observe(second), true);
  assert.equal(await observe(first), false);
  const fork = verify(signed({ ...secondFields, writerDeviceId: writer.deviceId }), secondFields.validFromMs);
  assert.equal(await observe(fork), false);
  assert.equal(await observe(second), false, 'a signed fork permanently closes the local checkpoint');
});

test('root-signed compact publisher history requires exact known ancestry and preserves its observed floor', async () => {
  const { root, proof, writer, reader, context } = await fixture();
  const fields = { profileId: context.profileId, rosterHead: context.rosterHead, writerDeviceId: writer.deviceId };
  const signed = (claim, key = root.privateKey) => {
    const body = { ...fields, ...claim };
    return { ...body, signature: sign(null, presencePublisherFrame(body), key).toString('base64url') };
  };
  const verify = proofs => verifyPresencePublisherChain({ proofs, profileKey: root.deviceKey, roster: proof, nowMs: proofs.at(-1).validFromMs });
  let segment = [];
  let initial;
  let last;
  let checkpoint;
  for (let epoch = 1; epoch <= 33; epoch++) {
    const compact = segment.length === 16;
    const validFromMs = start + (epoch - 1) * 50;
    const item = signed({ version: compact ? 2 : 1, epoch, previous: segment.at(-1)?.digest ?? null,
      minimumRevision: 7, validFromMs, validUntilMs: validFromMs + 50,
      ...(compact && { priorDigests: encodePresencePublisherPredecessors(segment) }) });
    const canonical = readSignedPresencePublisher(item, root.deviceKey);
    if (compact) segment = [];
    segment.push(canonical);
    const verified = verify(segment.map(value => value.proof));
    if (epoch === 1) initial = verified;
    if (epoch === 32) last = verified;
    if (epoch === 33) checkpoint = item;
  }
  const latest = verify([checkpoint]);
  assert.ok(latest && initial && last);
  const observeAt = () => {
    const store = createFixtureStorage();
    return claim => store.transaction(tx => observePresencePublisher(tx, claim, true));
  };
  const clean = observeAt();
  const based = observeAt();
  const outdated = observeAt();
  assert.equal(await clean(latest), true);
  assert.equal(await based(last), true);
  assert.equal(await outdated(initial), true);
  assert.equal(await outdated(latest), false, 'a stale nonempty peer cannot skip an unknown earlier segment');
  const { signature: _signature, ...unsigned } = checkpoint;
  assert.equal(verify([signed(unsigned, writer.privateKey)]), null);
  assert.equal(verify([{ ...checkpoint, priorDigests: checkpoint.priorDigests.replace(/^./, c => c === 'A' ? 'B' : 'A') }]), null);
  assert.equal(await based(verify([signed({ ...unsigned, minimumRevision: 6 })])), false);
  assert.equal(await based(verify([signed({ ...unsigned, validFromMs: checkpoint.validFromMs - 1 })])), false);
  assert.equal(await based(latest), true, 'the checkpoint includes the exact known predecessor digest');
  const fork = verify([signed({ ...unsigned, writerDeviceId: reader.deviceId })]);
  assert.equal(await based(fork), false);
  assert.equal(await based(latest), false, 'a comparable root-signed fork closes the stored head');
});

test('private policy codec binds exact authenticated own devices and route without contact presence fields', async () => {
  const { authorization, context, referenceFor } = await fixture();
  const reference = referenceFor();
  const policy = { revision: 8, mode: 'invisible', shareLastActivity: false };
  const packet = encodeOwnPresencePolicyEnvelope(context, authorization, reference, policy);
  const values = JSON.parse(packet);
  assert.equal(values.kind, 'own-presence-policy');
  assert.deepEqual(Object.keys(values), ['version', 'kind', 'binding', 'envelopeId', 'expiresAtMs', 'revision', 'mode', 'shareLastActivity']);
  assert.deepEqual(decodeOwnPresencePolicyEnvelope(context, authorization, reference, packet), policy);
  const changes = [
    [{ ...context, rosterHead: id('8') }, authorization, reference],
    [{ ...context, route: { ...context.route, generationId: id('8') } }, authorization, reference],
    [context, { ...authorization, authorizationId: id('8') }, reference],
    [context, authorization, { ...reference, address: { ...reference.address, recipientProfileId: id('8') } }],
    [context, authorization, { ...reference, expiresAtMs: reference.expiresAtMs + 1 }],
    [context, authorization, referenceFor()],
  ];
  for (const [changedContext, changedAuth, changedReference] of changes) {
    assert.throws(() => decodeOwnPresencePolicyEnvelope(changedContext, changedAuth, changedReference, packet), invalid);
  }
  for (const unexpected of [{ lastActivityAtMs: start }, { communityId: id('8') }, { mode: 'offline' }, { revision: 0 }]) {
    assert.throws(() => encodeOwnPresencePolicyEnvelope(context, authorization, reference, { ...policy, ...unexpected }), invalid);
  }
  assert.throws(() => decodeOwnPresencePolicyEnvelope(context, authorization, reference, Buffer.concat([packet, Buffer.of(32)])), invalid);
});

test('private activity reports bind the exact source, designated publisher, policy floor and route without public visibility claims', async () => {
  const { authorization, context } = await fixture();
  const reverse = { ...context, senderDeviceId: context.recipientDeviceId, recipientDeviceId: context.senderDeviceId, routeRevision: 2 };
  const reference = { routeRevision: reverse.routeRevision, expiresAtMs: start + 75,
    address: { senderProfileId: context.profileId, recipientProfileId: context.profileId,
      senderDeviceId: reverse.senderDeviceId, recipientDeviceId: reverse.recipientDeviceId, envelopeId: id('9') } };
  const report = { policyRevision: 2, sequence: 7, observedAtMs: start + 5, expiresAtMs: reference.expiresAtMs,
    status: 'available', lastActivityAtMs: start + 3 };
  const bytes = encodeOwnPresenceActivityEnvelope(reverse, authorization, reference, report);
  try {
    assert.ok(bytes.length <= 1024);
    assert.deepEqual(Object.keys(JSON.parse(bytes)), ['version', 'kind', 'binding', 'envelopeId', 'expiresAtMs',
      'policyRevision', 'sequence', 'observedAtMs', 'status', 'lastActivityAtMs']);
    assert.equal(JSON.parse(bytes).kind, 'own-presence-activity');
    assert.deepEqual(decodeOwnPresenceActivityEnvelope(reverse, authorization, reference, bytes), report);
    assert.throws(() => decodeOwnPresencePolicyEnvelope(reverse, authorization, reference, bytes), invalid);
    assert.throws(() => encodeOwnPresenceActivityEnvelope(context, authorization, reference, report), invalid);
    for (const changed of [{ ...reverse, rosterHead: id('8') },
      { ...reverse, route: { ...reverse.route, generationId: id('8') } },
      { ...reverse, routeRevision: 3 }, { ...reverse, expiresAtMs: reverse.expiresAtMs + 1 }]) {
      assert.throws(() => decodeOwnPresenceActivityEnvelope(changed, authorization, reference, bytes), invalid);
    }
    for (const changed of [{ ...authorization, authorizationId: id('8') },
      { ...authorization, authorizationRevision: 2 }, { ...authorization, minimumRevision: 3 }]) {
      assert.throws(() => decodeOwnPresenceActivityEnvelope(reverse, changed, reference, bytes), invalid);
    }
    for (const changed of [{ ...reference, expiresAtMs: reference.expiresAtMs + 1 },
      { ...reference, address: { ...reference.address, senderProfileId: id('8') } },
      { ...reference, address: { ...reference.address, envelopeId: id('8') } }]) {
      assert.throws(() => decodeOwnPresenceActivityEnvelope(reverse, authorization, changed, bytes), invalid);
    }
    for (const changed of [{ ...report, status: 'invisible' }, { ...report, status: 'dnd' },
      { ...report, status: 'unavailable' }, { ...report, policyRevision: 0 }, { ...report, sequence: 0 },
      { ...report, lastActivityAtMs: report.observedAtMs + 1 }, { ...report, lastActivityAtMs: undefined },
      { ...report, observedAtMs: report.expiresAtMs }, { ...report, expiresAtMs: report.expiresAtMs + 1 },
      { ...report, communityId: id('8') }, { ...report, mode: 'available' }]) {
      assert.throws(() => encodeOwnPresenceActivityEnvelope(reverse, authorization, reference, changed), invalid);
    }
    assert.throws(() => decodeOwnPresenceActivityEnvelope(reverse, authorization, reference, Buffer.concat([bytes, Buffer.of(32)])), invalid);
    assert.throws(() => decodeOwnPresenceActivityEnvelope(reverse, authorization, reference, Buffer.alloc(1025)), invalid);
    const offline = { ...report, status: 'offline' };
    delete offline.lastActivityAtMs;
    const packet = encodeOwnPresenceActivityEnvelope(reverse, authorization, reference, offline);
    try { assert.deepEqual(decodeOwnPresenceActivityEnvelope(reverse, authorization, reference, packet), offline); }
    finally { packet.fill(0); }
  } finally { bytes.fill(0); }
});

async function activityFixture() {
  const env = await fixture();
  const context = { ...env.context, senderDeviceId: env.reader.deviceId, recipientDeviceId: env.writer.deviceId, routeRevision: 2 };
  let policyService;
  const open = () => {
    policyService = env.open('sender');
    return createFriendsOwnPresenceActivityState({ policy: policyService, storage: env.writerStorage,
      maxAgeMs: 100, maxFutureSkewMs: 5, maxActivityAgeMs: 20 });
  };
  const receiver = await env.acquire('recipient', context);
  assert.ok(receiver);
  let service = open();
  const reference = (cap, envelopeId, expiresAtMs) => ({ routeRevision: cap.context.routeRevision, expiresAtMs,
    address: { senderProfileId: cap.context.profileId, recipientProfileId: cap.context.profileId,
      senderDeviceId: cap.context.senderDeviceId, recipientDeviceId: cap.context.recipientDeviceId, envelopeId } });
  async function stage(report, { cap = receiver, envelopeId = id('9'), guard = active } = {}) {
    const ref = reference(cap, envelopeId, report.expiresAtMs);
    const plaintext = encodeOwnPresenceActivityEnvelope(cap.context, env.authorization, ref, report);
    try {
      const authority = readOwnDeviceSyncAuthority(cap);
      const work = () => env.writerStorage.transaction(tx => service.stageReceivedFromTransaction(tx,
        { capability: cap, reference: ref, plaintext, requireCurrent: guard }), () =>
        service.assertTransportCurrent(cap, guard, ref.expiresAtMs));
      return await (authority ? authority.withCurrent(work) : work());
    } finally { plaintext.fill(0); }
  }
  async function read(cap = receiver) {
    const authority = readOwnDeviceSyncAuthority(cap);
    const work = () => env.writerStorage.transaction(tx => service.readReportFromTransaction(tx,
      { capability: cap, requireCurrent: active }), () => service.assertTransportCurrent(cap, active, cap.context.expiresAtMs));
    return authority ? authority.withCurrent(work) : work();
  }
  function project(localObservation = null, { capabilities = [receiver], profileKey = env.root.deviceKey, roster = env.proof } = {}) {
    return env.rosters.useCurrentDevice({ localProfileId: env.context.profileId, pinnedRoot: env.root.deviceKey,
      proof: env.proof, deviceId: env.writer.deviceId, nowMs: env.clock() }, () =>
      env.writerStorage.transaction(tx => service.projectFromTransaction(tx,
        { profileKey, roster, capabilities, localObservation, requireCurrent: active }), () =>
        policyService.assertPublicationCurrent(active)));
  }
  return { ...env, context, receiver, stage, read, project, reopen() { service = open(); } };
}

test('private activity storage admits only the current authenticated device and confirmed policy, keeping the sequence floor across routes', async () => {
  const f = await activityFixture();
  const writer = f.open('sender');
  const report = { policyRevision: 1, sequence: 1, observedAtMs: start + 10, expiresAtMs: start + 100,
    status: 'available', lastActivityAtMs: start + 5 };
  f.setNow(start + 10);
  assert.deepEqual(await f.stage(report), { status: 'stale' });
  assert.equal(await f.read(), null);
  f.setNow(start + 10);
  assert.equal((await writer.confirm({ expectedRevision: 0, mode: 'available', shareLastActivity: true,
    requireCurrent: active })).status, 'confirmed');
  // Observations must follow the actual policy confirmation.
  assert.deepEqual(await f.stage(report), { status: 'stale' });
  const fresh = { ...report, observedAtMs: start + 15, lastActivityAtMs: start + 14 };
  f.setNow(start + 15);
  await assert.rejects(f.stage(fresh, { cap: { ...f.receiver } }), scopeLost);
  f.writerStorage.beforeNextCommit(() => f.setLease(false));
  await assert.rejects(f.stage(fresh), scopeLost);
  f.setLease(true);
  assert.equal(await f.read(), null);
  assert.deepEqual(await f.stage(fresh), { status: 'applied' });
  assert.deepEqual(await f.stage(fresh), { status: 'duplicate' });
  assert.deepEqual(await f.read(), { status: 'available', observedAtMs: fresh.observedAtMs,
    expiresAtMs: fresh.expiresAtMs, lastActivityAtMs: fresh.lastActivityAtMs });
  await assert.rejects(f.stage({ ...fresh, status: 'away' }), { code: 'DM_OWN_PRESENCE_ACTIVITY_INVALID' });
  assert.deepEqual(await f.stage({ ...fresh, sequence: 2, observedAtMs: start + 14 }, { envelopeId: id('a') }), { status: 'stale' });
  await assert.rejects(f.stage({ ...fresh, sequence: 2, observedAtMs: start + 21 }, { envelopeId: id('a') }),
    { code: 'DM_OWN_PRESENCE_ACTIVITY_INVALID' });
  await assert.rejects(f.stage({ ...fresh, sequence: 2, expiresAtMs: start + 116 }, { envelopeId: id('a') }),
    { code: 'DM_OWN_PRESENCE_ACTIVITY_INVALID' });
  const newContext = { ...f.context, routeRevision: 3 };
  const next = await f.acquire('recipient', newContext);
  assert.ok(next);
  assert.equal(await f.read(next), null);
  await assert.rejects(f.stage(fresh, { cap: next }), { code: 'DM_OWN_PRESENCE_ACTIVITY_INVALID' });
  assert.deepEqual(await f.stage({ ...fresh, sequence: 2, status: 'away' }, { cap: next, envelopeId: id('a') }), { status: 'applied' });
  assert.equal(await f.read(), null);
  assert.equal((await f.read(next)).status, 'away');
});

test('private activity and report expiry are independent and durable; policy changes cannot reveal cached activity', async () => {
  const f = await activityFixture();
  const writer = f.open('sender');
  assert.equal((await writer.confirm({ expectedRevision: 0, mode: 'available', shareLastActivity: true,
    requireCurrent: active })).status, 'confirmed');
  const report = { policyRevision: 1, sequence: 1, observedAtMs: start + 10, expiresAtMs: start + 100,
    status: 'available', lastActivityAtMs: start + 5 };
  f.setNow(start + 10);
  assert.deepEqual(await f.stage(report), { status: 'applied' });
  f.setNow(start + 26);
  assert.deepEqual(await f.read(), { status: 'available', observedAtMs: report.observedAtMs, expiresAtMs: report.expiresAtMs });
  f.setNow(start + 15);
  f.reopen();
  const reopened = await f.acquire('recipient', f.context);
  assert.ok(reopened);
  assert.equal(await f.read(reopened), null, 'observed activity expiry must survive service recreation and rollback');
  f.setNow(start + 100);
  assert.equal(await f.read(reopened), null);
  f.setNow(start + 99);
  f.reopen();
  const afterExpiry = await f.acquire('recipient', f.context);
  assert.ok(afterExpiry);
  assert.equal(await f.read(afterExpiry), null, 'an expired report cannot revive on rollback');
  f.setNow(start + 101);
  assert.equal((await writer.confirm({ expectedRevision: 1, mode: 'available', shareLastActivity: false,
    requireCurrent: active })).status, 'confirmed');
  const next = { ...report, policyRevision: 2, observedAtMs: start + 110, lastActivityAtMs: start + 105, expiresAtMs: start + 180 };
  f.setNow(start + 110);
  assert.equal(await f.read(afterExpiry), null);
  assert.deepEqual(await f.stage(next, { cap: afterExpiry }), { status: 'stale' });
  const noActivity = { ...next };
  delete noActivity.lastActivityAtMs;
  assert.deepEqual(await f.stage(noActivity, { cap: afterExpiry }), { status: 'applied' });
  assert.equal((await f.read(afterExpiry)).status, 'available');
  assert.equal(Object.hasOwn(await f.read(afterExpiry), 'lastActivityAtMs'), false);
  f.setNow(start + 111);
  assert.equal((await writer.confirm({ expectedRevision: 2, mode: 'invisible', shareLastActivity: false,
    requireCurrent: active })).status, 'confirmed');
  assert.equal(await f.read(afterExpiry), null);
  f.setNow(start + 112);
  assert.deepEqual(await f.stage({ ...noActivity, policyRevision: 3, observedAtMs: start + 112 }, { cap: afterExpiry }), { status: 'stale' });
  assert.equal(await f.read(afterExpiry), null);
});

test('publisher aggregates only fresh current-roster reports and applies one confirmed profile-wide mode', async () => {
  const f = await activityFixture();
  const writer = f.open('sender');
  assert.equal((await writer.confirm({ expectedRevision: 0, mode: 'dnd', shareLastActivity: true,
    requireCurrent: active })).status, 'confirmed');
  const remote = { policyRevision: 1, sequence: 1, observedAtMs: start + 10, expiresAtMs: start + 100,
    status: 'offline', lastActivityAtMs: start + 5 };
  const local = { ...remote, expiresAtMs: start + 90, lastActivityAtMs: start + 7 };
  f.setNow(start + 10);
  assert.deepEqual(await f.project(), unavailable);
  assert.deepEqual(await f.stage(remote), { status: 'applied' });
  assert.deepEqual(await f.project(), unavailable, 'a missing publisher observation is not offline');
  assert.deepEqual(await f.project(local), { status: 'offline', lastActivityAtMs: start + 7, expiresAtMs: start + 28 });
  assert.deepEqual(await f.project(local, { capabilities: [] }), unavailable, 'missing route does not shrink the signed roster');
  f.setLease(false);
  assert.deepEqual(await f.project(local), unavailable, 'revoked device evidence cannot establish offline');
  f.setLease(true);
  await assert.rejects(f.project(local, { capabilities: [{ ...f.receiver }] }), { code: 'DM_OWN_PRESENCE_ACTIVITY_INVALID' });
  await assert.rejects(f.project(local, { capabilities: [f.receiver, f.receiver] }), { code: 'DM_OWN_PRESENCE_ACTIVITY_INVALID' });
  const tampered = { ...f.proof, record: { ...f.proof.record, devices: f.proof.record.devices.filter(d => d.deviceId === f.writer.deviceId) } };
  assert.deepEqual(await f.project(local, { roster: tampered }), unavailable);
  f.setNow(start + 12);
  assert.deepEqual(await f.stage({ ...remote, sequence: 2, status: 'available', observedAtMs: start + 12,
    lastActivityAtMs: start + 11 }, { envelopeId: id('a') }), { status: 'applied' });
  assert.deepEqual(await f.project(local), { status: 'dnd', lastActivityAtMs: start + 11, expiresAtMs: start + 32 });
  assert.deepEqual(await f.project({ ...local, status: 'available' }, { capabilities: [] }),
    { status: 'dnd', lastActivityAtMs: start + 7, expiresAtMs: start + 28 });
  f.setNow(start + 33);
  assert.deepEqual(await f.project(local), { status: 'dnd', expiresAtMs: start + 90 });
  f.setNow(start + 34);
  assert.equal((await writer.confirm({ expectedRevision: 1, mode: 'away', shareLastActivity: false,
    requireCurrent: active })).status, 'confirmed');
  f.setNow(start + 35);
  assert.deepEqual(await f.project(local), unavailable, 'previous policy reports are not current');
  const newLocal = { policyRevision: 2, sequence: 1, status: 'available', observedAtMs: start + 35, expiresAtMs: start + 110 };
  assert.deepEqual(await f.project(newLocal), { status: 'away', expiresAtMs: start + 110 });
  f.setNow(start + 36);
  assert.equal((await writer.confirm({ expectedRevision: 2, mode: 'invisible', shareLastActivity: false,
    requireCurrent: active })).status, 'confirmed');
  assert.deepEqual(await f.project(newLocal), unavailable);
});

test('aggregate expiry is durably retired even when only the publisher has a current observation', async () => {
  const f = await activityFixture();
  const writer = f.open('sender');
  assert.equal((await writer.confirm({ expectedRevision: 0, mode: 'available', shareLastActivity: false,
    requireCurrent: active })).status, 'confirmed');
  const local = { policyRevision: 1, sequence: 1, observedAtMs: start + 10, expiresAtMs: start + 80, status: 'available' };
  f.setNow(start + 10);
  assert.deepEqual(await f.project(local, { capabilities: [] }), { status: 'available', expiresAtMs: start + 80 });
  f.setNow(start + 80);
  assert.deepEqual(await f.project(local, { capabilities: [] }), unavailable);
  f.setNow(start + 79);
  f.reopen();
  assert.deepEqual(await f.project(local, { capabilities: [] }), unavailable, 'observed aggregate expiry survives reopening');
});

test('aggregate records every expiry crossed during a protected clock update', async () => {
  const f = await activityFixture();
  const writer = f.open('sender');
  assert.equal((await writer.confirm({ expectedRevision: 0, mode: 'available', shareLastActivity: true,
    requireCurrent: active })).status, 'confirmed');
  const remote = { policyRevision: 1, sequence: 1, observedAtMs: start + 10, expiresAtMs: start + 100,
    status: 'away', lastActivityAtMs: start + 5 };
  const local = { ...remote, status: 'available', expiresAtMs: start + 30 };
  f.setNow(start + 10);
  assert.deepEqual(await f.stage(remote), { status: 'applied' });
  assert.equal((await f.project(local)).status, 'available');
  f.setNow(start + 26);
  f.writerStorage.afterNextPut(() => f.setNow(start + 31));
  assert.deepEqual(await f.project(local), { status: 'away', expiresAtMs: start + 100 });
  f.setNow(start + 29);
  f.reopen();
  const freshCapability = await f.acquire('recipient', f.context);
  assert.ok(freshCapability);
  assert.deepEqual(await f.project(local, { capabilities: [freshCapability] }), unavailable,
    'expiry observed during the first clock write cannot revive after restart');
});

test('an aborted aggregate expiry write cannot revive activity after clock rollback', async () => {
  const f = await activityFixture();
  const writer = f.open('sender');
  await writer.confirm({ expectedRevision: 0, mode: 'available', shareLastActivity: false, requireCurrent: active });
  const local = { policyRevision: 1, sequence: 1, observedAtMs: start + 10, expiresAtMs: start + 80, status: 'available' };
  f.setNow(start + 10);
  assert.equal((await f.project(local, { capabilities: [] })).status, 'available');
  f.setNow(start + 80);
  f.writerStorage.beforeNextCommit(() => { throw new Error('interrupted projection write'); });
  await assert.rejects(f.project(local, { capabilities: [] }), /interrupted projection write/);
  f.setNow(start + 79);
  f.reopen();
  assert.deepEqual(await f.project(local, { capabilities: [] }), unavailable);
  f.reopen();
  assert.deepEqual(await f.project(local, { capabilities: [] }), unavailable);
});

test('aggregate retires stored reports after their route has gone', async () => {
  const f = await activityFixture();
  const writer = f.open('sender');
  assert.equal((await writer.confirm({ expectedRevision: 0, mode: 'available', shareLastActivity: false,
    requireCurrent: active })).status, 'confirmed');
  const remote = { policyRevision: 1, sequence: 1, observedAtMs: start + 10, expiresAtMs: start + 80, status: 'available' };
  f.setNow(start + 10);
  assert.deepEqual(await f.stage(remote), { status: 'applied' });
  assert.deepEqual(await f.project(), { status: 'available', expiresAtMs: start + 80 });
  f.setNow(start + 80);
  assert.deepEqual(await f.project(undefined, { capabilities: [] }), unavailable);
  f.setNow(start + 79);
  f.reopen();
  const capability = await f.acquire('recipient', f.context);
  assert.ok(capability);
  assert.deepEqual(await f.project(undefined, { capabilities: [capability] }), unavailable,
    'a missing route during expiry must not revive the accepted report after restart');
});

test('secondary Paw activity uses confirmed policy, exact action time and a durable sequence across restart', async () => {
  const f = await fixture();
  let replica = f.open('recipient');
  const capture = activityAtMs => replica.recordLocalActivity({ activityAtMs, maxAgeMs: 100, maxActivityAgeMs: 20,
    requireCurrent: active });
  const read = () => f.readerStorage.transaction(tx => replica.readLocalActivityFromTransaction(tx, { requireCurrent: active }));
  assert.deepEqual(await capture(start), unavailable);
  assert.equal(await read(), null);
  f.setNow(start + 5);
  assert.deepEqual(await f.receive(replica, { revision: 1, mode: 'available', shareLastActivity: true }), { status: 'applied' });
  assert.deepEqual(await capture(start + 5), unavailable, 'an action must follow the actual policy confirmation');
  f.setNow(start + 6);
  assert.deepEqual(await capture(start + 7), unavailable, 'a future action is not activity');
  assert.deepEqual(await capture(start + 6), { status: 'recorded', sequence: 1 });
  assert.deepEqual(await capture(start + 6), { status: 'duplicate', sequence: 1 });
  assert.deepEqual(await read(), { policyRevision: 1, sequence: 1, observedAtMs: start + 6,
    expiresAtMs: start + 106, status: 'available', lastActivityAtMs: start + 6 });
  f.setNow(start + 7);
  f.readerStorage.beforeNextCommit(() => f.setAuthorization(false));
  assert.deepEqual(await capture(start + 7), unavailable);
  f.setAuthorization(true);
  assert.equal((await read()).sequence, 1, 'a retired authority cannot commit a newer action');
  f.setNow(start + 26);
  assert.deepEqual(await read(), { policyRevision: 1, sequence: 1, observedAtMs: start + 6,
    expiresAtMs: start + 106, status: 'available' });
  replica = f.open('recipient');
  f.setNow(start + 25);
  assert.equal(await read(), null, 'observed activity expiry survives a restart and clock rollback');
  f.setNow(start + 106);
  assert.equal(await read(), null);
  replica = f.open('recipient');
  f.setNow(start + 105);
  assert.equal(await read(), null, 'expired availability cannot revive');
  f.setNow(start + 107);
  assert.deepEqual(await capture(start + 107), { status: 'recorded', sequence: 2 });
  assert.equal((await read()).observedAtMs, start + 107);
});

test('a rolled-back expiry write cannot re-enable precision or activity in a fresh policy instance', async () => {
  const f = await fixture();
  let replica = f.open('recipient');
  const read = () => f.readerStorage.transaction(tx => replica.readLocalActivityFromTransaction(tx, { requireCurrent: active }));
  assert.deepEqual(await f.receive(replica, { revision: 1, mode: 'available', shareLastActivity: true }), { status: 'applied' });
  f.setNow(start + 6);
  assert.deepEqual(await replica.recordLocalActivity({ activityAtMs: start + 6, maxAgeMs: 100, maxActivityAgeMs: 20,
    requireCurrent: active }), { status: 'recorded', sequence: 1 });
  assert.equal((await read()).lastActivityAtMs, start + 6);

  for (const boundary of [start + 26, start + 106]) {
    f.setNow(boundary);
    f.readerStorage.afterNextPut(() => f.setNow(boundary - 1));
    await assert.rejects(read(), scopeLost, 'the read transaction rolls back when the clock changes after its write');
    replica = f.open('recipient');
    assert.equal(await read(), null, 'the new policy instance refuses rollback while it durably records the known floor');

    // Use a fresh storage identity over the same records to rule out reliance on the process cache.
    const storage = { transaction: f.readerStorage.transaction };
    const restarted = createFriendsOwnPresencePolicy({ storage, profileId: f.context.profileId, deviceId: f.reader.deviceId,
      authorization: f.authorization, requireAuthorizationCurrent: active, clock: f.clock });
    assert.equal(await storage.transaction(tx => restarted.readLocalActivityFromTransaction(tx, { requireCurrent: active })), null);
    f.setNow(boundary);
    const after = await read();
    if (boundary === start + 26) {
      assert.equal(after.status, 'available');
      assert.equal(after.lastActivityAtMs, undefined);
    } else assert.equal(after, null);
  }
});

test('pending, invisible and unshared activity never leak cached local observations', async () => {
  const f = await fixture();
  const replica = f.open('recipient');
  const capture = activityAtMs => replica.recordLocalActivity({ activityAtMs, maxAgeMs: 100, maxActivityAgeMs: 30,
    requireCurrent: active });
  const read = () => f.readerStorage.transaction(tx => replica.readLocalActivityFromTransaction(tx, { requireCurrent: active }));
  assert.deepEqual(await f.receive(replica, { revision: 1, mode: 'available', shareLastActivity: true }), { status: 'applied' });
  f.setNow(start + 10);
  assert.deepEqual(await capture(start + 10), { status: 'recorded', sequence: 1 });
  assert.equal((await read()).lastActivityAtMs, start + 10);
  f.setNow(start + 11);
  const request = { requestId: '4'.repeat(32), expectedRevision: 1, mode: 'invisible', shareLastActivity: false };
  assert.deepEqual(await replica.queueRequest({ input: request, expiresAtMs: start + 20, requireCurrent: active }), { status: 'pending' });
  assert.equal(await read(), null);
  f.setNow(start + 12);
  assert.deepEqual(await capture(start + 12), unavailable);
  f.setNow(start + 21);
  assert.equal(await read(), null, 'expiry of an unconfirmed request does not revive the old observation');
  assert.deepEqual(await capture(start + 12), unavailable, 'delayed action from the pending period is not reportable');
  assert.deepEqual(await capture(start + 21), { status: 'recorded', sequence: 2 });
  f.setNow(start + 22);
  assert.deepEqual(await f.receive(replica, { revision: 2, mode: 'available', shareLastActivity: false }), { status: 'applied' });
  assert.equal(await read(), null);
  f.setNow(start + 23);
  assert.deepEqual(await capture(start + 23), { status: 'recorded', sequence: 3 });
  assert.deepEqual(await read(), { policyRevision: 2, sequence: 3, observedAtMs: start + 23,
    expiresAtMs: start + 123, status: 'available' });
  f.setNow(start + 24);
  assert.deepEqual(await f.receive(replica, { revision: 3, mode: 'invisible', shareLastActivity: false }), { status: 'applied' });
  assert.equal(await read(), null);
  f.setNow(start + 25);
  assert.deepEqual(await capture(start + 25), unavailable);
  assert.equal(await read(), null);
});

// Synthetic delivery adapter: exercises the production queue and commit fences
// without claiming libsignal or native encrypted storage verification.
function syntheticActivityDelivery(storage) {
  return { ...storage, delivery() {
    return { transaction(work, guard) {
      return storage.transaction(tx => work({ ...tx,
        encryptMessage(_address, plaintext) { return Buffer.concat([Buffer.of(2), plaintext]); },
        decryptMessage(_address, ciphertext) { return Buffer.from(ciphertext.subarray(1)); },
      }), guard);
    } };
  } };
}

function syntheticActivityMailbox(context) {
  let packet;
  let submits = [];
  let fetches = 0;
  let acks = 0;
  let loseSubmit = true;
  let loseAck = true;
  let acknowledged = false;
  return {
    sender: { context, role: 'sender', deviceId: context.senderDeviceId, requireCurrent: active,
      async submit(input, { withSend }) {
        await withSend(() => {
          packet = { ...input, ciphertext: Buffer.from(input.ciphertext) };
          acknowledged = false;
          submits.push(packet);
        });
        if (loseSubmit) { loseSubmit = false; return { status: 'retry' }; }
        return { status: 'accepted' };
      } },
    recipient: { context, role: 'recipient', deviceId: context.recipientDeviceId, requireCurrent: active,
      async pending() {
        return { items: packet && !acknowledged ? [{ address: packet.address, expiresAtMs: packet.expiresAtMs,
          routeRevision: packet.routeRevision }] : [], nextCursor: null };
      },
      async fetch(reference, { withSend }) {
        await withSend(() => { fetches++; });
        assert.deepEqual(reference.address, packet.address);
        return { expiresAtMs: packet.expiresAtMs, ciphertext: Buffer.from(packet.ciphertext) };
      },
      async acknowledge(reference, { withSend }) {
        await withSend(() => { acks++; });
        assert.deepEqual(reference.address, packet.address);
        assert.equal(reference.digest, createHash('sha256').update(packet.ciphertext).digest('hex'));
        if (loseAck) { loseAck = false; return { status: 'retry' }; }
        acknowledged = true;
        return { status: 'acknowledged' };
      } },
    get submits() { return submits; },
    get counts() { return [fetches, acks]; },
    reference() { return { address: packet.address, expiresAtMs: packet.expiresAtMs, routeRevision: packet.routeRevision }; },
  };
}

test('private activity lane preserves exact retry, sequence and receipt guards across route change and privacy retirement (synthetic delivery)', async () => {
  const f = await fixture();
  const writer = f.open('sender');
  const replica = f.open('recipient');
  const confirmed = { revision: 1, mode: 'available', shareLastActivity: true };
  const requireCurrent = active;
  // A larger transport activity age must not extend the captured disclosure deadline.
  const limits = { maxAgeMs: 100, maxActivityAgeMs: 50, maxFutureSkewMs: 5 };
  assert.equal((await writer.confirm({ expectedRevision: 0, mode: confirmed.mode, shareLastActivity: true,
    requireCurrent })).status, 'confirmed');
  assert.deepEqual(await f.receive(replica, confirmed), { status: 'applied' });
  const reverse = { ...f.context, senderDeviceId: f.reader.deviceId, recipientDeviceId: f.writer.deviceId, routeRevision: 2 };
  const api = { CiphertextMessageType: { Whisper: 2 } };
  const engine = async (context, role, kind = 'activity') => {
    const policy = role === 'sender' ? f.open('recipient') : f.open('sender');
    const storage = syntheticActivityDelivery(role === 'sender' ? f.readerStorage : f.writerStorage);
    return createDMOwnDeviceSync({ api, storage, clock: f.clock, capability: await f.acquire(role, context),
      presenceChange: { kind, policy, requireCurrent, ...(kind === 'activity' && { limits }) } });
  };
  const projection = async context => {
    const cap = await f.acquire('recipient', context);
    const policy = f.open('sender');
    const state = createFriendsOwnPresenceActivityState({ policy, ...limits });
    return readOwnDeviceSyncAuthority(cap).withCurrent(() => f.writerStorage.transaction(tx =>
      state.readReportFromTransaction(tx, { capability: cap, requireCurrent }), () =>
      state.assertTransportCurrent(cap, requireCurrent, context.expiresAtMs)));
  };
  let sender = await engine(reverse, 'sender');
  let recipient = await engine(reverse, 'recipient');
  assert.equal(await sender.planPresenceActivity(), null);
  f.setNow(start + 10);
  assert.deepEqual(await replica.recordLocalActivity({ activityAtMs: start + 10, maxAgeMs: 100,
    maxActivityAgeMs: 20, requireCurrent }), { status: 'recorded', sequence: 1 });
  const plan = await sender.planPresenceActivity();
  assert.equal(plan.expiresAtMs, start + 30);
  assert.deepEqual(await sender.stagePresenceChange(plan), { status: 'staged', revision: 1 });
  const mailbox = syntheticActivityMailbox(reverse);
  assert.deepEqual(await sender.sendPending({ transport: mailbox.sender }), { status: 'retry' });
  sender = await engine(reverse, 'sender');
  assert.deepEqual(await sender.planPresenceActivity(), plan);
  assert.deepEqual(await sender.stagePresenceChange(plan), { status: 'already-staged', revision: 1 });
  assert.deepEqual(await sender.sendPending({ transport: mailbox.sender }), { status: 'relay-accepted', revision: 1 });
  assert.deepEqual(mailbox.submits[0], mailbox.submits[1], 'retry reuses the same reference and bytes');
  assert.equal(await sender.planPresenceActivity(), null);
  const wrong = await engine(reverse, 'recipient', 'request');
  assert.deepEqual(await wrong.receive({ reference: mailbox.reference(), transport: mailbox.recipient }), { status: 'retry' });
  assert.deepEqual(mailbox.counts, [1, 0], 'another lane cannot acknowledge an activity packet');
  assert.deepEqual(await recipient.receive({ reference: mailbox.reference(), transport: mailbox.recipient }), { status: 'retry' });
  assert.deepEqual(await projection(reverse), { status: 'available', observedAtMs: start + 10,
    expiresAtMs: start + 30, lastActivityAtMs: start + 10 });
  recipient = await engine(reverse, 'recipient');
  assert.deepEqual(await recipient.receive({ reference: mailbox.reference(), transport: mailbox.recipient }),
    { status: 'duplicate', acknowledged: true });
  assert.deepEqual(mailbox.counts, [2, 2], 'lost acknowledgement retries without a new fetch');

  const alternate = { ...reverse, routeRevision: 3 };
  sender = await engine(alternate, 'sender');
  recipient = await engine(alternate, 'recipient');
  const nextPlan = await sender.planPresenceActivity();
  assert.notEqual(nextPlan.operationId, plan.operationId);
  assert.deepEqual(await sender.stagePresenceChange(nextPlan), { status: 'staged', revision: 2 });
  const nextMailbox = syntheticActivityMailbox(alternate);
  assert.deepEqual(await sender.sendPending({ transport: nextMailbox.sender }), { status: 'retry' });
  assert.deepEqual(await sender.sendPending({ transport: nextMailbox.sender }), { status: 'relay-accepted', revision: 2 });
  assert.deepEqual(await recipient.receive({ reference: nextMailbox.reference(), transport: nextMailbox.recipient }), { status: 'retry' });
  assert.deepEqual(await recipient.receive({ reference: nextMailbox.reference(), transport: nextMailbox.recipient }),
    { status: 'duplicate', acknowledged: true });
  assert.equal(JSON.parse(nextMailbox.submits[0].ciphertext.subarray(1)).sequence, 2);
  assert.equal(await projection(reverse), null, 'old route is not the current report');

  f.setNow(start + 31);
  assert.equal(await projection(alternate), null);
  const withoutActivity = await sender.planPresenceActivity();
  assert.equal(withoutActivity.expiresAtMs, start + 110);
  assert.deepEqual(await sender.stagePresenceChange(withoutActivity), { status: 'staged', revision: 3 });
  assert.deepEqual(await sender.sendPending({ transport: nextMailbox.sender }), { status: 'relay-accepted', revision: 3 });
  assert.equal(Object.hasOwn(JSON.parse(nextMailbox.submits.at(-1).ciphertext.subarray(1)), 'lastActivityAtMs'), false);
  assert.deepEqual(await recipient.receive({ reference: nextMailbox.reference(), transport: nextMailbox.recipient }),
    { status: 'applied', acknowledged: true });
  assert.deepEqual(await projection(alternate), { status: 'available', observedAtMs: start + 10, expiresAtMs: start + 110 });

  f.setNow(start + 32);
  assert.equal((await replica.recordLocalActivity({ activityAtMs: start + 32, maxAgeMs: 100,
    maxActivityAgeMs: 20, requireCurrent })).status, 'recorded');
  const retired = await sender.planPresenceActivity();
  assert.deepEqual(await sender.stagePresenceChange(retired), { status: 'staged', revision: 4 });
  const before = nextMailbox.submits.length;
  assert.deepEqual(await replica.queueRequest({ input: { requestId: '4'.repeat(32), expectedRevision: 1,
    mode: 'invisible', shareLastActivity: false }, expiresAtMs: start + 90, requireCurrent }), { status: 'pending' });
  assert.equal(await sender.planPresenceActivity(), null);
  assert.deepEqual(await sender.sendPending({ transport: nextMailbox.sender }), unavailable);
  assert.equal(nextMailbox.submits.length, before, 'a retired observation cannot start a send');
});

test('a newer action permits exact retry only when the original observation is still authorized', async () => {
  const f = await fixture();
  const writer = f.open('sender');
  const replica = f.open('recipient');
  const requireCurrent = active;
  const confirmed = { revision: 1, mode: 'available', shareLastActivity: true };
  assert.equal((await writer.confirm({ expectedRevision: 0, mode: confirmed.mode, shareLastActivity: true,
    requireCurrent })).status, 'confirmed');
  assert.deepEqual(await f.receive(replica, confirmed), { status: 'applied' });
  const context = { ...f.context, senderDeviceId: f.reader.deviceId, recipientDeviceId: f.writer.deviceId, routeRevision: 2 };
  const storage = syntheticActivityDelivery(f.readerStorage);
  const capability = await f.acquire('sender', context);
  const limits = { maxAgeMs: 100, maxActivityAgeMs: 20, maxFutureSkewMs: 5 };
  const createSender = (currentLimits = limits) => createDMOwnDeviceSync({ api: { CiphertextMessageType: { Whisper: 2 } }, storage,
    clock: f.clock, capability, presenceChange: { kind: 'activity', policy: f.open('recipient'), requireCurrent, limits: currentLimits } });
  const capture = offset => replica.recordLocalActivity({ activityAtMs: start + offset,
    maxAgeMs: 100, maxActivityAgeMs: 20, requireCurrent });
  const mailbox = syntheticActivityMailbox(context);
  f.setNow(start + 10);
  await capture(10);
  const original = createSender();
  assert.deepEqual(await original.stagePresenceChange(await original.planPresenceActivity()), { status: 'staged', revision: 1 });
  assert.deepEqual(await original.sendPending({ transport: mailbox.sender }), { status: 'retry' });
  f.setNow(start + 12);
  await capture(12);
  const reopened = createSender();
  const newer = await reopened.planPresenceActivity();
  assert.deepEqual(await reopened.stagePresenceChange(newer), unavailable);
  const narrowed = createSender({ ...limits, maxActivityAgeMs: 10 });
  assert.deepEqual(await narrowed.sendPending({ transport: mailbox.sender }), unavailable);
  assert.equal(mailbox.submits.length, 1, 'a stricter disclosure limit cannot replay the original longer packet');
  assert.deepEqual(await reopened.sendPending({ transport: mailbox.sender }), { status: 'relay-accepted', revision: 1 });
  assert.deepEqual(mailbox.submits[0], mailbox.submits[1]);
  assert.deepEqual(await reopened.stagePresenceChange(newer), { status: 'staged', revision: 2 });
  assert.deepEqual(await reopened.sendPending({ transport: mailbox.sender }), { status: 'relay-accepted', revision: 2 });

  f.setNow(start + 14);
  await capture(14);
  assert.deepEqual(await reopened.stagePresenceChange(await reopened.planPresenceActivity()), { status: 'staged', revision: 3 });
  f.setNow(start + 15);
  assert.deepEqual(await replica.queueRequest({ input: { requestId: '4'.repeat(32), expectedRevision: 1,
    mode: 'invisible', shareLastActivity: false }, expiresAtMs: start + 19, requireCurrent }), { status: 'pending' });
  assert.deepEqual(await reopened.sendPending({ transport: mailbox.sender }), unavailable);
  f.setNow(start + 20);
  assert.deepEqual(await capture(20), { status: 'recorded', sequence: 4 });
  const afterPrivacyRequest = createSender();
  const fresh = await afterPrivacyRequest.planPresenceActivity();
  assert.ok(fresh, 'the expired request permits a new action under the unchanged confirmed policy');
  const wireAttempts = mailbox.submits.length;
  assert.deepEqual(await afterPrivacyRequest.sendPending({ transport: mailbox.sender }), unavailable);
  assert.equal(mailbox.submits.length, wireAttempts, 'the fresh action cannot authorize the retired ciphertext');
  f.setNow(start + 34);
  assert.deepEqual(await afterPrivacyRequest.stagePresenceChange(fresh), { status: 'staged', revision: 4 });
  assert.deepEqual(await afterPrivacyRequest.sendPending({ transport: mailbox.sender }), { status: 'relay-accepted', revision: 4 });

  f.setNow(start + 36);
  await capture(36);
  assert.deepEqual(await afterPrivacyRequest.stagePresenceChange(await afterPrivacyRequest.planPresenceActivity()),
    { status: 'staged', revision: 5 });
  f.setNow(start + 38);
  await capture(38);
  f.setNow(start + 56);
  assert.deepEqual(await afterPrivacyRequest.sendPending({ transport: mailbox.sender }), unavailable);
  f.setNow(start + 55);
  const afterRollback = createSender();
  assert.equal(await afterRollback.planPresenceActivity(), null);
  assert.deepEqual(await afterRollback.sendPending({ transport: mailbox.sender }), unavailable);
  assert.equal(mailbox.submits.length, wireAttempts + 1, 'a persisted expiry cannot revive after restart');
  f.setNow(start + 57);
  assert.deepEqual(await afterRollback.stagePresenceChange(await afterRollback.planPresenceActivity()), { status: 'staged', revision: 6 });
  f.setNow(start + 55);
  assert.deepEqual(await createSender().sendPending({ transport: mailbox.sender }), unavailable,
    'a replacement inherits the observed clock floor');
  f.setNow(start + 57);
  let arrived = false;
  const delayed = { ...mailbox.sender, async submit(_input, { withSend }) {
    arrived = true;
    f.setNow(start + 58);
    await withSend(() => { throw new Error('an expired action reached the wire'); });
  } };
  assert.deepEqual(await createSender().sendPending({ transport: delayed }), unavailable);
  assert.equal(arrived, true);
  f.setNow(start + 57);
  assert.deepEqual(await createSender().sendPending({ transport: mailbox.sender }), unavailable,
    'expiry first observed at the transport handoff is durable');
});

test('own activity expiry is durable across the Relay deadline and a rolled-back local writer', async () => {
  for (const boundary of ['before submit', 'during transport handoff', 'rolled-back send read', 'rolled-back plan read']) {
    const f = await fixture();
    const deadline = start + 30;
    const rollback = boundary === 'rolled-back send read' || boundary === 'rolled-back plan read';
    const context = { ...f.context, senderDeviceId: f.reader.deviceId, recipientDeviceId: f.writer.deviceId,
      routeRevision: 2, expiresAtMs: rollback ? start + 45 : deadline };
    const limits = { maxAgeMs: 100, maxActivityAgeMs: 20, maxFutureSkewMs: 5 };
    const storage = syntheticActivityDelivery(f.readerStorage);
    const createSender = async () => createDMOwnDeviceSync({ api: { CiphertextMessageType: { Whisper: 2 } }, storage,
      clock: f.clock, capability: await f.acquire('sender', context),
      presenceChange: { kind: 'activity', policy: f.open('recipient'), requireCurrent: active, limits } });
    const mailbox = syntheticActivityMailbox(context);
    const replica = f.open('recipient');
    assert.deepEqual(await f.receive(replica, { revision: 1, mode: 'available', shareLastActivity: true }), { status: 'applied' });
    f.setNow(start + 10);
    assert.deepEqual(await replica.recordLocalActivity({ activityAtMs: start + 10, maxAgeMs: limits.maxAgeMs,
      maxActivityAgeMs: limits.maxActivityAgeMs, requireCurrent: active }), { status: 'recorded', sequence: 1 });
    const sender = await createSender();
    const plan = await sender.planPresenceActivity();
    assert.equal(plan.expiresAtMs, deadline);
    assert.deepEqual(await sender.stagePresenceChange(plan), { status: 'staged', revision: 1 });

    let enteredTransport = false;
    let startedSend = false;
    const transport = { ...mailbox.sender, requireCurrent: () => f.clock() < context.expiresAtMs,
      async submit(_input, { withSend }) {
        enteredTransport = true;
        f.setNow(deadline);
        await withSend(() => { startedSend = true; });
      } };
    f.setNow(boundary === 'during transport handoff' ? deadline - 1 : deadline);
    if (rollback) f.readerStorage.beforeNextCommit(() => f.setNow(deadline - 1));
    if (boundary === 'rolled-back plan read') assert.equal(await sender.planPresenceActivity(), null);
    else assert.deepEqual(await sender.sendPending({ transport }), unavailable);
    assert.equal(enteredTransport, boundary === 'during transport handoff');
    assert.equal(startedSend, false);

    f.setNow(deadline - 1);
    const reopened = await createSender();
    assert.equal(await reopened.planPresenceActivity(), null);
    assert.deepEqual(await reopened.sendPending({ transport: mailbox.sender }), unavailable);
    assert.equal(mailbox.submits.length, 0, `clock rollback cannot revive ciphertext at ${boundary}`);
  }
});

test('explicit activity opt-in captures trusted Paw action and dispatches it to the designated publisher (synthetic delivery)', async () => {
  const f = await fixture();
  const limits = { maxAgeMs: 100, maxActivityAgeMs: 20, maxFutureSkewMs: 5 };
  const reverse = { ...f.context, senderDeviceId: f.reader.deviceId, recipientDeviceId: f.writer.deviceId, routeRevision: 2 };
  const fields = { version: 1, profileId: f.context.profileId, writerDeviceId: f.writer.deviceId,
    rosterHead: f.context.rosterHead, epoch: 1, previous: null, minimumRevision: 0, validFromMs: start - 1,
    validUntilMs: start + 3000 };
  const publisherProof = { ...fields, signature: sign(null, presencePublisherFrame(fields), f.root.privateKey).toString('base64url') };
  const signal = new AbortController().signal;
  let live = true;
  let wakes = 0;
  const contactWakes = [];
  const requireCurrent = () => live;
  const api = { CiphertextMessageType: { Whisper: 2 } };
  const replicaStorage = syntheticActivityDelivery(f.readerStorage);
  const publisherStorage = syntheticActivityDelivery(f.writerStorage);
  const scope = (device, storage) => ({ profileId: f.context.profileId, deviceId: device.deviceId, storage, signal, requireCurrent });
  const readerScope = scope(f.reader, replicaStorage), writerScope = scope(f.writer, publisherStorage);
  const provider = (device, enabled) => createFriendsOwnPresenceProvider({
    identity: { get: () => ({ profileId: f.context.profileId, profileKey: f.root.deviceKey }) },
    devices: { get: () => ({ profileId: f.context.profileId, deviceId: device.deviceId, deviceKey: device.deviceKey }) },
    rosters: f.rosters, withAccess: async () => null, readPublisherProof: async () => publisherProof,
    requestTTL: 100, clock: f.clock, onQueued: () => { wakes++; },
    ...(enabled && { activityReports: limits, onActivityCommitted: profileId => contactWakes.push({ device, profileId }) }),
  });
  const readerProvider = provider(f.reader, true), writerProvider = provider(f.writer, true);
  const disabled = provider(f.reader, false);
  assert.equal(disabled.recordPawActivity, undefined);
  const readerPolicy = (await readerProvider.openPresence(readerScope)).policy;
  const writerPolicy = (await writerProvider.openPresence(writerScope)).policy;
  assert.equal((await writerPolicy.confirm({ expectedRevision: 0, mode: 'available', shareLastActivity: true,
    requireCurrent })).status, 'confirmed');
  assert.deepEqual(await f.receive(readerPolicy, { revision: 1, mode: 'available', shareLastActivity: true }), { status: 'applied' });
  assert.equal(await readerProvider.recordPawActivity(readerScope, start), false);
  f.setNow(start + 10);
  live = false;
  assert.equal(await readerProvider.recordPawActivity(readerScope, start + 10), false);
  live = true;
  assert.equal(await readerProvider.recordPawActivity(readerScope, start + 10), true);
  assert.equal(await readerProvider.recordPawActivity(readerScope, start + 10), false, 'duplicate action does not wake the worker');
  assert.equal(wakes, 1);
  assert.deepEqual(contactWakes, [], 'a non-publisher does not wake public contact publication for its local action');

  const mailbox = syntheticActivityMailbox(reverse);
  const [forwardSend, forwardReceive, reverseSend, reverseReceive] = await Promise.all([
    f.acquire('sender', f.context), f.acquire('recipient', f.context),
    f.acquire('sender', reverse), f.acquire('recipient', reverse),
  ]);
  assert.ok(forwardSend && forwardReceive && reverseSend && reverseReceive);
  const senderProgress = {}, receiverProgress = {};
  const runReplica = (selected = readerProvider) => dispatchFriendsOwnPresence({ api, storage: replicaStorage, provider: selected,
    forward: forwardReceive, reverse: reverseSend, signal, requireCurrent, clock: f.clock, progress: senderProgress,
    openTransport: async capability => capability === reverseSend ? mailbox.sender : null });
  const runPublisher = (inbound = mailbox.recipient) => dispatchFriendsOwnPresence({ api, storage: publisherStorage, provider: writerProvider,
    forward: forwardSend, reverse: reverseReceive, signal, requireCurrent, clock: f.clock, progress: receiverProgress,
    openTransport: async capability => capability === reverseReceive ? inbound : null });
  await runReplica(disabled);
  assert.equal(mailbox.submits.length, 0, 'old provider configuration must not activate activity delivery');
  await runReplica();
  await runReplica();
  assert.equal(mailbox.submits.length, 2);
  assert.deepEqual(mailbox.submits[0], mailbox.submits[1]);
  await runPublisher();
  assert.deepEqual(mailbox.counts, [2, 1], 'the first acknowledgement reply is lost');
  assert.deepEqual(contactWakes, [{ device: f.writer, profileId: f.context.profileId }],
    'a committed private observation wakes the publisher even if the acknowledgement is lost');
  await runPublisher();
  assert.deepEqual(contactWakes, [{ device: f.writer, profileId: f.context.profileId }],
    'an exact receipt retry does not schedule another public pulse');
  assert.ok(receiverProgress.activity && receiverProgress.activity !== receiverProgress);
  const opened = await writerProvider.openPresence(writerScope);
  const state = createFriendsOwnPresenceActivityState({ policy: opened.policy, ...limits });
  const report = await readOwnDeviceSyncAuthority(reverseReceive).withCurrent(() => publisherStorage.transaction(tx =>
    state.readReportFromTransaction(tx, { capability: reverseReceive, requireCurrent }), () =>
    state.assertTransportCurrent(reverseReceive, requireCurrent, reverse.expiresAtMs)));
  assert.deepEqual(report, { status: 'available', observedAtMs: start + 10, expiresAtMs: start + 30, lastActivityAtMs: start + 10 });
  await runReplica();
  assert.equal(mailbox.submits.length, 2, 'already accepted observation is not republished on polling');
  f.setNow(start + 11);
  assert.equal(await writerProvider.recordPawActivity(writerScope, start + 11), true);
  assert.deepEqual(contactWakes, Array.from({ length: 2 }, () => ({ device: f.writer, profileId: f.context.profileId })),
    'the publisher also wakes contact publication for its own new local action');

  const reference = mailbox.reference();
  const oldItems = Array.from({ length: 9 }, (_, index) => ({ ...reference,
    address: { ...reference.address, envelopeId: createHash('sha256').update('pending-' + index).digest('hex') } }));
  const oldCursor = createHash('sha256').update('old-channel-cursor').digest('hex');
  let oldFetches = 0;
  await runPublisher({ ...mailbox.recipient,
    async pending() { return { items: oldItems, nextCursor: oldCursor }; },
    async fetch(_reference, { withSend }) { await withSend(() => { oldFetches++; }); return null; },
  });
  assert.equal(oldFetches, 16, 'both generic lanes stop at the bound, leaving buffered references and a cursor');

  const newCursors = [];
  let staleFetches = 0;
  await runPublisher({ ...mailbox.recipient,
    async pending(cursor) { newCursors.push(cursor); return { items: [], nextCursor: null }; },
    async fetch() { staleFetches++; },
  });
  assert.deepEqual(newCursors, [null, null], 'the same authority on a replacement transport starts both scans at the beginning');
  assert.equal(staleFetches, 0, 'old transport references never reach the replacement transport');
});

test('only the assigned author explicitly confirms locally and its policy is durable before Relay', async () => {
  const environment = await fixture();
  const writer = environment.open('sender');
  const reader = environment.open('recipient');
  const chosen = { expectedRevision: 0, mode: 'invisible', shareLastActivity: false };
  const selected = value => value.expectedRevision === 0 && value.mode === 'invisible' && value.shareLastActivity === false;
  const confirm = (state, requireCurrent = selected, input = chosen) => state.confirm({ ...input, requireCurrent });
  assert.deepEqual(await confirm(reader), unavailable);
  assert.deepEqual(await confirm(writer, () => false), unavailable);
  environment.setLease(false);
  const confirmed = { status: 'confirmed', policy: { revision: 1, mode: 'invisible', shareLastActivity: false } };
  assert.deepEqual(await confirm(writer), confirmed);
  assert.deepEqual(await confirm(writer), confirmed, 'lost confirmation returns same exact policy');
  assert.deepEqual(await confirm(writer, active, { ...chosen, mode: 'away' }), unavailable);
  const reopen = environment.open('sender');
  assert.deepEqual(await reopen.readConfirmed({ requireCurrent: active }), confirmed);
  const changed = { expectedRevision: 1, mode: 'dnd', shareLastActivity: true };
  environment.writerStorage.beforeNextCommit(() => environment.setAuthorization(false));
  assert.deepEqual(await confirm(reopen, active, changed), unavailable);
  environment.setAuthorization(true);
  assert.deepEqual(await environment.open('sender').readConfirmed({ requireCurrent: active }), confirmed);
  const upgraded = environment.open('sender', { ...environment.authorization, authorizationRevision: 2, minimumRevision: 3 });
  assert.deepEqual(await confirm(upgraded, active, changed), unavailable, 'new authorization cannot invent a missing floor');
});

test('author request is directional, bounded to the current assignment and cannot commit after its deadline', async () => {
  const environment = await fixture();
  const { authorization, context } = environment;
  const writer = environment.open('sender');
  const reader = environment.open('recipient');
  const reverse = { ...context, senderDeviceId: context.recipientDeviceId, recipientDeviceId: context.senderDeviceId, routeRevision: 2 };
  const capability = await environment.acquire('recipient', reverse);
  assert.ok(capability);
  const reference = { routeRevision: reverse.routeRevision, expiresAtMs: start + 75,
    address: { senderProfileId: context.profileId, recipientProfileId: context.profileId,
      senderDeviceId: reverse.senderDeviceId, recipientDeviceId: reverse.recipientDeviceId, envelopeId: id('9') } };
  const request = { requestId: '4'.repeat(32), expectedRevision: 0, mode: 'dnd', shareLastActivity: false };
  const selection = { requesterId: reverse.senderDeviceId, requestId: request.requestId, requireCurrent: active };
  assert.throws(() => encodeOwnPresenceRequestEnvelope(context, authorization, environment.referenceFor(), request), invalid);
  assert.deepEqual(await reader.queueRequest({ input: request, expiresAtMs: reference.expiresAtMs, requireCurrent: active }), { status: 'pending' });
  assert.deepEqual(await writer.confirmPending(selection), unavailable);
  const plaintext = encodeOwnPresenceRequestEnvelope(reverse, authorization, reference, request);
  try {
    const accept = input => environment.writerStorage.transaction(tx => writer.stageReceivedRequest(tx,
      { capability: input, reference, plaintext, requireCurrent: active }), () =>
      writer.assertRequestTransportCurrent(input, 'recipient', active, reference.expiresAtMs));
    await assert.rejects(accept({ ...capability }), scopeLost);
    environment.writerStorage.beforeNextCommit(() => environment.setAuthorization(false));
    await assert.rejects(accept(capability), scopeLost);
    environment.setAuthorization(true);
    assert.deepEqual(await writer.readPending(selection), unavailable);
    assert.deepEqual(await accept(capability), { status: 'pending' });
    assert.deepEqual(await accept(capability), { status: 'duplicate' });
    environment.writerStorage.beforeNextCommit(() => environment.setNow(reference.expiresAtMs));
    assert.deepEqual(await writer.confirmPending(selection), unavailable);
    assert.deepEqual(await writer.readConfirmed({ requireCurrent: active }), unavailable);
    assert.deepEqual(await writer.readPending(selection), unavailable);
  } finally { plaintext.fill(0); }
});

test('recipient commits monotonically with the same own-device roster and handles loss, revocation and fork safely', async () => {
  const environment = await fixture();
  const reader = environment.open('recipient');
  const policy = { revision: 2, mode: 'away', shareLastActivity: false };
  const seen = { status: 'confirmed', policy };
  const read = state => state.readConfirmed({ requireCurrent: active });
  await assert.rejects(environment.receive(reader, policy, { capability: { ...environment.readerCapability } }), scopeLost);
  environment.readerStorage.beforeNextCommit(() => environment.setLease(false));
  await assert.rejects(environment.receive(reader, policy), scopeLost);
  environment.setLease(true);
  assert.deepEqual(await read(reader), unavailable);
  environment.setNow(start + 1);
  assert.deepEqual(await environment.receive(reader, policy), { status: 'applied' });
  assert.deepEqual(await read(environment.open('recipient')), seen);
  const secondRoute = { ...environment.context, route: { ...environment.context.route, relayId: id('a') }, routeRevision: 10 };
  const alternate = await environment.acquire('recipient', secondRoute);
  const path = { capability: alternate, reference: environment.referenceFor(secondRoute) };
  assert.deepEqual(await environment.receive(reader, policy, path), { status: 'duplicate' });
  assert.deepEqual(await environment.receive(reader, { ...policy, revision: 1 }), { status: 'stale' });
  const newAuthorization = { ...environment.authorization, authorizationRevision: 2, authorizationId: id('b') };
  const rebound = environment.open('recipient', newAuthorization);
  assert.deepEqual(await read(rebound), unavailable);
  assert.deepEqual(await environment.receive(rebound, policy), { status: 'stale' });
  const revision = { revision: 5, mode: 'invisible', shareLastActivity: false };
  assert.deepEqual(await environment.receive(rebound, revision), { status: 'applied' });
  assert.deepEqual(await read(reader), unavailable, 'lower authorization revision cannot reveal the new policy');
  await assert.rejects(environment.receive(reader, { ...revision, revision: 6 }), scopeLost);
  environment.setNow(start);
  assert.deepEqual(await read(environment.open('recipient', newAuthorization)), unavailable, 'durable clock floor is not reset on reopen');
  environment.setNow(start + 2);
  assert.deepEqual(await read(rebound), { status: 'confirmed', policy: revision });
  assert.deepEqual(await environment.receive(rebound, { ...revision, mode: 'available' }), { status: 'quarantined' });
  assert.deepEqual(await read(environment.open('recipient', newAuthorization)), { status: 'quarantined' });
  assert.deepEqual(await environment.receive(rebound, { ...revision, revision: 6 }), { status: 'quarantined' });
});
