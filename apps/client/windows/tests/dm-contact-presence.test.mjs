import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { mkdtemp, rm, rmdir } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { friendsRosterRecordFrame, friendsRosterWriterFrame } from '../../../../shared/friends-device-roster.mjs';
import { DMTransactionalState } from '../electron/dm-transactional-state.cjs';
import { readSignedRosterDevice } from '../electron/dm-roster-reader.cjs';
import { friendsProfileIdForRoot } from '../electron/friends-root-public.cjs';
import { createDMProfileReceiver, readDMProfileEnvelopeRecord } from '../electron/dm-profile-receive.cjs';
import { encodeDMProfileEnvelope, decodeDMProfileEnvelope } from '../electron/dm-profile-envelope.cjs';
import { encodeContactPresence, readContactPresence } from '../electron/presence/dm-contact-presence-envelope.cjs';
import { createContactPresenceState } from '../electron/presence/dm-contact-presence-state.cjs';
import { encodePresencePublisherPredecessors, presencePublisherFrame, readSignedPresencePublisher,
  verifyPresencePublisherChain } from '../electron/presence/friends-presence-publisher.cjs';

const id = value => value.toString(16).padStart(64, '0');
const start = 1_800_000_000_000;
const binding = { originAuthorization: id(1), recipientAuthorization: id(2), maxPayloadBytes: 16 * 1024 };

function ed25519() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const key = publicKey.export({ format: 'jwk' }).x;
  return { privateKey, key, deviceId: createHash('sha256').update(Buffer.from(key, 'base64url')).digest('hex') };
}

function source() {
  const root = ed25519(), writer = ed25519();
  const profileKey = root.key;
  const profileId = friendsProfileIdForRoot(profileKey);
  const approval = { writerDevice: writer.deviceId, writerKey: writer.key, afterRevision: 0, afterDigest: null,
    formerAuthority: null, validUntilMs: start + 120_000 };
  const frame = friendsRosterWriterFrame(profileKey, approval);
  const signature = sign(null, frame, root.privateKey);
  approval.signature = signature.toString('base64url');
  const authority = createHash('sha256').update(frame).update(signature).digest('hex');
  const record = { revision: 1, predecessor: null, expiresAtMs: start + 90_000,
    devices: [{ deviceId: writer.deviceId, deviceKey: writer.key }] };
  record.signature = sign(null, friendsRosterRecordFrame(profileKey, authority, record), writer.privateKey).toString('base64url');
  const roster = { version: 2, root: profileKey, approval, record };
  const { rosterHead } = readSignedRosterDevice({ pinnedRoot: profileKey, proof: roster, deviceId: writer.deviceId, nowMs: start });
  const fields = { version: 1, profileId, writerDeviceId: writer.deviceId, rosterHead, epoch: 1, previous: null,
    minimumRevision: 1, validFromMs: start - 100, validUntilMs: start + 80_000 };
  const signed = overrides => {
    const body = { ...fields, ...overrides };
    return { ...body, signature: sign(null, presencePublisherFrame(body), root.privateKey).toString('base64url') };
  };
  return { profileId, profileKey, writer, roster, signed };
}

function memory() {
  const records = new Map();
  return () => {
    let staging;
    return {
      begin() { staging = new Map(records); },
      commit() { records.clear(); for (const [key, value] of staging) records.set(key, value); },
      rollback() { staging = undefined; },
      get(key) { const data = staging.get(key); return data ? Buffer.from(data) : null; },
      put(key, value) { staging.set(key, Buffer.from(value)); },
      remove(key) { staging.delete(key); },
      close() {},
    };
  };
}

async function proveContactPresence(open) {
  const publisher = source();
  let at = start;
  let afterVerify;
  let friendshipEpoch = 5;
  let consent = binding;
  let live = true;
  let storage = new DMTransactionalState(open('initialize'), id(3));
  const scope = { profileId: id(3), deviceId: id(4), peerId: publisher.profileId, peerDeviceId: publisher.writer.deviceId };
  const contactPresence = createContactPresenceState({ clock: () => at, verifyPublisher({ publisherProofs, peerId, peerDeviceId, nowMs }) {
    if (peerId !== publisher.profileId || peerDeviceId !== publisher.writer.deviceId) return null;
    const verified = verifyPresencePublisherChain({ proofs: publisherProofs, profileKey: publisher.profileKey, roster: publisher.roster, nowMs });
    const advance = afterVerify;
    afterVerify = undefined;
    advance?.();
    return verified;
  } });
  const receiver = () => createDMProfileReceiver({ profileId: scope.profileId, deviceId: scope.deviceId, storage, contactPresence,
    requireCurrent: () => live, authorizePeer: ({ scope: asked }) =>
      asked.peerId === scope.peerId ? { ...consent, friendshipEpoch } : null });
  const read = () => storage.transaction(tx => receiver().readPresenceFromTransaction(tx, scope));
  const address = serial => ({ envelopeId: id(serial), senderProfileId: scope.peerId, senderDeviceId: scope.peerDeviceId,
    recipientProfileId: scope.profileId, recipientDeviceId: scope.deviceId });
  const canonicalProof = publisher.signed();
  const pulse = extra => ({ publisherProofs: [canonicalProof], policyRevision: 1, mode: 'available', shareLastActivity: true,
    lastActivityAtMs: start - 400, observedAtMs: start, expiresAtMs: start + 60_000, ...extra });
  const send = async (serial, presence, guard) => {
    const target = address(serial);
    const plaintext = encodeContactPresence(target, { revision: serial, presence }, consent);
    try { return await storage.transaction(tx => receiver().stage(tx, target, plaintext, id(serial)), guard); }
    finally { plaintext.fill(0); }
  };
  try {
    assert.equal(await read(), null);
    assert.throws(() => readContactPresence(pulse({ mode: 'invisible' })), { code: 'DM_CONTACT_PRESENCE_INVALID' });
    assert.throws(() => readContactPresence(pulse({ shareLastActivity: false })), { code: 'DM_CONTACT_PRESENCE_INVALID' });
    const v2 = encodeContactPresence(address(20), { revision: 1, presence: pulse() }, binding);
    assert.throws(() => decodeDMProfileEnvelope(address(20), v2, binding), { code: 'DM_PROFILE_ENVELOPE_INVALID' });
    v2.fill(0);
    const legacy = encodeDMProfileEnvelope(address(30), { revision: 1,
      details: { nickname: 'Contact', bio: '', customStatus: '', avatar: null } }, binding);
    await storage.transaction(tx => receiver().stage(tx, address(30), legacy, id(30)));
    legacy.fill(0);
    assert.deepEqual(await send(7, pulse()), { kind: 'friends-profile', status: 'applied', duplicate: false, contactPresenceChanged: true });
    assert.deepEqual(await read(), { mode: 'available', lastActivityAtMs: start - 400, expiresAtMs: start + 60_000 });
    assert.deepEqual(await receiver().read(scope), { revision: 1, details: { nickname: 'Contact', bio: '', customStatus: '', avatar: null } });

    at += 1000;
    const optedOut = pulse({ policyRevision: 2, mode: 'dnd', shareLastActivity: false, lastActivityAtMs: null,
      observedAtMs: at, expiresAtMs: at + 1000 });
    await assert.rejects(send(8, optedOut, () => { throw new Error('test failed commit'); }), /test failed commit/);
    assert.deepEqual(await read(), { mode: 'available', lastActivityAtMs: start - 400, expiresAtMs: start + 60_000 });
    const badProof = { ...canonicalProof, signature: Buffer.alloc(64, 1).toString('base64url') };
    await assert.rejects(send(9, { ...optedOut, publisherProofs: [badProof] }), { code: 'DM_CONTACT_PRESENCE_INVALID' });
    assert.equal(await storage.transaction(tx => readDMProfileEnvelopeRecord(tx, address(9))), null);

    at += 1500;
    assert.equal((await send(10, optedOut)).contactPresenceChanged, true);
    assert.equal(await read(), null, 'an authenticated late opt-out hides activity without extending its own lease');
    assert.equal((await send(11, pulse({ observedAtMs: at, expiresAtMs: at + 5000 }))).status, 'stale');
    assert.equal(await read(), null);
    const fresh = { ...optedOut, observedAtMs: at, expiresAtMs: at + 1000 };
    assert.equal((await send(12, fresh)).contactPresenceChanged, true);
    assert.deepEqual(await read(), { mode: 'dnd', lastActivityAtMs: null, expiresAtMs: fresh.expiresAtMs });
    const marker = await storage.transaction(tx => readDMProfileEnvelopeRecord(tx, address(12)));
    try {
      assert.deepEqual(await storage.transaction(tx => receiver().retry(tx, address(12), marker, id(12))),
        { kind: 'friends-profile', status: 'duplicate', duplicate: true });
    } finally { marker.fill(0); }
    at = fresh.expiresAtMs - 1;
    afterVerify = () => { at = fresh.expiresAtMs - 2; };
    assert.equal(await read(), null, 'clock rollback during publisher verification cannot reveal presence');
    at = fresh.expiresAtMs - 1;
    afterVerify = () => { at = fresh.expiresAtMs; };
    assert.equal(await read(), null, 'expiry during publisher verification cannot reveal presence');
    await storage.close();
    storage = new DMTransactionalState(open('open'), id(3));
    at--;
    assert.equal(await read(), null, 'observed expiry remains closed after reopen and clock rollback');
    const history = [readSignedPresencePublisher(canonicalProof, publisher.profileKey)];
    for (let epoch = 2; epoch <= 16; epoch++) {
      const prior = history.at(-1);
      const validFromMs = prior.proof.validUntilMs;
      const next = publisher.signed({ epoch, previous: prior.digest, validFromMs, validUntilMs: validFromMs + 100 });
      history.push(readSignedPresencePublisher(next, publisher.profileKey));
    }
    at = history.at(-1).proof.validUntilMs;
    const compact = publisher.signed({ version: 2, epoch: 17, previous: history.at(-1).digest,
      validFromMs: at, validUntilMs: at + 1500, priorDigests: encodePresencePublisherPredecessors(history) });
    const renewed = pulse({ publisherProofs: [compact], mode: 'away', shareLastActivity: false,
      lastActivityAtMs: null, observedAtMs: at, expiresAtMs: at + 1000 });
    assert.equal((await send(13, renewed)).status, 'stale', 'a signed successor cannot lower the observed policy revision');
    assert.equal(await read(), null);
    assert.equal((await send(14, { ...renewed, policyRevision: 3 })).contactPresenceChanged, true);
    assert.deepEqual(await read(), { mode: 'away', lastActivityAtMs: null, expiresAtMs: at + 1000 });

    at += 100;
    const received = { ...renewed, policyRevision: 4, mode: 'available', shareLastActivity: true,
      lastActivityAtMs: at, observedAtMs: at, expiresAtMs: at + 100 };
    afterVerify = () => { at--; };
    await assert.rejects(send(15, received), { code: 'DM_CONTACT_PRESENCE_INVALID' });
    assert.equal(await storage.transaction(tx => readDMProfileEnvelopeRecord(tx, address(15))), null);
    assert.deepEqual(await read(), { mode: 'away', lastActivityAtMs: null, expiresAtMs: renewed.expiresAtMs });
    at = received.expiresAtMs - 1;
    afterVerify = () => { at = received.expiresAtMs; };
    assert.equal((await send(16, received)).contactPresenceChanged, true);
    await storage.close();
    storage = new DMTransactionalState(open('open'), id(3));
    at--;
    assert.equal(await read(), null, 'expiry observed during receive remains closed after reopen and rollback');

    at = received.expiresAtMs + 1;
    const reconnected = { ...received, policyRevision: 5, observedAtMs: at, expiresAtMs: at + 100 };
    friendshipEpoch++;
    assert.equal(await read(), null, 'an old observation is not visible in the new friendship');
    await assert.rejects(send(17, reconnected), { code: 'DM_CONTACT_PRESENCE_INVALID' });
    assert.equal(await storage.transaction(tx => readDMProfileEnvelopeRecord(tx, address(17))), null);
    consent = { ...binding, originAuthorization: id(40), recipientAuthorization: id(41) };
    assert.equal((await send(18, reconnected)).contactPresenceChanged, true);
    assert.deepEqual(await read(), { mode: 'available', lastActivityAtMs: received.lastActivityAtMs, expiresAtMs: reconnected.expiresAtMs });

    const activeScope = { ...scope, ...consent, friendshipEpoch, requireCurrent: () => live };
    const retire = (observation, observedAt, input = activeScope, guard) =>
      storage.transaction(tx => contactPresence.retire(tx, input, observation, observedAt), guard);
    const original = await read();
    assert.equal(await retire({ ...original }, original.expiresAtMs), false, 'unverified projection is not a storage witness');
    assert.equal(await retire(original, original.expiresAtMs - 1), false, 'a valid pulse cannot retire early');
    assert.equal(await retire(original, original.expiresAtMs, { ...activeScope, friendshipEpoch: friendshipEpoch + 1 }), false,
      'an observation from a previous friendship cannot affect the current binding');
    const replacement = { ...reconnected, observedAtMs: ++at, lastActivityAtMs: at };
    assert.equal((await send(22, replacement)).contactPresenceChanged, true);
    assert.equal(await retire(original, original.expiresAtMs), false, 'a newer observation can share the previous signed deadline');
    const pending = await read();
    assert.equal(pending.lastActivityAtMs, replacement.lastActivityAtMs);
    const observedExpiry = pending.expiresAtMs;
    await assert.rejects(retire(pending, observedExpiry, activeScope, () => { throw Error('retirement commit interrupted'); }),
      /retirement commit interrupted/);
    assert.deepEqual(await read(), pending, 'an interrupted retirement leaves the exact current row intact for retry');
    assert.equal(await retire(pending, observedExpiry), true, 'trusted later projection can record expiry after a clock rollback');
    await storage.close();
    storage = new DMTransactionalState(open('open'), id(3));
    assert.equal(await read(), null, 'IPC-observed expiry cannot revive after reopen and clock rollback');

    friendshipEpoch--;
    consent = binding;
    assert.equal(await read(), null, 'previous friendship cannot revive the new observation');
    await assert.rejects(send(19, reconnected), { code: 'DM_CONTACT_PRESENCE_INVALID' });
    live = false;
    await assert.rejects(read(), { code: 'DM_PROFILE_RECEIVE_INVALID' });
  } finally { await storage.close(); }
}

test('authenticated presence pulses protect a later opt-out without changing the existing profile', async () => {
  await proveContactPresence(memory());
});

const nativePath = process.env.PAWTALK_TEST_DM_STORAGE_NATIVE;
test('native SQLCipher preserves contact privacy and the expiry floor across reopen', { skip: !nativePath }, async () => {
  const native = createRequire(import.meta.url)(nativePath);
  const directory = await mkdtemp(join(tmpdir(), 'pawtalk-contact-presence-'));
  const file = join(directory, 'friends.db');
  try { await proveContactPresence(mode => native.open(file, Buffer.alloc(32, 25), mode)); }
  finally { await rm(file, { force: true }); await rmdir(directory); }
});
