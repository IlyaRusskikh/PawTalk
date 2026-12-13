import assert from 'node:assert/strict';
import { generateKeyPairSync, createHash, sign } from 'node:crypto';
import { createRequire } from 'node:module';
import test from 'node:test';

const require = createRequire(import.meta.url);
const { FriendsIdentity } = require('../electron/friends-identity.cjs');
const { FriendsDeviceIdentity, friendsDeviceCredentialSlot } = require('../electron/friends-device-identity.cjs');
const { DMRosterCheckpointStore } = require('../electron/dm-roster-checkpoint-store.cjs');
const { DMRosterReader } = require('../electron/dm-roster-reader.cjs');
const { encodeFriendsDeviceLinkCard, decodeFriendsDeviceLinkCard, readFriendsDeviceLinkPair,
  prepareFriendsDeviceLinkResponse, readFriendsDeviceLinkResult } = require('../electron/friends-device-link-proof.cjs');

const start = 1_800_000_000_000;
const community = 'pawtalk:identity:v2';
const rootSlot = 'pawtalk:friends:root:v1';
const pendingSlot = 'pawtalk:friends:link-device:v1';
const approved = () => true;

function party() {
  const records = new Map([[community, 'protected Community fixture']]);
  let loseRosterWriteAcknowledgement = false;
  let interruptRootPublication = false;
  const access = () => ({
    async load(slot, options) {
      assert.equal(options?.required, true);
      return records.get(slot) ?? null;
    },
    async save(slot, value, { requireCurrent = approved } = {}) {
      if (requireCurrent() !== true) throw new Error('protected scope closed');
      if (interruptRootPublication && slot === rootSlot && JSON.parse(value)?.version === 5) {
        interruptRootPublication = false;
        throw new Error('reauthorized root publication interrupted');
      }
      if (value === null) records.delete(slot);
      else records.set(slot, value);
      if (loseRosterWriteAcknowledgement && slot.startsWith('pawtalk:friends:roster-checkpoint:v1:')) {
        loseRosterWriteAcknowledgement = false;
        throw new Error('protected roster write reply lost');
      }
    },
  });
  function reopen() {
    const credentials = access();
    const identity = new FriendsIdentity(credentials);
    return { identity, devices: new FriendsDeviceIdentity({ credentials, friendsIdentity: identity }),
      rosters: new DMRosterReader(new DMRosterCheckpointStore(credentials)) };
  }
  return { ...reopen(), reopen, records, loseNextRosterWriteAcknowledgement() { loseRosterWriteAcknowledgement = true; },
    interruptNextRootPublication() { interruptRootPublication = true; } };
}

async function founder() {
  const source = party();
  const root = await source.identity.create();
  const first = await source.identity.initializeLocalRoster({ expectedProfileId: root.profileId, devices: source.devices,
    rosters: source.rosters, expiresAtMs: start + 600_000, writerValidUntilMs: start + 3_600_000,
    requireCurrent: approved, clock: () => start });
  assert.equal(first.status, 'ready');
  return { ...source, root, first };
}

function copy(kind, value) {
  const card = encodeFriendsDeviceLinkCard(kind, value);
  assert.match(card, /^pawtalk-friends-link-(?:invite|response|result)-v1\.[A-Za-z0-9_-]+$/);
  const decoded = decodeFriendsDeviceLinkCard(kind, card);
  assert.deepEqual(decoded, value);
  assert.equal(decodeFriendsDeviceLinkCard(kind, card + '='), null);
  return decoded;
}

function clipboardInvite(source, nowMs = start) {
  return source.devices.issueDeviceLinkInvitation({ profileId: source.root.profileId, rosters: source.rosters,
    requireCurrent: approved, clock: () => nowMs });
}

function confirm(source, invitation, response, confirmedFingerprint, requireCurrent = approved, clock = () => start) {
  return source.devices.confirmDeviceLink({ profileId: source.root.profileId, rosters: source.rosters,
    invitation, response, confirmedFingerprint, requireCurrent, clock });
}

function independentResponse(invite, { privateKey, publicKey } = generateKeyPairSync('ed25519')) {
  const deviceKey = publicKey.export({ format: 'jwk' }).x;
  const deviceId = createHash('sha256').update(Buffer.from(deviceKey, 'base64url')).digest('hex');
  const prepared = prepareFriendsDeviceLinkResponse({ invite, deviceId, deviceKey, nowMs: start });
  assert.ok(prepared);
  return { ...prepared.response, signature: sign(null, prepared.frame, privateKey).toString('base64url') };
}

test('approved public copy/paste links the exact independently generated local key and survives reopening', async () => {
  const source = await founder();
  const target = party();
  const invitation = copy('invitation', await clipboardInvite(source));
  const prepared = await target.identity.prepareDeviceLink({ requireCurrent: approved });
  assert.equal(prepared.status, 'ready');
  const answer = await target.identity.signDeviceLinkResponse({ invite: invitation, requireCurrent: approved, clock: () => start });
  assert.equal(answer.status, 'ready');
  const response = copy('response', answer.response);
  assert.deepEqual([response.deviceId, response.deviceKey], [prepared.deviceId, prepared.deviceKey]);
  const pair = readFriendsDeviceLinkPair({ invite: invitation, response, nowMs: start });
  assert.equal(pair.pairingFingerprint, answer.pairingFingerprint);
  assert.equal(await confirm(source, invitation, response, 'f'.repeat(64)), null);
  assert.equal(await confirm(source, invitation, response, pair.pairingFingerprint, () => false), null);
  const result = copy('result', await confirm(source, invitation, response, pair.pairingFingerprint,
    fingerprint => fingerprint === pair.pairingFingerprint));
  const output = readFriendsDeviceLinkResult({ result, nowMs: start });
  assert.equal(result.proof.record.revision, 2);
  assert.equal(result.proof.record.predecessor, source.first.rosterHead);
  assert.equal((await target.identity.get()), null);
  const denied = await target.identity.adoptDeviceLink({ result, rosters: target.rosters,
    confirmedFingerprint: answer.pairingFingerprint, requireCurrent: () => false, clock: () => start });
  assert.notEqual(denied.status, 'linked');
  const adopted = await target.identity.adoptDeviceLink({ result, rosters: target.rosters,
    confirmedFingerprint: answer.pairingFingerprint,
    requireCurrent: fingerprint => fingerprint === output.pairingFingerprint, clock: () => start });
  assert.deepEqual(adopted, { status: 'linked', profileId: source.root.profileId,
    deviceId: prepared.deviceId, rosterHead: output.rosterHead });
  const reopened = target.reopen();
  assert.deepEqual(await reopened.identity.get(), source.root);
  assert.deepEqual(await reopened.devices.get(source.root.profileId), { profileId: source.root.profileId,
    deviceId: prepared.deviceId, deviceKey: prepared.deviceKey });
  assert.equal((await reopened.rosters.readCheckpoint({ localProfileId: source.root.profileId, pinnedRoot: source.root.profileKey })).head.digest,
    output.rosterHead);
  assert.equal(await reopened.devices.issueDeviceLinkInvitation({ profileId: source.root.profileId, rosters: reopened.rosters,
    requireCurrent: approved, clock: () => start }), null);
  assert.equal((await reopened.identity.issuePrivateFriendRequest({ expectedProfileId: source.root.profileId })).status,
    'root-authority-required');
  assert.deepEqual(await confirm(source, invitation, response, pair.pairingFingerprint), result);
  assert.equal(source.records.get(community), 'protected Community fixture');
  assert.equal(target.records.get(community), 'protected Community fixture');
  assert.equal(Object.hasOwn(JSON.parse(target.records.get(rootSlot)), 'privateKey'), false);
  assert.equal(await reopened.identity.readReauthorizedDevice(source.root.profileId), null);
});

async function recoverParty(source) {
  const target = party();
  const code = await source.identity.exportRecoveryCode({ profileId: source.root.profileId, requireCurrent: approved });
  assert.deepEqual(await target.identity.recoverIdentity({ code, expectedProfileId: source.root.profileId, requireCurrent: approved }),
    source.root);
  return { target, code };
}

async function recoveryApproval(source, target) {
  const staged = await target.identity.prepareDeviceLink({ requireCurrent: approved });
  assert.equal(staged.status, 'ready');
  const invitation = await clipboardInvite(source);
  const answer = await target.identity.signDeviceLinkResponse({ invite: invitation, requireCurrent: approved, clock: () => start });
  assert.equal(answer.status, 'ready');
  const { pairingFingerprint: confirmedFingerprint, response } = answer;
  const result = await confirm(source, invitation, response, confirmedFingerprint, value => value === confirmedFingerprint);
  assert.ok(result);
  return { expectedDevice: staged, request: { result, confirmedFingerprint, rosters: target.rosters,
    requireCurrent: value => value === confirmedFingerprint, clock: () => start } };
}

test('recovery activates only the exact new device after durable proof, survives interruption, and retains its root', async () => {
  const source = await founder();
  const { target, code } = await recoverParty(source);
  const { profileId, profileKey } = source.root;
  const scope = { localProfileId: profileId, pinnedRoot: profileKey };
  const v4 = target.records.get(rootSlot);
  assert.deepEqual(await target.identity.get(), { ...source.root, recoveryRequired: true });
  assert.equal(await target.identity.getMessagingIdentity(), null);
  assert.equal(await target.identity.readReauthorizedDevice(profileId), null);
  assert.equal(await target.identity.readLocalDeviceIdentity(), null);

  const staged = await target.identity.prepareDeviceLink({ requireCurrent: approved });
  assert.equal(staged.status, 'ready');
  assert.notEqual(staged.deviceId, source.first.deviceId);
  assert.equal(JSON.parse(target.records.get(pendingSlot)).recoveryRoot, profileKey);
  const foreign = await founder();
  assert.deepEqual(await target.identity.signDeviceLinkResponse({ invite: await clipboardInvite(foreign),
    requireCurrent: approved, clock: () => start }), { status: 'unavailable' });
  assert.equal(JSON.parse(target.records.get(pendingSlot)).pair, null);
  assert.deepEqual(await target.identity.cancelPreparedDeviceLink({ requireCurrent: approved }), { status: 'cancelled' });
  assert.equal(target.records.get(rootSlot), v4);

  const { expectedDevice, request } = await recoveryApproval(source, target);
  assert.notEqual(expectedDevice.deviceId, staged.deviceId);
  assert.deepEqual(await target.identity.adoptDeviceLink({ ...request, requireCurrent: () => false }), { status: 'unavailable' });
  assert.equal(await target.rosters.readCheckpoint(scope), null);
  target.interruptNextRootPublication();
  await assert.rejects(target.identity.adoptDeviceLink(request), /reauthorized root publication interrupted/);
  assert.equal(target.records.get(rootSlot), v4);
  assert.equal(await target.identity.readLocalDeviceIdentity(), null);
  assert.equal(await target.identity.getMessagingIdentity(), null);

  const reopened = target.reopen();
  const checkpoint = await reopened.rosters.readCheckpoint(scope);
  assert.equal(checkpoint.head.revision, 2, 'verified successor precedes root activation');
  assert.equal(await reopened.identity.readReauthorizedDevice(profileId), null);
  assert.deepEqual(await reopened.identity.cancelPreparedDeviceLink({ requireCurrent: approved }), { status: 'unavailable' });
  assert.deepEqual(await reopened.identity.adoptDeviceLink({ ...request, rosters: reopened.rosters,
    confirmedFingerprint: '1'.repeat(64) }), { status: 'unavailable' });
  const adopted = await reopened.identity.adoptDeviceLink({ ...request, rosters: reopened.rosters });
  assert.deepEqual(adopted, { status: 'linked', profileId, deviceId: expectedDevice.deviceId, rosterHead: checkpoint.head.digest });
  assert.equal(target.records.has(pendingSlot), false);
  const v5 = target.records.get(rootSlot);
  assert.equal(JSON.parse(v5).version, 5);
  assert.equal(JSON.parse(v5).privateKey, JSON.parse(v4).privateKey);

  const active = target.reopen();
  assert.deepEqual(await active.identity.getMessagingIdentity(), source.root);
  assert.equal(await active.identity.readReauthorizedDevice(profileId), expectedDevice.deviceId);
  assert.equal(await active.identity.readReauthorizedDevice(foreign.root.profileId), null);
  const expectedLocal = { profileId, deviceId: expectedDevice.deviceId, deviceKey: expectedDevice.deviceKey };
  assert.deepEqual(await active.identity.readLocalDeviceIdentity(), expectedLocal);
  assert.deepEqual(await active.devices.get(profileId), expectedLocal);
  assert.equal(await active.identity.exportRecoveryCode({ profileId, requireCurrent: approved }), code);
  assert.deepEqual(await active.identity.adoptDeviceLink({ ...request, rosters: active.rosters }), adopted);
  assert.equal(target.records.get(rootSlot), v5);
  assert.deepEqual(await active.identity.prepareDeviceLink({ requireCurrent: approved }), { status: 'unavailable' });
  const issued = await active.identity.issuePrivateFriendRequest({
    expectedProfileId: profileId, recipientProfileId: foreign.root.profileId,
    requestId: 'a'.repeat(64), issuedAtMs: start, expiresAtMs: start + 1_000,
  });
  assert.equal(issued.status, 'issued-request');
  assert.equal(issued.proof.senderRoot, profileKey);
  assert.equal(target.records.get(community), 'protected Community fixture');
  target.records.set(rootSlot, JSON.stringify({ ...JSON.parse(v5), deviceId: source.first.deviceId }));
  await assert.rejects(active.identity.readReauthorizedDevice(profileId), { code: 'FRIENDS_ROOT_INVALID' });
});

test('recovery cannot reuse an orphaned local device credential or jump an existing stale checkpoint', async () => {
  const source = await founder();
  const { target } = await recoverParty(source);
  const { profileId, profileKey } = source.root;
  const scope = { localProfileId: profileId, pinnedRoot: profileKey };
  const slot = friendsDeviceCredentialSlot(profileId);
  const orphan = source.records.get(slot);
  const initial = await source.rosters.readStoredProof({ ...scope, nowMs: start });
  const v4 = target.records.get(rootSlot);
  target.records.set(slot, orphan);
  assert.equal(await target.identity.readLocalDeviceIdentity(), null);
  await assert.rejects(target.devices.get(profileId), { code: 'FRIENDS_DEVICE_PROFILE_MISMATCH' });
  const { request } = await recoveryApproval(source, target);
  assert.deepEqual(await target.identity.adoptDeviceLink(request), { status: 'unavailable' });
  assert.equal(target.records.get(slot), orphan);
  assert.equal(target.records.get(rootSlot), v4);
  assert.equal(await target.rosters.readCheckpoint(scope), null);
  assert.equal(JSON.parse(target.records.get(pendingSlot)).targetHead, null);

  const { target: stale } = await recoverParty(source);
  const base = await stale.rosters.observe({ ...scope, proof: initial, nowMs: start });
  assert.equal(base.decision, 'accepted');
  const { request: later } = await recoveryApproval(source, stale);
  assert.equal(later.result.proof.record.revision, 3);
  assert.deepEqual(await stale.identity.adoptDeviceLink(later), { status: 'unavailable' });
  assert.equal((await stale.rosters.readCheckpoint(scope)).head.digest, base.head.digest);
  assert.equal(await stale.identity.getMessagingIdentity(), null);
  assert.equal(stale.records.has(slot), false);
  assert.equal(JSON.parse(stale.records.get(pendingSlot)).targetHead, null);
});

test('substituted response, stale roster head, expired code and transplanted result fail closed', async () => {
  const source = await founder();
  const first = await clipboardInvite(source);
  const second = await clipboardInvite(source);
  const targetKey = generateKeyPairSync('ed25519');
  const firstResponse = independentResponse(first, targetKey);
  const sameDeviceResponse = independentResponse(second, targetKey);
  const otherResponse = independentResponse(second);
  const firstPair = readFriendsDeviceLinkPair({ invite: first, response: firstResponse, nowMs: start });
  const otherPair = readFriendsDeviceLinkPair({ invite: second, response: otherResponse, nowMs: start });
  assert.notEqual(firstPair.pairingFingerprint, otherPair.pairingFingerprint);
  assert.equal(readFriendsDeviceLinkPair({ invite: second, response: firstResponse, nowMs: start }), null);
  assert.equal(readFriendsDeviceLinkPair({ invite: first, response: firstResponse, nowMs: first.expiresAtMs }), null);
  const result = await confirm(source, first, firstResponse, firstPair.pairingFingerprint);
  assert.ok(result);
  assert.equal(sameDeviceResponse.deviceId, firstResponse.deviceId);
  assert.ok(readFriendsDeviceLinkPair({ invite: second, response: sameDeviceResponse, nowMs: start }));
  const transplanted = { ...result, invitation: second, response: sameDeviceResponse };
  assert.equal(readFriendsDeviceLinkResult({ result: transplanted, nowMs: start }), null);
  assert.equal(await confirm(source, second, otherResponse, otherPair.pairingFingerprint), null);
  assert.equal(readFriendsDeviceLinkResult({ result, nowMs: first.expiresAtMs }), null);
  const scope = { localProfileId: source.root.profileId, pinnedRoot: source.root.profileKey };
  assert.equal((await source.rosters.readCheckpoint(scope)).head.revision, 2);
});

test('conflicting additions commit at most one exact successor and enforce the ten-device roster limit', async () => {
  const source = await founder();
  const first = await clipboardInvite(source);
  const second = await clipboardInvite(source);
  const one = independentResponse(first);
  const two = independentResponse(second);
  const results = await Promise.all([
    confirm(source, first, one, readFriendsDeviceLinkPair({ invite: first, response: one, nowMs: start }).pairingFingerprint),
    confirm(source, second, two, readFriendsDeviceLinkPair({ invite: second, response: two, nowMs: start }).pairingFingerprint),
  ]);
  assert.equal(results.filter(Boolean).length, 1);
  for (let count = 2; count < 10; count++) {
    const invite = await clipboardInvite(source);
    const answer = independentResponse(invite);
    const pair = readFriendsDeviceLinkPair({ invite, response: answer, nowMs: start });
    const result = await confirm(source, invite, answer, pair.pairingFingerprint);
    assert.equal(result.proof.record.devices.length, count + 1);
  }
  assert.equal(await clipboardInvite(source), null);
});

async function linkParty(source) {
  const target = party();
  const invitation = await clipboardInvite(source);
  assert.equal((await target.identity.prepareDeviceLink({ requireCurrent: approved })).status, 'ready');
  const { response, pairingFingerprint: fingerprint } = await target.identity.signDeviceLinkResponse({
    invite: invitation, requireCurrent: approved, clock: () => start,
  });
  const result = await confirm(source, invitation, response, fingerprint);
  const adopted = await target.identity.adoptDeviceLink({ result, rosters: target.rosters,
    confirmedFingerprint: fingerprint, requireCurrent: approved, clock: () => start });
  assert.equal(adopted.status, 'linked');
  return { ...target, bound: adopted, proof: result.proof };
}

test('confirmed revocation removes only the target and rejects the previously trusted roster proof', async () => {
  const source = await founder();
  const target = await linkParty(source);
  const head = target.bound.rosterHead;
  const targetDeviceId = target.bound.deviceId;
  const selected = { profileId: source.root.profileId, targetDeviceId, expectedRosterHead: head };
  const scope = { localProfileId: source.root.profileId, pinnedRoot: source.root.profileKey };
  const validConfirmation = value => JSON.stringify(value) === JSON.stringify(selected);
  const readTarget = proof => source.rosters.readCurrentDevice({ ...scope, proof, deviceId: targetDeviceId, nowMs: start });
  assert.equal((await readTarget(target.proof)).deviceId, targetDeviceId);

  const laterInvite = await clipboardInvite(source);
  const laterResponse = independentResponse(laterInvite);
  const laterPair = readFriendsDeviceLinkPair({ invite: laterInvite, response: laterResponse, nowMs: start });
  const revoke = (deviceApi = source.devices, rosters = source.rosters, request = selected, requireCurrent = validConfirmation) =>
    deviceApi.revokeRosterDevice({ ...request, rosters, requireCurrent, clock: () => start });
  assert.equal(await revoke(target.devices, target.rosters, { ...selected, targetDeviceId: source.first.deviceId }, approved), null);
  assert.equal(await revoke(source.devices, source.rosters, { ...selected, targetDeviceId: source.first.deviceId }, approved), null);
  assert.equal(await revoke(source.devices, source.rosters, { ...selected, expectedRosterHead: source.first.rosterHead }, approved), null);
  assert.equal(await revoke(source.devices, source.rosters, selected, () => false), null);
  let currentConfirmation = true;
  const blockedCommit = {
    readStoredProof: source.rosters.readStoredProof.bind(source.rosters),
    useCurrentDevice: source.rosters.useCurrentDevice.bind(source.rosters),
    async observeChain(input) {
      currentConfirmation = false;
      return source.rosters.observeChain(input);
    },
  };
  assert.equal(await revoke(source.devices, blockedCommit, selected,
    value => currentConfirmation && validConfirmation(value)), null);
  assert.equal((await source.rosters.readCheckpoint(scope)).head.digest, head);

  const revoked = await revoke();
  assert.match(revoked.rosterHead, /^[a-f0-9]{64}$/);
  assert.notEqual(revoked.rosterHead, head);
  const current = await source.rosters.readStoredProof({ ...scope, nowMs: start });
  assert.equal(current.record.revision, 3);
  assert.equal(current.record.predecessor, head);
  assert.equal(current.record.expiresAtMs, target.proof.record.expiresAtMs);
  assert.deepEqual(current.approval, target.proof.approval);
  assert.deepEqual(current.record.devices, target.proof.record.devices.filter(device => device.deviceId !== targetDeviceId));
  assert.equal(await readTarget(target.proof), null);
  assert.equal(await readTarget(current), null);
  assert.equal(await confirm(source, laterInvite, laterResponse, laterPair.pairingFingerprint), null);

  const observed = await target.rosters.observeChain({ ...scope, proof: current, chain: [target.proof], nowMs: start });
  assert.equal(observed.decision, 'accepted');
  assert.equal(await target.rosters.readCurrentDevice({ ...scope, proof: current, deviceId: targetDeviceId, nowMs: start }), null);
  assert.equal(await target.rosters.readCurrentDevice({ ...scope, proof: target.proof, deviceId: targetDeviceId, nowMs: start }), null);
  const reopened = source.reopen();
  assert.deepEqual(await revoke(reopened.devices, reopened.rosters), revoked);
  assert.equal(source.records.get(community), 'protected Community fixture');
});

test('exclusive revocations race on one head and an interrupted protected write can replay only the exact removal', async () => {
  const source = await founder();
  const first = await linkParty(source);
  const second = await linkParty(source);
  const head = second.bound.rosterHead;
  const scope = { localProfileId: source.root.profileId, pinnedRoot: source.root.profileKey };
  const revoke = (targetDeviceId, party = source) => party.devices.revokeRosterDevice({ profileId: source.root.profileId,
    expectedRosterHead: head, targetDeviceId, rosters: party.rosters, requireCurrent: approved, clock: () => start });
  source.loseNextRosterWriteAcknowledgement();
  const racing = await Promise.allSettled([revoke(first.bound.deviceId), revoke(second.bound.deviceId)]);
  assert.equal(racing[0].status, 'rejected');
  assert.match(racing[0].reason.message, /protected roster write reply lost/);
  assert.deepEqual(racing[1], { status: 'fulfilled', value: null });

  const reopened = source.reopen();
  const latest = await reopened.rosters.readCheckpoint(scope);
  assert.equal(latest.head.revision, 4);
  assert.deepEqual(await revoke(first.bound.deviceId, reopened), { rosterHead: latest.head.digest });
  assert.equal(await revoke(second.bound.deviceId, reopened), null);
  const current = await reopened.rosters.readStoredProof({ ...scope, nowMs: start });
  assert.equal(current.record.devices.some(device => device.deviceId === first.bound.deviceId), false);
  assert.equal(current.record.devices.some(device => device.deviceId === second.bound.deviceId), true);
});

test('device linking IPC requires consent on the same document and publishes only the linked public profile', async () => {
  const source = await founder();
  const target = party();
  const { registerFriendsDeviceLinkIPC } = require('../electron/friends-device-link-ipc.cjs');
  const seen = [];
  let notifications = 0;

  function bridge(participant, role) {
    let invoke;
    let document = 0;
    let foreground = 0;
    let windowEpoch = 0;
    let decision = true;
    let replaceDuringConsent = false;
    let lateLinked = null;
    const event = {};
    registerFriendsDeviceLinkIPC({
      ipcMain: { handle(channel, callback) {
        assert.equal(channel, 'friends-device-link');
        invoke = callback;
      } },
      authorized: sender => assert.equal(sender, event),
      captureDocument: () => {
        const captured = document;
        return () => assert.equal(captured, document);
      },
      captureForeground: () => {
        const captured = foreground;
        return () => assert.equal(captured, foreground);
      },
      confirmPair(context) {
        assert.equal(context.role, role);
        seen.push(context);
        foreground++;
        if (replaceDuringConsent) document++;
        return decision;
      },
      identity: participant.identity, devices: participant.devices, rosters: participant.rosters,
      clock: () => start,
      onLinked: () => {
        notifications++;
        const selectedDocument = document;
        const selectedWindow = windowEpoch;
        if (lateLinked === 'renderer') document++;
        if (lateLinked === 'focus') windowEpoch += 2;
        return () => { assert.equal(document, selectedDocument); assert.equal(windowEpoch, selectedWindow); };
      },
    });
    return {
      call: (...args) => invoke(event, ...args),
      decide: (approved, replace = false) => {
        decision = approved;
        replaceDuringConsent = replace;
      },
      lateLink: kind => { lateLinked = kind; },
    };
  }

  const writer = bridge(source, 'writer');
  const joining = bridge(target, 'joining');
  const profileId = source.root.profileId;
  const invite = await writer.call('issue', profileId);
  assert.equal(invite.status, 'invitation');
  const response = await joining.call('respond', invite.code);
  assert.equal(response.status, 'response');
  writer.decide(false);
  assert.deepEqual(await writer.call('approve', profileId, invite.code, response.code), { status: 'cancelled' });
  writer.decide(true, true);
  assert.deepEqual(await writer.call('approve', profileId, invite.code, response.code), { status: 'locked' });
  writer.decide(true);
  const result = await writer.call('approve', profileId, invite.code, response.code);
  assert.equal(result.status, 'approved');
  joining.decide(false);
  assert.deepEqual(await joining.call('adopt', result.code), { status: 'cancelled' });
  assert.equal(await target.identity.get(), null);
  joining.decide(true);
  assert.deepEqual(await joining.call('adopt', result.code), { status: 'linked', profileId });
  assert.equal(notifications, 1);
  assert.deepEqual(await target.reopen().identity.get(), source.root);
  assert.ok(seen.every(context => context.profileId === profileId && context.fingerprint === response.fingerprint));

  for (const kind of ['renderer', 'focus']) {
    const lateTarget = party();
    const lateJoining = bridge(lateTarget, 'joining');
    const lateInvite = await writer.call('issue', profileId);
    const lateResponse = await lateJoining.call('respond', lateInvite.code);
    const lateResult = await writer.call('approve', profileId, lateInvite.code, lateResponse.code);
    assert.equal(lateResult.status, 'approved');
    lateJoining.lateLink(kind);
    assert.deepEqual(await lateJoining.call('adopt', lateResult.code), { status: 'locked' }, kind);
    assert.deepEqual(await lateTarget.identity.get(), source.root,
      'completed native link cannot publish success after a late renderer or focus change');
  }
});
