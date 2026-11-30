import assert from 'node:assert/strict';
import { generateKeyPairSync, createHash, sign } from 'node:crypto';
import { createRequire } from 'node:module';
import test from 'node:test';

const require = createRequire(import.meta.url);
const { FriendsIdentity } = require('../electron/friends-identity.cjs');
const { FriendsDeviceIdentity } = require('../electron/friends-device-identity.cjs');
const { DMRosterCheckpointStore } = require('../electron/dm-roster-checkpoint-store.cjs');
const { DMRosterReader } = require('../electron/dm-roster-reader.cjs');
const { encodeFriendsDeviceLinkCard, decodeFriendsDeviceLinkCard, readFriendsDeviceLinkPair,
  prepareFriendsDeviceLinkResponse, readFriendsDeviceLinkResult } = require('../electron/friends-device-link-proof.cjs');

const start = 1_800_000_000_000;
const community = 'pawtalk:identity:v2';
const rootSlot = 'pawtalk:friends:root:v1';
const approved = () => true;

function party() {
  const records = new Map([[community, 'protected Community fixture']]);
  let loseRosterWriteAcknowledgement = false;
  const access = () => ({
    async load(slot, options) {
      assert.equal(options?.required, true);
      return records.get(slot) ?? null;
    },
    async save(slot, value, { requireCurrent = approved } = {}) {
      if (requireCurrent() !== true) throw new Error('protected scope closed');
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
  return { ...reopen(), reopen, records, loseNextRosterWriteAcknowledgement() { loseRosterWriteAcknowledgement = true; } };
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
    let decision = true;
    let replaceDuringConsent = false;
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
      onLinked: () => notifications++,
    });
    return {
      call: (...args) => invoke(event, ...args),
      decide: (approved, replace = false) => {
        decision = approved;
        replaceDuringConsent = replace;
      },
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
});
