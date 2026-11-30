import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { CredentialStore } from '../electron/credentials.cjs';
import { FriendsIdentity } from '../electron/friends-identity.cjs';
import { FriendsDeviceIdentity } from '../electron/friends-device-identity.cjs';
import { DMRosterCheckpointStore } from '../electron/dm-roster-checkpoint-store.cjs';
import { DMRosterReader } from '../electron/dm-roster-reader.cjs';
import { inspectRosterWriterTransfer } from '../electron/friends-roster-writer-transfer.cjs';
import { registerFriendsDeviceRosterIPC } from '../electron/friends-device-roster-ipc.cjs';
import { fixtureProtector } from './dm-relay-roster-publication-client.cjs';

const at = 1_800_000_000_000;
const clock = () => at;
const approve = () => true;

function fixture(t) {
  const directory = mkdtempSync(join(tmpdir(), 'pawtalk-roster-handoff-'));
  const protectorKey = randomBytes(32);
  t.after(() => {
    protectorKey.fill(0);
    rmSync(directory, { recursive: true, force: true });
  });
  return function open(name, loseAcknowledgement = () => false) {
    const store = new CredentialStore(join(directory, name), fixtureProtector(protectorKey));
    const credentials = { load: store.load.bind(store), async save(slot, ...input) {
      await store.save(slot, ...input);
      if (loseAcknowledgement(slot)) throw new Error('protected publication reply lost');
    } };
    const identity = new FriendsIdentity(credentials);
    return { credentials, identity, devices: new FriendsDeviceIdentity({ credentials, friendsIdentity: identity }),
      rosters: new DMRosterReader(new DMRosterCheckpointStore(credentials)) };
  };
}

async function prepareLink(source, prospective, profileId) {
  const invite = await source.devices.issueDeviceLinkInvitation({ profileId, rosters: source.rosters, requireCurrent: approve, clock });
  assert.ok(invite);
  assert.equal((await prospective.identity.prepareDeviceLink({ requireCurrent: approve })).status, 'ready');
  const answer = await prospective.identity.signDeviceLinkResponse({ invite, requireCurrent: approve, clock });
  assert.equal(answer.status, 'ready');
  return { ...answer, invite };
}

function confirmLink(source, offer, profileId) {
  return source.devices.confirmDeviceLink({ profileId, invitation: offer.invite, response: offer.response,
    confirmedFingerprint: offer.pairingFingerprint, rosters: source.rosters, requireCurrent: approve, clock });
}

async function link(source, prospective, profileId) {
  const offer = await prepareLink(source, prospective, profileId);
  const result = await confirmLink(source, offer, profileId);
  assert.ok(result);
  const adopted = await prospective.identity.adoptDeviceLink({ result, confirmedFingerprint: offer.pairingFingerprint,
    rosters: prospective.rosters, requireCurrent: approve, clock });
  assert.equal(adopted.status, 'linked');
  return { offer, result, adopted };
}

test('durable exact handoff fences all old signing paths even if the writer loses the response', async t => {
  const open = fixture(t);
  let loseFenceReply = false;
  const original = open('writer', slot => {
    if (!loseFenceReply || !slot.startsWith('pawtalk:friends:roster-writer-fence:v1:')) return false;
    loseFenceReply = false;
    return true;
  });
  const { profileId, profileKey } = await original.identity.create();
  const scope = { localProfileId: profileId, pinnedRoot: profileKey };
  const first = await original.identity.initializeLocalRoster({ expectedProfileId: profileId, devices: original.devices,
    rosters: original.rosters, expiresAtMs: at + 60_000, writerValidUntilMs: at + 120_000, requireCurrent: approve, clock });
  assert.equal(first.status, 'ready');
  const genesis = await original.rosters.readStoredProof({ ...scope, nowMs: at });
  const recipient = open('recipient');
  const other = open('other');
  const second = await link(original, recipient, profileId);
  const third = await link(original, other, profileId);
  const outstanding = await prepareLink(original, open('outstanding'), profileId);
  const expectedRosterHead = third.adopted.rosterHead;
  const targetDeviceId = second.adopted.deviceId;
  const selection = { profileId, targetDeviceId, expectedRosterHead };
  const exact = actual => JSON.stringify(selection) === JSON.stringify(actual);
  const issue = (party, override = {}) => party.identity.issueRosterWriterTransfer({ ...selection,
    devices: party.devices, rosters: party.rosters, requireCurrent: exact, clock, ...override });
  const oldPublication = party => party.devices.signRosterPublication({ profileId, socket: {}, grantId: 'test-grant',
    expected: { profileId, deviceId: first.deviceId, rosterHead: expectedRosterHead }, roster: third.result.proof,
    rosters: party.rosters, clock });
  const initialSigner = party => party.devices.signInitialRoster({ profileId, approval: genesis.approval,
    expiresAtMs: genesis.record.expiresAtMs, requireCurrent: approve, clock });
  assert.ok(await initialSigner(original));
  await assert.rejects(oldPublication(original), { code: 'DM_RELAY_CHALLENGE_DENIED' });
  assert.equal(await issue(original, { requireCurrent: () => false }), null);

  loseFenceReply = true;
  await assert.rejects(issue(original), /protected publication reply lost/);
  const writer = open('writer');
  assert.equal((await writer.rosters.readCheckpoint(scope)).head.digest, expectedRosterHead);
  assert.equal(await writer.devices.issueDeviceLinkInvitation({ profileId, rosters: writer.rosters, requireCurrent: approve, clock }), null);
  assert.equal(await confirmLink(writer, outstanding, profileId), null, 'old writer cannot add another device');
  assert.equal(await confirmLink(writer, third.offer, profileId), null, 'old writer cannot sign an old link response');
  assert.equal(await writer.devices.revokeRosterDevice({ ...selection, targetDeviceId: third.adopted.deviceId,
    rosters: writer.rosters, requireCurrent: approve, clock }), null);
  assert.equal(await oldPublication(writer), null);
  assert.equal(await initialSigner(writer), null);

  const [handoff, concurrentOther] = await Promise.all([issue(writer),
    issue(writer, { targetDeviceId: third.adopted.deviceId, requireCurrent: approve })]);
  assert.ok(handoff);
  assert.equal(concurrentOther, null);
  assert.deepEqual(await issue(open('writer')), handoff);
  assert.equal(await issue(writer, { expectedRosterHead: second.adopted.rosterHead, requireCurrent: approve }), null);
  assert.equal(inspectRosterWriterTransfer({ ...handoff, writerSignature: handoff.approval.signature }, at), null);
  assert.equal(inspectRosterWriterTransfer({ ...handoff, approval: { ...handoff.approval, validUntilMs: at + 121_000 } }, at), null);
  assert.equal(inspectRosterWriterTransfer(handoff, at + 60_000), null);
  const inspected = inspectRosterWriterTransfer(JSON.parse(JSON.stringify(handoff)), at);
  assert.deepEqual(inspected.selection, { ...selection, transferFingerprint: inspected.selection.transferFingerprint });
  assert.equal(Object.hasOwn(handoff, 'privateKey'), false);

  const accept = (party, requireCurrent = approve, input = handoff) => party.devices.acceptRosterWriterTransfer({ profileId,
    handoff: input, confirmedFingerprint: inspected.selection.transferFingerprint, rosters: party.rosters, requireCurrent, clock });
  assert.equal(await accept(other), null);
  assert.equal(await accept(recipient), null, 'recipient must already trust the exact predecessor');
  assert.equal((await recipient.rosters.readCheckpoint(scope)).head.digest, second.adopted.rosterHead);
  const synchronized = await recipient.rosters.observeChain({ ...scope, proof: third.result.proof, chain: [second.result.proof], nowMs: at });
  assert.equal(synchronized.decision, 'accepted');
  assert.equal(await accept(recipient, () => false), null);
  assert.equal((await recipient.rosters.readCheckpoint(scope)).head.digest, expectedRosterHead);

  let loseSuccessorReply = true;
  const interrupted = open('recipient', slot => {
    if (!loseSuccessorReply || !slot.startsWith('pawtalk:friends:roster-checkpoint:v1:')) return false;
    loseSuccessorReply = false;
    return true;
  });
  await assert.rejects(accept(interrupted, actual => actual.transferFingerprint === inspected.selection.transferFingerprint),
    /protected publication reply lost/);
  const nextWriter = open('recipient');
  const activated = await accept(nextWriter);
  assert.match(activated.rosterHead, /^[a-f0-9]{64}$/);
  assert.deepEqual(await accept(open('recipient')), activated);
  const latest = await nextWriter.rosters.readStoredProof({ ...scope, nowMs: at });
  assert.equal(latest.record.revision, 4);
  assert.equal(latest.record.predecessor, expectedRosterHead);
  assert.equal(latest.record.expiresAtMs, third.result.proof.record.expiresAtMs);
  assert.equal(latest.approval.writerDevice, targetDeviceId);
  assert.deepEqual(latest.record.devices, third.result.proof.record.devices);
  assert.ok(await nextWriter.devices.issueDeviceLinkInvitation({ profileId, rosters: nextWriter.rosters, requireCurrent: approve, clock }));
  assert.equal(await issue(nextWriter, { targetDeviceId: first.deviceId, expectedRosterHead: activated.rosterHead,
    requireCurrent: approve }), null, 'public-only linked writer cannot produce another root-signed approval');

  const observed = await writer.rosters.observeChain({ ...scope, proof: latest, chain: [third.result.proof], nowMs: at });
  assert.equal(observed.decision, 'accepted');
  assert.equal((await writer.devices.get(profileId)).deviceId, first.deviceId, 'handoff retains the old device key');
  assert.equal(await oldPublication(writer), null);
});

test('roster dialogs bind irreversible send, restart retry and recipient adoption to one document and exact public code', async t => {
  const open = fixture(t);
  const source = open('ipc-writer');
  const recipient = open('ipc-recipient');
  const { profileId, profileKey } = await source.identity.create();
  const first = await source.identity.initializeLocalRoster({ expectedProfileId: profileId, devices: source.devices,
    rosters: source.rosters, expiresAtMs: at + 60_000, writerValidUntilMs: at + 120_000, requireCurrent: approve, clock });
  assert.equal(first.status, 'ready');
  const { adopted } = await link(source, recipient, profileId);
  const expected = { profileId, profileKey, targetDeviceId: adopted.deviceId, expectedRosterHead: adopted.rosterHead };
  const event = {};
  function harness(party) {
    const handlers = new Map();
    const confirmations = [];
    let foregroundRevision = 0;
    let documentRevision = 0;
    let focused = true;
    const captureForeground = () => {
      if (!focused) throw Error('foreground required');
      const captured = foregroundRevision;
      return () => { if (!focused || captured !== foregroundRevision) throw Error('foreground changed'); };
    };
    const captureDocument = () => {
      const captured = documentRevision;
      return () => { if (captured !== documentRevision) throw Error('document changed'); };
    };
    registerFriendsDeviceRosterIPC({ ipcMain: { handle: (name, handler) => handlers.set(name, handler) },
      authorized: value => assert.equal(value, event), captureForeground, captureDocument, ...party, clock,
      confirmRevocation: approve, writerTransfer: { credentials: party.credentials, confirm(details) {
        foregroundRevision++;
        return new Promise(resolve => confirmations.push({ details, resolve }));
      } },
    });
    const invoke = (channel, ...args) => handlers.get(`friends-device-roster-${channel}`)(event, profileId, ...args);
    return { confirmations, invoke, blur() { foregroundRevision++; focused = false; }, focus() { focused = true; },
      navigate() { documentRevision++; }, async prompt(index) {
        for (let tries = 0; tries < 100 && !confirmations[index]; tries++) {
          await new Promise(resolve => setTimeout(resolve, 5));
        }
        assert.ok(confirmations[index], 'native confirmation should open');
        return confirmations[index];
      } };
  }

  const writer = harness(source);
  const reader = harness(recipient);
  const issue = owner => owner.invoke('transfer-issue', expected.targetDeviceId, expected.expectedRosterHead);
  assert.deepEqual((await writer.invoke('list')).transfer, { canIssue: true, canAccept: false, fenced: false,
    retryTargetDeviceId: null });
  assert.deepEqual((await reader.invoke('list')).transfer, { canIssue: false, canAccept: true, fenced: false,
    retryTargetDeviceId: null });
  assert.deepEqual(await writer.invoke('transfer-issue', expected.targetDeviceId, 'a'.repeat(64)), { status: 'unavailable' });
  assert.deepEqual(await reader.invoke('transfer-accept', 'https://example.invalid'), { status: 'unavailable' });
  assert.equal(writer.confirmations.length, 0);
  assert.equal(reader.confirmations.length, 0);

  const stale = issue(writer);
  const stalePrompt = await writer.prompt(0);
  writer.navigate();
  stalePrompt.resolve(true);
  assert.deepEqual(await stale, { status: 'locked' });
  assert.equal((await writer.invoke('list')).transfer.fenced, false);

  const blocked = issue(writer);
  const blockedPrompt = await writer.prompt(1);
  writer.blur();
  blockedPrompt.resolve(true);
  assert.deepEqual(await blocked, { status: 'locked' });
  writer.focus();
  assert.equal((await writer.invoke('list')).transfer.fenced, false);

  const cancelled = issue(writer);
  (await writer.prompt(2)).resolve(false);
  assert.deepEqual(await cancelled, { status: 'cancelled' });
  assert.equal((await writer.invoke('list')).transfer.fenced, false);

  const pendingIssue = issue(writer);
  const issuing = await writer.prompt(3);
  assert.deepEqual(issuing.details, { role: 'writer', ...expected, retry: false });
  assert.deepEqual(await issue(writer), { status: 'unavailable' });
  issuing.resolve(true);
  const issued = await pendingIssue;
  assert.equal(issued.status, 'issued');
  assert.match(issued.code, /^pawtalk-friends-writer-transfer-v1\.[A-Za-z0-9_-]+$/);
  assert.match(issued.fingerprint, /^[a-f0-9]{64}$/);

  const reopened = harness(open('ipc-writer'));
  const frozen = await reopened.invoke('list');
  assert.equal(frozen.canRevoke, false);
  assert.deepEqual(frozen.transfer, { canIssue: false, canAccept: false, fenced: true, retryTargetDeviceId: adopted.deviceId });
  const retrying = issue(reopened);
  const retryPrompt = await reopened.prompt(0);
  assert.deepEqual(retryPrompt.details, { role: 'writer', ...expected, retry: true });
  retryPrompt.resolve(true);
  assert.deepEqual(await retrying, issued);

  assert.deepEqual(await reader.invoke('transfer-accept', `${issued.code}=`), { status: 'unavailable' });
  assert.deepEqual(await reopened.invoke('transfer-accept', issued.code), { status: 'unavailable' });
  assert.equal(reader.confirmations.length, 0);
  const late = reader.invoke('transfer-accept', issued.code);
  const latePrompt = await reader.prompt(0);
  assert.deepEqual(latePrompt.details, { role: 'recipient', ...expected, transferFingerprint: issued.fingerprint });
  reader.blur();
  latePrompt.resolve(true);
  assert.deepEqual(await late, { status: 'locked' });
  reader.focus();
  assert.equal((await reader.invoke('list')).rosterHead, adopted.rosterHead);

  const accepting = reader.invoke('transfer-accept', issued.code);
  (await reader.prompt(1)).resolve(true);
  assert.deepEqual(await accepting, { status: 'accepted' });
  const current = await harness(open('ipc-recipient')).invoke('list');
  assert.notEqual(current.rosterHead, adopted.rosterHead);
  assert.equal(current.canRevoke, true);
  assert.equal(current.transfer.canIssue, false, 'public-only writer still needs a trusted root approval for an onward handoff');
});
