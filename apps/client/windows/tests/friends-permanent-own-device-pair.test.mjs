import assert from 'node:assert/strict';
import { createHash, createPrivateKey, createPublicKey, sign } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import pairWire from '../electron/friends-permanent-own-device-pair.cjs';
import devicesModule from '../electron/friends-device-identity.cjs';

const golden = JSON.parse(await readFile(new URL('./friends-permanent-own-device-pair.golden.json', import.meta.url), 'utf8'));
const { terms, access, nowMs, approvalDigest } = golden;
const { permanentOwnDevicePairDigest, preparePermanentOwnDeviceConfirmation,
  preparePermanentOwnDevicePairOperatorAction, readPermanentOwnDevicePairOperatorReceipt } = pairWire;
const { FriendsDeviceIdentity, friendsDeviceCredentialSlot, encodeFriendsDeviceCredential } = devicesModule;

const fixtureKey = seed => createPrivateKey({ format: 'der', type: 'pkcs8',
  key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.alloc(32, seed)]) });
const deviceIdFor = key => createHash('sha256').update(createPublicKey(key).export({ format: 'der', type: 'spki' }).subarray(-32)).digest('hex');
const fixtures = [fixtureKey(65), fixtureKey(66)].sort((a, b) => deviceIdFor(a).localeCompare(deviceIdFor(b)));
const confirmations = terms.deviceIds.map((deviceId, index) => ({
  deviceId, digest: approvalDigest, signature: golden.issue[index === 0 ? 'firstConfirmation' : 'secondConfirmation'],
}));
const issue = { kind: 'issue', openedAtMs: nowMs, validUntilMs: golden.issue.validUntilMs, terms, reviewedDigest: approvalDigest, confirmations };
const issueHead = { revision: golden.revoke.headRevision, operation: golden.revoke.headOperation, digest: golden.revoke.headDigest };
const revoke = { kind: 'revoke', openedAtMs: nowMs + 1000, validUntilMs: golden.revoke.validUntilMs, profileId: terms.profileId,
  deviceIds: terms.deviceIds, permissionRevisions: [4, 18], approvalDigest, expiresAtMs: terms.expiresAtMs };

function localSigner(index) {
  const key = fixtures[index];
  const record = encodeFriendsDeviceCredential(terms.profileId, key.export({ format: 'der', type: 'pkcs8' }).toString('base64url'));
  const credentials = { async load(slot) { return slot === friendsDeviceCredentialSlot(terms.profileId) ? record : null; } };
  return new FriendsDeviceIdentity({ credentials, friendsIdentity: { async get() { return { profileId: terms.profileId }; } } });
}

function deviceScope(index) {
  const { relayId, generationId, profileId, rosterHead, grantId, permissionRevisions, expiresAtMs } = terms;
  return { relayId, generationId, profileId, rosterHead, grantId, permissionRevisions, expiresAtMs,
    deviceId: terms.deviceIds[index], peerDeviceId: terms.deviceIds[1 - index] };
}

test('permanent own-device pair frames and both operator proofs match the Go-compatible golden vector', async () => {
  assert.equal(permanentOwnDevicePairDigest(terms), approvalDigest);
  for (const index of [0, 1]) {
    const expected = deviceScope(index);
    const signer = localSigner(index);
    assert.deepEqual(await signer.signPermanentOwnDeviceConfirmation({ terms, expected, reviewedDigest: approvalDigest,
      withCurrent: work => work(() => true), clock: () => nowMs }), confirmations[index]);
  }
  for (const { body, operation, label } of [
    { body: golden.issue, operation: preparePermanentOwnDevicePairOperatorAction(access, issue, golden.issue.operationId, nowMs), label: 'issue' },
    { body: golden.revoke, operation: preparePermanentOwnDevicePairOperatorAction({ ...access, head: issueHead }, revoke, golden.revoke.operationId,
      nowMs + 1000), label: 'revoke' },
  ]) {
    assert.equal(operation.path, 'own-device-pairs/' + label);
    const signature = sign(null, operation.frame, fixtureKey(68)).toString('base64url');
    assert.deepEqual({ ...operation.body, signature }, body);
  }
});

test('device signing requires the exact reviewed scope, current native approval and an unexpired lease', async () => {
  const expected = deviceScope(0);
  const signer = localSigner(0);
  const input = { terms, expected, reviewedDigest: approvalDigest, withCurrent: work => work(() => true), clock: () => nowMs };
  for (const diff of [
    { category: 'history' }, { category: 'own-preview' },
    { deviceIds: [...terms.deviceIds].reverse() }, { deviceIds: [expected.deviceId, expected.deviceId] },
    { grantId: 'other-grant' }, { rosterHead: 'f'.repeat(64) }, { generationId: 'f'.repeat(64) }, { permissionRevisions: [3, 18] },
    { expiresAtMs: terms.expiresAtMs + 1 }, { confirmUntilMs: nowMs }, { unexpected: true },
  ]) {
    assert.equal(preparePermanentOwnDeviceConfirmation({ ...terms, ...diff }, { expected, reviewedDigest: approvalDigest, nowMs }), null);
  }
  assert.equal(await signer.signPermanentOwnDeviceConfirmation({ ...input, reviewedDigest: 'f'.repeat(64) }), null);
  assert.equal(await signer.signPermanentOwnDeviceConfirmation({ ...input, expected: deviceScope(1) }), null);
  assert.equal(await signer.signPermanentOwnDeviceConfirmation({ ...input, withCurrent: work => work(() => false) }), null);
  for (const changedClock of [terms.confirmUntilMs, nowMs - 1]) {
    let at = nowMs;
    assert.equal(await signer.signPermanentOwnDeviceConfirmation({ ...input, clock: () => at, withCurrent: work => {
      at = changedClock;
      return work(() => true);
    } }), null);
  }
});

test('operator request and receipts reject changed witnesses, scope, revision, or server expiry', () => {
  const operationId = golden.issue.operationId;
  const operation = preparePermanentOwnDevicePairOperatorAction(access, issue, operationId, nowMs);
  const receipt = { head: issueHead, approvalDigest, revisions: [4, 18], expiresAtMs: terms.expiresAtMs, revoked: false };
  assert.deepEqual(readPermanentOwnDevicePairOperatorReceipt(receipt, operation), receipt);
  for (const diff of [
    { approvalDigest: 'f'.repeat(64) }, { revisions: [4, 19] }, { expiresAtMs: terms.expiresAtMs + 1 }, { revoked: true },
    { head: { ...issueHead, operation: golden.revoke.operationId } }, { category: terms.category },
  ]) {
    assert.equal(readPermanentOwnDevicePairOperatorReceipt({ ...receipt, ...diff }, operation), null);
  }
  assert.equal(preparePermanentOwnDevicePairOperatorAction({ ...access, scopes: 3 }, issue, operationId, nowMs), null);
  assert.equal(preparePermanentOwnDevicePairOperatorAction({ ...access, generationId: 'f'.repeat(64) }, issue, operationId, nowMs), null);
  assert.equal(preparePermanentOwnDevicePairOperatorAction(access, { ...issue, confirmations: [...confirmations].reverse() }, operationId, nowMs), null);
  assert.equal(preparePermanentOwnDevicePairOperatorAction(access, { ...issue, confirmations: [confirmations[0], {
    ...confirmations[1], signature: confirmations[1].signature + '=',
  }] }, operationId, nowMs), null);
  assert.equal(preparePermanentOwnDevicePairOperatorAction(access, issue, operationId, issue.validUntilMs), null);
});
