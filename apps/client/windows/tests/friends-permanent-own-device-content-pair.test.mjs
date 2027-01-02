import assert from 'node:assert/strict';
import { createPrivateKey, sign } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import pair from '../electron/friends-permanent-own-device-pair.cjs';
import { dm03DialogReview } from '../scripts/friends-dm03-installed-dialog.mjs';

const golden = JSON.parse(await readFile(new URL('./friends-permanent-own-device-pair.golden.json', import.meta.url), 'utf8'));
const floor = 2 ** 50;
const terms = { ...golden.terms, category: 'content-transfer', permissionRevisions: [floor, floor] };
const digest = pair.permanentOwnDevicePairDigest(terms);

test('installed DM03 confirmation binds exact transport and directional text actions', () => {
  const { grantId, ...common } = terms;
  const v2 = { ...common, category: 'content-transfer-v2', grantIds: ['a'.repeat(64), 'b'.repeat(64)] };
  const args = [v2.profileId, v2.deviceIds[1], v2.rosterHead, JSON.stringify(v2)];
  const transport = dm03DialogReview({ name: 'signPersistentOwnDeviceTransportVote', args });
  assert.deepEqual(transport.ids, [...v2.deviceIds, v2.relayId, v2.generationId,
    pair.permanentOwnDevicePairDigest(v2)]);
  assert.throws(() => dm03DialogReview({ name: 'signPersistentOwnDeviceTransportVote',
    args: [args[0], 'f'.repeat(64), args[2], args[3]] }));
  const peerId = 'c'.repeat(64);
  const action = role => dm03DialogReview({ name: 'queuePersistentOwnTextTransfer',
    args: [...args.slice(0, 3), peerId, digest, role] });
  assert.notEqual(action('sender').title, action('recipient').title);
  assert.deepEqual(action('recipient').ids, [args[1], peerId]);
  assert.throws(() => action('unknown'));
  assert.equal(dm03DialogReview({ name: 'unrelated', args }), null);
});
const key = seed => createPrivateKey({ format: 'der', type: 'pkcs8',
  key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.alloc(32, seed)]) });

test('content transport has a distinct domain, operator path and high revision range', () => {
  assert.notEqual(digest, golden.approvalDigest);
  assert.equal(pair.permanentOwnDevicePairDigest({ ...terms, permissionRevisions: [0, 0] }), null);
  assert.equal(pair.permanentOwnDevicePairDigest({ ...golden.terms, permissionRevisions: [floor, floor] }), null);
  const expected = { relayId: terms.relayId, generationId: terms.generationId, profileId: terms.profileId,
    rosterHead: terms.rosterHead, grantId: terms.grantId, permissionRevisions: terms.permissionRevisions,
    expiresAtMs: terms.expiresAtMs, deviceId: terms.deviceIds[0], peerDeviceId: terms.deviceIds[1] };
  const prepared = pair.preparePermanentOwnDeviceConfirmation(terms,
    { expected, reviewedDigest: digest, nowMs: golden.nowMs });
  assert.ok(prepared);
  const confirmations = terms.deviceIds.map((deviceId, index) => ({ deviceId, digest, signature: sign(null,
    pair.preparePermanentOwnDeviceConfirmation(terms, { expected: { ...expected,
      deviceId, peerDeviceId: terms.deviceIds[1 - index] }, reviewedDigest: digest,
    nowMs: golden.nowMs }).frame, key(65 + index)).toString('base64url') }));
  const issue = pair.preparePermanentOwnDevicePairOperatorAction(golden.access,
    { kind: 'issue', openedAtMs: golden.nowMs, validUntilMs: golden.issue.validUntilMs,
      terms, reviewedDigest: digest, confirmations }, golden.issue.operationId, golden.nowMs);
  assert.equal(issue.path, 'own-device-content-pairs/issue');
  assert.equal(issue.body.category, 'content-transfer');
  const revoke = pair.preparePermanentOwnDevicePairOperatorAction({ ...golden.access,
    head: { revision: 10, operation: golden.issue.operationId, digest: golden.revoke.headDigest } },
  { kind: 'revoke', purpose: 'content-transfer', openedAtMs: golden.nowMs,
    validUntilMs: golden.revoke.validUntilMs, profileId: terms.profileId, deviceIds: terms.deviceIds,
    permissionRevisions: [floor + 1, floor + 1], approvalDigest: digest, expiresAtMs: terms.expiresAtMs },
  golden.revoke.operationId, golden.nowMs);
  assert.equal(revoke?.path, 'own-device-content-pairs/revoke');
  assert.notEqual(issue.frame.toString(), revoke.frame.toString());
});

test('v2 content transport binds two different grants to their exact signing devices', () => {
  const grants = ['a'.repeat(64), 'b'.repeat(64)];
  const v2 = { ...terms, category: 'content-transfer-v2', grantIds: grants };
  delete v2.grantId;
  const v2Digest = pair.permanentOwnDevicePairDigest(v2);
  assert.match(v2Digest, /^[a-f0-9]{64}$/);
  assert.notEqual(v2Digest, digest);
  assert.equal(pair.permanentOwnDevicePairDigest({ ...v2, grantId: terms.grantId }), null);
  assert.equal(pair.permanentOwnDevicePairDigest({ ...v2, grantIds: [grants[0], grants[0]] }), null);
  const confirmations = v2.deviceIds.map((deviceId, index) => {
    const expected = { relayId: v2.relayId, generationId: v2.generationId, profileId: v2.profileId,
      rosterHead: v2.rosterHead, grantId: grants[index], permissionRevisions: v2.permissionRevisions,
      expiresAtMs: v2.expiresAtMs, deviceId, peerDeviceId: v2.deviceIds[1 - index] };
    const prepared = pair.preparePermanentOwnDeviceConfirmation(v2,
      { expected, reviewedDigest: v2Digest, nowMs: golden.nowMs });
    assert.ok(prepared);
    assert.equal(pair.preparePermanentOwnDeviceConfirmation(v2,
      { expected: { ...expected, grantId: grants[1 - index] }, reviewedDigest: v2Digest, nowMs: golden.nowMs }), null);
    return { deviceId, digest: v2Digest, signature: sign(null, prepared.frame, key(65 + index)).toString('base64url') };
  });
  const issue = pair.preparePermanentOwnDevicePairOperatorAction(golden.access,
    { kind: 'issue', openedAtMs: golden.nowMs, validUntilMs: golden.issue.validUntilMs,
      terms: v2, reviewedDigest: v2Digest, confirmations }, golden.issue.operationId, golden.nowMs);
  assert.equal(issue.path, 'own-device-content-pairs/issue');
  assert.equal(issue.body.firstGrantId, grants[0]);
  assert.equal(issue.body.secondGrantId, grants[1]);
  assert.ok(!Object.hasOwn(issue.body, 'grantId'));
});
