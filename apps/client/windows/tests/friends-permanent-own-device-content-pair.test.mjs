import assert from 'node:assert/strict';
import { createPrivateKey, sign } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import pair from '../electron/friends-permanent-own-device-pair.cjs';

const golden = JSON.parse(await readFile(new URL('./friends-permanent-own-device-pair.golden.json', import.meta.url), 'utf8'));
const floor = 2 ** 50;
const terms = { ...golden.terms, category: 'content-transfer', permissionRevisions: [floor, floor] };
const digest = pair.permanentOwnDevicePairDigest(terms);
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
