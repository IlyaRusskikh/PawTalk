import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import test from 'node:test';
import { signatureFrame } from '../../../../shared/framing.mjs';
import reader from '../electron/friends-common-community-read.cjs';

const scope = { project: 'pawtalk-012345abcdef', serverId: '1'.repeat(32),
  cutoverDigest: '2'.repeat(64), relayId: '3'.repeat(64), generationId: '4'.repeat(64) };
const nowMs = 1_700_000_000_000;
const query = { version: 1, serverId: scope.serverId, cutoverDigest: scope.cutoverDigest,
  relayId: scope.relayId, generationId: scope.generationId,
  ownerFriendsProfileId: '5'.repeat(64), peerFriendsProfileId: '6'.repeat(64),
  communityProfileId: '7'.repeat(64), purpose: 'shared-community-card-v1',
  friendsDeviceId: '8'.repeat(64), friendsRosterHead: '9'.repeat(64),
  nonce: 'a'.repeat(64), expiresAtMs: nowMs + 4000 };
const hash = value => createHash('sha256').update(value).digest('hex');

test('matches Go Host read query and present/absent commitment vectors', () => {
  const q = reader.sharedCommunityReadQueryDigest(query);
  assert.equal(q, '779a5fec4fdb533bd0c6123663fae92c7132b366392be6c6874626b24b40ced8');
  const result = (found, revision, state, actionDigest) => hash(signatureFrame(
    'pawtalk-shared-community-consent-read-result-v1', q, found ? 'present' : 'absent',
    found ? String(revision) : '0', found ? state : '-', found ? actionDigest : '-'));
  assert.equal(result(true, 2, 'revoked', 'b'.repeat(64)),
    'a63dc34da49191a137eae7ca40f1593cc76eba2fd829048c4552d733ca3cd9d5');
  assert.equal(result(false), '5a0f0bcba0469ab07cd33a7d278175a7986dd7b7ce8caceba306bef1161e5d9f');
});

test('accepts only exact fresh Host-signed row and rejects unsigned absence', () => {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const pinnedHostKey = Buffer.from(publicKey.export({ format: 'jwk' }).x, 'base64url');
  const issuerKeyId = hash(pinnedHostKey);
  const head = { sequence: 2, operationId: 'c'.repeat(64), authorityDigest: 'd'.repeat(64) };
  const readDigest = reader.sharedCommunityReadQueryDigest(query);
  const make = (found, revision, state, actionDigest) => {
    const requestDigest = hash(signatureFrame('pawtalk-shared-community-consent-read-result-v1',
      readDigest, found ? 'present' : 'absent', found ? String(revision) : '0',
      found ? state : '-', found ? actionDigest : '-'));
    const hostAttestation = { schema: 1, scope, head, requestDigest,
      proofNonce: query.nonce, expiresAtMs: query.expiresAtMs,
      issuerKeyId, signature: '' };
    const frame = signatureFrame('pawtalk-community-disclosure-client-attestation-v1',
      scope.project, scope.serverId, scope.cutoverDigest, scope.relayId, scope.generationId,
      String(head.sequence), head.operationId, head.authorityDigest,
      requestDigest, query.nonce, String(query.expiresAtMs), issuerKeyId);
    hostAttestation.signature = sign(null, frame, privateKey).toString('base64url');
    return found ? { found, revision, state, actionDigest, authorityHead: head, hostAttestation } :
      { found, authorityHead: head, hostAttestation };
  };
  const verify = reply => reader.verifySharedCommunityReadReply({ query, reply,
    expectedScope: scope, pinnedHostKey, clock: () => nowMs });
  const present = make(true, 2, 'revoked', 'b'.repeat(64));
  assert.equal(verify(present)?.status, 'revoked');
  assert.equal(verify(make(false))?.status, 'absent');
  assert.equal(verify({ ...present, state: 'active' }), null);
  assert.equal(verify({ ...present, authorityHead: { ...head, sequence: 3 } }), null);
  assert.equal(verify({ ...make(false), hostAttestation: null }), null);
  assert.equal(reader.verifySharedCommunityReadReply({ query, reply: present,
    expectedScope: scope, pinnedHostKey, clock: () => nowMs + 4000 }), null);
});
