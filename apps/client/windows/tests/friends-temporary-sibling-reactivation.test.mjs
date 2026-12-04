import assert from 'node:assert/strict';
import { createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import signerModule from '../electron/friends-device-identity.cjs';
import wire from '../electron/friends-temporary-sibling-reactivation.cjs';

const golden = JSON.parse(await readFile(new URL('./friends-temporary-sibling-reactivation.golden.json', import.meta.url), 'utf8'));
const { FriendsDeviceIdentity, friendsDeviceCredentialSlot, encodeFriendsDeviceCredential } = signerModule;
const { readTemporarySiblingReactivationOffer, readTemporarySiblingReactivationVote, temporarySiblingReactivationVoteFrame } = wire;
const id = digit => digit.repeat(64);
const nowMs = 1_800_000_000_000;
const offer = { digest: golden.digest, peerProfileId: id('a'), peerDeviceId: id('b'), challengeExpiresAtMs: nowMs + 5000,
  routeExpiresAtMs: nowMs + 10000, localRosterHead: id('c'), peerRosterHead: id('d') };
const expected = { digest: golden.predecessor, localProfileId: golden.profileId, localDeviceId: golden.deviceId,
  peerProfileId: offer.peerProfileId, peerDeviceId: offer.peerDeviceId, temporaryRoom: golden.room,
  rosterHeads: { localRosterHead: offer.localRosterHead, peerRosterHead: offer.peerRosterHead } };
const privateKey = createPrivateKey({ format: 'der', type: 'pkcs8', key: Buffer.concat([
  Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.alloc(32, 99),
]) });

test('temporary sibling reactivation votes match the Go-compatible golden signature', () => {
  const frame = temporarySiblingReactivationVoteFrame(golden);
  assert.equal(sign(null, frame, privateKey).toString('base64url'), golden.signature);
  const key = createPublicKey({ format: 'jwk', key: { kty: 'OKP', crv: 'Ed25519', x: golden.publicKey } });
  for (const diff of [{ deviceId: id('a') }, { predecessor: id('a') }, { digest: id('a') },
    { room: { ...golden.room, generationId: id('a') } }]) {
    assert.equal(verify(null, temporarySiblingReactivationVoteFrame({ ...golden, ...diff }), key,
      Buffer.from(golden.signature, 'base64url')), false);
  }
});

test('offers and votes bind the exact predecessor and both previously approved roster devices', () => {
  assert.deepEqual(readTemporarySiblingReactivationOffer(offer, expected, nowMs), offer);
  for (const diff of [{ digest: expected.digest }, { peerProfileId: id('b') }, { peerDeviceId: id('a') },
    { localRosterHead: id('d') }, { peerRosterHead: id('c') }, { challengeExpiresAtMs: nowMs },
    { routeExpiresAtMs: offer.challengeExpiresAtMs }, { unknown: true }]) {
    assert.equal(readTemporarySiblingReactivationOffer({ ...offer, ...diff }, expected, nowMs), null);
  }
  const vote = { anchorDigest: golden.predecessor, digest: golden.digest, signature: golden.signature };
  assert.deepEqual(readTemporarySiblingReactivationVote(vote), vote);
  assert.equal(readTemporarySiblingReactivationVote({ ...vote, digest: vote.anchorDigest }), null);
  assert.equal(readTemporarySiblingReactivationVote({ ...vote, signature: vote.signature + '=' }), null);
  assert.equal(readTemporarySiblingReactivationVote({ ...vote, episodeId: id('e') }), null);
});

test('protected device signer checks exact native approval, own device and deadline under a live fence', async () => {
  const profileId = golden.profileId;
  const privateRecord = encodeFriendsDeviceCredential(profileId, privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64url'));
  const identity = new FriendsDeviceIdentity({ friendsIdentity: { async get() { return { profileId }; } },
    credentials: { async load(slot) { return slot === friendsDeviceCredentialSlot(profileId) ? privateRecord : null; } } });
  const input = { offer, expected, reviewedDigest: golden.digest, clock: () => nowMs, withCurrent: work => work(() => true) };
  assert.equal(await identity.signTemporarySiblingReactivation(input), golden.signature);
  assert.equal(await identity.signTemporarySiblingReactivation({ ...input, reviewedDigest: id('e') }), null);
  assert.equal(await identity.signTemporarySiblingReactivation({ ...input, expected: { ...expected, localDeviceId: id('e') } }), null);
  assert.equal(await identity.signTemporarySiblingReactivation({ ...input, withCurrent: work => work(() => false) }), null);
  let at = nowMs;
  assert.equal(await identity.signTemporarySiblingReactivation({ ...input, clock: () => at, withCurrent: work => {
    at = offer.challengeExpiresAtMs;
    return work(() => true);
  } }), null);
});
