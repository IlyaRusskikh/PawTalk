import assert from 'node:assert/strict';
import { createHash, createPublicKey, verify } from 'node:crypto';
import { createRequire } from 'node:module';
import test from 'node:test';
import { signatureFrame } from '../../../../shared/framing.mjs';

const require = createRequire(import.meta.url);
const { FriendsDeviceIdentity } = require('../electron/friends-device-identity.cjs');
const { readTemporaryOwnDeviceConsentOffer, temporaryOwnDeviceConsentOfferDigest, temporaryOwnDeviceConsentConfirmFrame,
  readTemporaryOwnDeviceConsentPrepare, readTemporaryOwnDeviceConsentConfirm, readTemporaryOwnDeviceConsentRevoke,
  readTemporaryOwnDeviceConsentConfirmation, readTemporaryOwnDeviceConsentRevocation } =
  require('../electron/friends-temporary-own-device-consent.cjs');

const terms = { relayId: '1'.repeat(64), generationId: '2'.repeat(64), profileId: '3'.repeat(64),
  deviceIds: ['4'.repeat(64), '5'.repeat(64)], rosterHead: '6'.repeat(64), witnessRevisions: [13, 35],
  permissionRevisions: [0, 40], nonce: '7'.repeat(64), challengeExpiresAtMs: 1800000000500,
  permissionExpiresAtMs: 1800000000700 };
const nowMs = 1800000000000;
const expected = { relayId: terms.relayId, generationId: terms.generationId, profileId: terms.profileId,
  deviceId: terms.deviceIds[1], peerDeviceId: terms.deviceIds[0], rosterHead: terms.rosterHead };
const offer = fields => ({ ...fields, digest: temporaryOwnDeviceConsentOfferDigest(fields) });

test('temporary own-device offer frames exact Relay, generation, roster and both ordered revisions', () => {
  const frame = signatureFrame('pawtalk-temporary-own-device-consent-v1', terms.relayId, terms.generationId,
    terms.profileId, terms.deviceIds[0], terms.deviceIds[1], terms.rosterHead, '13', '35', '0', '40', terms.nonce,
    '1800000000500', '1800000000700');
  const signed = offer(terms);
  assert.equal(signed.digest, createHash('sha256').update(frame).digest('hex'));
  const result = readTemporaryOwnDeviceConsentOffer(signed, { expected, nowMs });
  assert.deepEqual(result, signed);
  assert.ok(Object.isFrozen(result));
  for (const field of ['deviceIds', 'witnessRevisions', 'permissionRevisions']) {
    assert.ok(Object.isFrozen(result[field]));
    assert.notEqual(result[field], signed[field]);
  }
  assert.deepEqual(temporaryOwnDeviceConsentConfirmFrame(signed.digest, expected.deviceId),
    signatureFrame('pawtalk-temporary-own-device-confirm-v1', signed.digest, expected.deviceId));
  assert.ok(readTemporaryOwnDeviceConsentOffer(offer({ ...terms, permissionExpiresAtMs: terms.challengeExpiresAtMs }),
    { expected, nowMs }));
});

test('offer validation rejects malformed terms, modified transcripts and other authorities', () => {
  const signed = offer(terms);
  for (const field of Object.keys(expected)) {
    assert.equal(readTemporaryOwnDeviceConsentOffer(signed, { expected: { ...expected, [field]: '8'.repeat(64) }, nowMs }), null);
  }
  assert.equal(readTemporaryOwnDeviceConsentOffer(signed, { expected: { ...expected, peerDeviceId: expected.deviceId }, nowMs }), null);
  assert.equal(readTemporaryOwnDeviceConsentOffer(signed, { expected, nowMs: terms.challengeExpiresAtMs }), null);
  for (const changes of [{ nonce: '8'.repeat(64) }, { witnessRevisions: [35, 13] }, { permissionRevisions: [40, 0] },
    { challengeExpiresAtMs: terms.challengeExpiresAtMs + 1 }, { permissionExpiresAtMs: terms.permissionExpiresAtMs + 1 },
    { digest: '8'.repeat(64) }, { ignored: true }]) {
    assert.equal(readTemporaryOwnDeviceConsentOffer({ ...signed, ...changes }, { expected, nowMs }), null);
  }
  for (const changes of [{ deviceIds: [...terms.deviceIds].reverse() }, { deviceIds: [expected.deviceId, expected.deviceId] },
    { witnessRevisions: Array(2) }, { witnessRevisions: [1, 0] }, { permissionRevisions: [1, -1] },
    { permissionRevisions: [1, Number.MAX_SAFE_INTEGER] }, { permissionExpiresAtMs: terms.challengeExpiresAtMs - 1 },
    { nonce: 'a'.repeat(63) + '\n' }]) {
    assert.equal(temporaryOwnDeviceConsentOfferDigest({ ...terms, ...changes }), null);
  }
});

test('control request and response readers allow only exact canonical members', () => {
  const peerDeviceId = expected.peerDeviceId;
  const prepare = { peerDeviceId };
  const confirm = { peerDeviceId, digest: offer(terms).digest, signature: Buffer.alloc(64).toString('base64url') };
  const revoke = { peerDeviceId, digest: confirm.digest, requestId: '8'.repeat(64) };
  for (const [read, body] of [[readTemporaryOwnDeviceConsentPrepare, prepare], [readTemporaryOwnDeviceConsentConfirm, confirm],
    [readTemporaryOwnDeviceConsentRevoke, revoke]]) {
    assert.deepEqual(read(body), body);
    assert.equal(read({ ...body, peerDeviceId: 'A' + peerDeviceId.slice(1) }), null);
    assert.equal(read({ ...body, route: 'private' }), null);
    assert.equal(read(null), null);
  }
  assert.equal(readTemporaryOwnDeviceConsentConfirm({ ...confirm, signature: confirm.signature.slice(0, -1) + 'B' }), null);
  assert.equal(readTemporaryOwnDeviceConsentConfirm({ ...confirm, signature: confirm.signature + '=' }), null);
  assert.equal(readTemporaryOwnDeviceConsentRevoke({ ...revoke, requestId: 'short' }), null);
  assert.equal(readTemporaryOwnDeviceConsentRevoke({ peerDeviceId, requestId: revoke.requestId }), null);
  for (const status of ['waiting', 'active']) {
    assert.deepEqual(readTemporaryOwnDeviceConsentConfirmation({ status }), { status });
    assert.equal(readTemporaryOwnDeviceConsentRevocation({ status }), null);
  }
  assert.equal(readTemporaryOwnDeviceConsentConfirmation({ status: 'revoked' }), null);
  assert.equal(readTemporaryOwnDeviceConsentConfirmation({ status: 'active', expiresAtMs: nowMs }), null);
  assert.deepEqual(readTemporaryOwnDeviceConsentRevocation({ status: 'revoked' }), { status: 'revoked' });
});

test('protected device signer checks exact local actor and held authority immediately before signing', async () => {
  const records = new Map();
  const credentials = { async load(slot) { return records.get(slot) ?? null; }, async save(slot, value) { records.set(slot, value); } };
  const devices = new FriendsDeviceIdentity({ credentials, friendsIdentity: { async get() { return { profileId: terms.profileId }; } } });
  const device = await devices.create(terms.profileId);
  const scope = { ...expected, deviceId: device.deviceId };
  const signed = offer({ ...terms, deviceIds: [device.deviceId, scope.peerDeviceId].sort() });
  const signerInput = { offer: signed, expected: scope, clock: () => nowMs, withCurrent: work => work(() => true) };
  const signature = await devices.signTemporaryOwnDeviceConsent(signerInput);
  const verifier = createPublicKey({ format: 'jwk', key: { kty: 'OKP', crv: 'Ed25519', x: device.deviceKey } });
  assert.ok(verify(null, temporaryOwnDeviceConsentConfirmFrame(signed.digest, device.deviceId), verifier,
    Buffer.from(signature, 'base64url')));
  assert.equal(verify(null, temporaryOwnDeviceConsentConfirmFrame(signed.digest, scope.peerDeviceId), verifier,
    Buffer.from(signature, 'base64url')), false);
  assert.equal(await devices.signTemporaryOwnDeviceConsent({ ...signerInput,
    expected: { ...scope, deviceId: scope.peerDeviceId, peerDeviceId: scope.deviceId } }), null);
  assert.equal(await devices.signTemporaryOwnDeviceConsent({ ...signerInput, withCurrent: work => work(() => false) }), null);
  assert.equal(await devices.signTemporaryOwnDeviceConsent({ ...signerInput, withCurrent: work => work(async () => true) }), null);
  for (const later of [signed.challengeExpiresAtMs, nowMs - 1]) {
    let now = nowMs;
    assert.equal(await devices.signTemporaryOwnDeviceConsent({ ...signerInput, clock: () => now,
      withCurrent: async work => { now = later; return work(() => true); } }), null);
  }
  const controller = new AbortController();
  await assert.rejects(devices.signTemporaryOwnDeviceConsent({ ...signerInput, signal: controller.signal,
    withCurrent: async work => { controller.abort(); return work(() => true); } }), { name: 'AbortError' });
});
