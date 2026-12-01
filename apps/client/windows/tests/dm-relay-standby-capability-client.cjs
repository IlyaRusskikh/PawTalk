'use strict';

const assert = require('node:assert/strict');
const { createPrivateKey, createPublicKey } = require('node:crypto');
const { once } = require('node:events');
const { readFileSync } = require('node:fs');
const { connect } = require('node:tls');
const { openRelayMailbox } = require('../electron/dm-relay-mailbox.cjs');
const { signRelayDeviceChallenge } = require('../electron/dm-relay-session.cjs');
const { friendsStandbyProposalCapability: proposal, friendsStandbyTextCapability: text,
  signFriendsReadReceiptCapability, signFriendsStandbyCapability, verifyFriendsStandbyCapability } =
  require('../electron/friends-read-receipt-capability.cjs');
const { openNativeStandbyCapability, loadNativeStandbyCapability, isNativeStandbyCapability } =
  require('../electron/friends-native-standby-capability.cjs');

const signal = AbortSignal.timeout(20_000);
const handoff = { signal, withSend: start => start() };
const denied = { code: 'DM_RELAY_MAILBOX_DENIED' };
const signalPin = byte => Buffer.concat([Buffer.of(5), Buffer.alloc(32, byte)]).toString('base64url');
const privateKey = device => createPrivateKey({ format: 'der', type: 'pkcs8', key:
  Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(device.seed, 'base64')]) });
const storage = {
  records: new Map(),
  transaction(work, beforeCommit) {
    const tx = {
      getState: (space, key) => this.records.has(space + key) ? Buffer.from(this.records.get(space + key)) : null,
      putState: (space, key, value) => this.records.set(space + key, Buffer.from(value)),
      removeState: (space, key) => this.records.delete(space + key),
    };
    return Promise.resolve(work(tx)).then(result => { beforeCommit?.(); return result; });
  },
};

async function open(endpoint, label, device, scopes = 12) {
  const endpointURL = new URL(endpoint.Origin);
  const origin = 'https://' + label + '-capability.pawtalk.app';
  const deviceKey = privateKey(device);
  const { profileId, deviceId, rosterHead } = device;
  const route = Object.freeze({ origin, tlsFingerprint: endpoint.Fingerprint, relayId: endpoint.RelayID, generationId: endpoint.GenerationID });
  const expected = { profileId, deviceId, rosterHead, relayId: route.relayId, generationId: route.generationId,
    fingerprint: route.tlsFingerprint, scopes };
  const mailbox = await openRelayMailbox({ origin, expected, signal,
    signChallenge: fields => signRelayDeviceChallenge({ ...fields, deviceKey, clock: () => endpoint.NowMS, maxChallengeMs: 30_000 }),
    async openTLS(selected, fingerprint, { signal: abort }) {
      assert.equal(selected, origin);
      assert.equal(fingerprint, route.tlsFingerprint);
      const socket = connect({ host: endpointURL.hostname, port: Number(endpointURL.port), ca: endpoint.CertPEM, rejectUnauthorized: true,
        minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ALPNProtocols: ['http/1.1'], signal: abort });
      await once(socket, 'secureConnect', { signal: abort });
      return { origin, socket };
    } });
  return { mailbox, deviceKey, route, profileId, deviceId, rosterHead, now: endpoint.NowMS };
}

function proof(actor, feature, override) {
  const { deviceKey: devicePrivateKey, profileId, deviceId, rosterHead, route: { relayId, generationId }, now } = actor;
  const claim = { devicePrivateKey, profileId, deviceId, rosterHead, relayId, generationId,
    signalPublicKey: signalPin(8), issuedAtMs: now, expiresAtMs: now + 35_000, ...override };
  return feature ? signFriendsStandbyCapability(feature, claim) : signFriendsReadReceiptCapability(claim);
}

function target(peer, feature, digest) {
  return { feature, digest, peerProfileId: peer.profileId, peerDeviceId: peer.deviceId, peerRosterHead: peer.rosterHead };
}

function scope(local, peer, digest, active, primary) {
  const context = { localProfileId: local.profileId, localDeviceId: local.deviceId, peerProfileId: peer.profileId,
    peerDeviceId: peer.deviceId, route: primary ?? local.route };
  const peerDevice = { peerProfileId: peer.profileId, deviceId: peer.deviceId, rosterHead: peer.rosterHead,
    deviceKey: createPublicKey(peer.deviceKey).export({ format: 'jwk' }).x, expiresAtMs: local.now + 50_000 };
  const identity = { context, pin: signalPin(8), peerDevice };
  const exact = { route: local.route, routeBinding: { digest, sendRevision: 1, receiveRevision: 1 }, mailbox: local.mailbox,
    expiresAtMs: local.now + 50_000, requireCurrent: active };
  const withAuthority = work => active() ? work() : null;
  return primary ? { ...exact, carrier: identity, verify: active, withAuthority }
    : { ...exact, ...identity, verifyPair: active, withCurrent: withAuthority };
}

async function main() {
  const { primary, standby, old } = JSON.parse(readFileSync(0, 'utf8'));
  const actors = [];
  async function connectDevice(endpoint, label, index, scopes) {
    const actor = await open(endpoint, label, endpoint.Devices[index], scopes);
    actors.push(actor);
    return actor;
  }
  try {
    const a = await connectDevice(primary, 'primary', 0);
    const ap = await connectDevice(primary, 'primary', 1);
    const oldPeer = await connectDevice(old, 'legacy', 0);
    assert.equal(oldPeer.mailbox.supportsStandbyCapability, false);
    assert.equal(oldPeer.mailbox.supportsReadReceiptCapability, true);
    await assert.rejects(oldPeer.mailbox.publishStandbyCapability({ proof: proof(oldPeer, proposal) }, handoff), denied);
    const aTarget = target(ap, proposal, primary.Digest);
    const aProof = proof(ap, proposal);
    assert.equal(a.mailbox.supportsStandbyCapability, true);
    await ap.mailbox.publishStandbyCapability({ proof: aProof }, handoff);
    await ap.mailbox.publishStandbyCapability({ proof: aProof }, handoff);
    await assert.rejects(a.mailbox.getStandbyCapability(aTarget, handoff), denied);
    await a.mailbox.confirmDirectConsent({ digest: primary.Digest }, handoff);
    await ap.mailbox.confirmDirectConsent({ digest: primary.Digest }, handoff);
    assert.deepEqual(await a.mailbox.getStandbyCapability(aTarget, handoff), aProof);
    const receipt = proof(ap, null);
    await ap.mailbox.publishReadReceiptCapability({ proof: receipt }, handoff);
    assert.deepEqual(await a.mailbox.getReadReceiptCapability({ digest: primary.Digest }, handoff), receipt);
    assert.equal(verifyFriendsStandbyCapability(text, { proof: aProof }), null);
    const aScope = scope(a, ap, primary.Digest, () => true);
    const aInputs = { lease: aScope, storage, feature: proposal, signal, clock: () => a.now };
    const aCap = await openNativeStandbyCapability(aInputs);
    assert.equal(isNativeStandbyCapability(aCap, proposal, aScope), true);
    assert.equal(await aCap.verify({}), true);
    assert.equal(await aCap.verify({}, aCap.expiresAtMs + 1), false);
    assert.equal(await openNativeStandbyCapability({ ...aInputs, feature: text }), null);
    assert.equal(await openNativeStandbyCapability({ ...aInputs, lease: { ...aScope, pin: signalPin(9) } }), null);

    const b = await connectDevice(standby, 'standby', 0);
    const bp = await connectDevice(standby, 'standby', 1);
    const outsider = await connectDevice(standby, 'standby', 2);
    const bProof = proof(bp, text);
    assert.notEqual(a.route.tlsFingerprint, b.route.tlsFingerprint);
    assert.notEqual(a.route.relayId, b.route.relayId);
    assert.notEqual(a.route.generationId, b.route.generationId);
    assert.equal(b.mailbox.supportsRouteCandidateConsent, true);
    await bp.mailbox.publishStandbyCapability({ proof: bProof }, handoff);
    const wait = { rendezvousId: '4'.repeat(64), expiresAtMs: b.now + 15_000 };
    assert.deepEqual(await b.mailbox.joinRouteCandidateConsent({ ...wait, peerProfileId: bp.profileId, peerDeviceId: bp.deviceId }, handoff),
      { status: 'waiting' });
    const { digest: bDigest } = await bp.mailbox.joinRouteCandidateConsent({ ...wait, peerProfileId: b.profileId, peerDeviceId: b.deviceId }, handoff);
    const bTarget = target(bp, text, bDigest);
    await assert.rejects(b.mailbox.getStandbyCapability(bTarget, handoff), denied);
    await b.mailbox.confirmDirectConsent({ digest: bDigest }, handoff);
    await assert.rejects(b.mailbox.getStandbyCapability(bTarget, handoff), denied);
    await bp.mailbox.confirmDirectConsent({ digest: bDigest }, handoff);
    assert.deepEqual(await b.mailbox.getStandbyCapability(bTarget, handoff), bProof);
    assert.equal(await b.mailbox.getStandbyCapability({ ...bTarget, feature: proposal }, handoff), null);
    await assert.rejects(outsider.mailbox.getStandbyCapability(bTarget, handoff), denied);
    await assert.rejects(b.mailbox.getStandbyCapability({ ...bTarget, digest: primary.Digest }, handoff), denied);
    assert.equal(verifyFriendsStandbyCapability(text, { proof: bProof, device: aScope.peerDevice, peerProfileId: bp.profileId,
      signalPublicKey: signalPin(8), relayId: b.route.relayId, generationId: 'f'.repeat(64), nowMs: b.now }), null);

    let active = true;
    let now = b.now;
    const bScope = scope(b, bp, bDigest, () => active, a.route);
    const bInputs = { lease: bScope, storage, feature: text, signal, clock: () => now };
    assert.equal(await openNativeStandbyCapability({ ...bInputs, feature: proposal }), null);
    const bCap = await openNativeStandbyCapability(bInputs);
    assert.equal(isNativeStandbyCapability(bCap, text, bScope), true);
    assert.equal(isNativeStandbyCapability(bCap, text, aScope), false);
    assert.equal(await bCap.verify({}), true);
    const localB = { ...bScope, mailbox: undefined };
    const cached = await loadNativeStandbyCapability({ ...bInputs, lease: localB });
    assert.equal(isNativeStandbyCapability(cached, text, localB), true);
    assert.equal(await storage.transaction(tx => cached.verify(tx)), true);
    assert.equal(await loadNativeStandbyCapability({ ...bInputs, lease: { ...localB,
      routeBinding: { ...localB.routeBinding, sendRevision: 2 } } }), null);
    active = false;
    assert.equal(await storage.transaction(tx => cached.verify(tx)), false);
    active = true;
    now = cached.expiresAtMs;
    assert.equal(await loadNativeStandbyCapability({ ...bInputs, lease: localB }), null);
    now = b.now;
    assert.equal(await loadNativeStandbyCapability({ ...bInputs, lease: localB }), null);
    assert.equal(await openNativeStandbyCapability(bInputs), null, 'a backward clock and a repeated signed proof do not re-open observed expiry');
    console.log('PASS signed standby capabilities over pinned A and B TLS');
  } finally { for (const actor of actors) actor.mailbox.close(); }
}

main().catch(error => { console.error(error.stack); process.exitCode = 1; });
