'use strict';

const { randomBytes } = require('node:crypto');
const { createDMSignalBinding } = require('./dm-signal-binding.cjs');
const { readFriendsSignalIdentity } = require('./friends-signal-local-setup.cjs');
const { readPinnedSignalKey } = require('./friends-native-direct-inbox.cjs');
const { nativeInteractiveScope } = require('./friends-native-interactive-scope.cjs');
const { encodeTemporaryRouteRendezvous, prepareTemporaryRouteRendezvous,
  readSignedTemporaryRouteRendezvous } =
  require('./friends-temporary-route-rendezvous.cjs');
const { recordOutgoingAcceptance } = require('./dm-outgoing-history.cjs');
const { readAuthenticatedDirectMailboxStorage } = require('./dm-relay-mailbox.cjs');

const namespace = 'friends-temp-route-outbox';
const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const unavailable = Object.freeze({ status: 'unavailable' });
const keyFor = ({ profileId, deviceId, peerId, peerDeviceId }) =>
  [profileId, deviceId, peerId, peerDeviceId].join('.');
const same = (left, right) => JSON.stringify(left) === JSON.stringify(right);
class RendezvousAuthorityLost extends Error {}

async function readPacket(tx, input) {
  const raw = await tx.getState(namespace, keyFor(input));
  if (raw === null) return null;
  let bytes;
  try {
    if (!Buffer.isBuffer(raw) || !raw.length || raw.length > 8192) throw new Error('Invalid temporary route outbox');
    const packet = JSON.parse(raw.toString('utf8'));
    const proof = readSignedTemporaryRouteRendezvous(packet.proof);
    bytes = typeof packet.ciphertext === 'string' ? Buffer.from(packet.ciphertext, 'base64') : null;
    if (Object.keys(packet).length !== 7 || packet.version !== 1 || !proof || !bytes?.length || bytes.length > 4096 ||
        bytes.toString('base64') !== packet.ciphertext || !id(packet.carrierDigest) ||
        !positive(packet.choiceRevision) || !positive(packet.envelopeExpiresAtMs) ||
        packet.envelopeExpiresAtMs > proof.rendezvous.expiresAtMs || typeof packet.accepted !== 'boolean' ||
        proof.address.senderProfileId !== input.profileId || proof.address.senderDeviceId !== input.deviceId ||
        proof.address.recipientProfileId !== input.peerId || proof.address.recipientDeviceId !== input.peerDeviceId ||
        JSON.stringify(packet) !== raw.toString('utf8')) {
      throw new Error('Invalid temporary route outbox');
    }
    return packet;
  } finally { raw.fill(0); bytes?.fill(0); }
}

async function writePacket(tx, input, packet) {
  const raw = Buffer.from(JSON.stringify(packet));
  try { await tx.putState(namespace, keyFor(input), raw); }
  finally { raw.fill(0); }
}

function matchesChoice(proof, choice) {
  return proof.episodeId === choice.episodeId && proof.room.serverId === choice.serverId &&
    proof.room.authorityId === choice.authorityId && proof.room.relayId === choice.relayId &&
    proof.room.generationId === choice.generationId;
}

// A is a qualified, already accepted E2EE carrier. B is only a signed
// candidate until both exact devices independently select and confirm it.
function createNativeTemporaryRendezvousSender({ api, identity, devices, acquireCarrier, choice, clock = Date.now }) {
  if (typeof identity?.issueTemporaryRouteRendezvous !== 'function' || typeof devices?.get !== 'function' ||
      typeof acquireCarrier !== 'function' || typeof choice?.readCurrent !== 'function' ||
      typeof choice?.withCurrentTransaction !== 'function' || typeof choice?.withCurrentHandoff !== 'function') {
    throw new TypeError('Trusted temporary rendezvous sender required');
  }
  const sending = new Set();
  async function scoped(input, localOnly, work) {
    const { storage, profileId, peerId, peerDeviceId, signal, requireCurrent } = input ?? {};
    if (![profileId, peerId, peerDeviceId].every(id) || profileId === peerId ||
        !(signal instanceof AbortSignal) || typeof storage?.transaction !== 'function' ||
        typeof requireCurrent !== 'function') return unavailable;
    const live = () => !signal.aborted && requireCurrent() === true && positive(clock());
    const local = await devices.get(profileId);
    if (!live() || local?.profileId !== profileId || !id(local.deviceId)) return unavailable;
    const scope = { ...input, deviceId: local.deviceId };
    const lease = await acquireCarrier({ profileId, peerId, peerDeviceId,
      route: input.carrierRoute, signal, requireCurrent: live, localOnly });
    try {
      const carrier = nativeInteractiveScope(lease, true);
      if (!carrier || !lease?.pin || typeof lease.verifyPair !== 'function' ||
          (!localOnly && !lease.mailbox) || !lease.context?.route || !live() || !lease.requireCurrent()) return unavailable;
      return await work({ scope, lease, carrier, live: () => live() && lease.requireCurrent() === true });
    } finally { lease?.release?.(); }
  }

  async function stage(input) {
    return scoped(input, true, async ({ scope, lease, carrier, live }) => {
      const chosen = await choice.readCurrent(scope);
      if (!chosen || !live()) return unavailable;
      const now = clock();
      const expiresAtMs = Math.min(now + 60_000, chosen.expiresAtMs, lease.expiresAtMs);
      const rendezvousExpiresAtMs = Math.min(now + 30_000, expiresAtMs);
      const envelopeExpiresAtMs = Math.min(now + 15_000, rendezvousExpiresAtMs);
      if (envelopeExpiresAtMs <= now || (lease.context.route.relayId === chosen.relayId &&
          lease.context.route.generationId === chosen.generationId)) return unavailable;
      const previous = await lease.withCurrent(() => scope.storage.transaction(tx => readPacket(tx, scope)));
      if (previous && clock() < previous.envelopeExpiresAtMs) {
        return previous.choiceRevision === chosen.revision && matchesChoice(previous.proof, chosen) &&
          previous.carrierDigest === lease.routeBinding.digest &&
          previous.proof.carrier === carrier.recipientAuthorization ?
          { status: previous.accepted ? 'submitted' : 'queued' } : unavailable;
      }
      const claim = { address: { envelopeId: randomBytes(32).toString('hex'), senderProfileId: scope.profileId,
        senderDeviceId: scope.deviceId, recipientProfileId: scope.peerId,
        recipientDeviceId: scope.peerDeviceId }, episodeId: chosen.episodeId,
      carrier: carrier.recipientAuthorization, room: { serverId: chosen.serverId, authorityId: chosen.authorityId,
        relayId: chosen.relayId, generationId: chosen.generationId },
      rendezvous: { id: randomBytes(32).toString('hex'), expiresAtMs: rendezvousExpiresAtMs },
      revision: (previous?.proof.revision ?? 0) + 1, issuedAtMs: now, expiresAtMs };
      const proof = readSignedTemporaryRouteRendezvous(await identity.issueTemporaryRouteRendezvous({
        expectedProfileId: scope.profileId, claim, requireCurrent: live }));
      const expected = proof && prepareTemporaryRouteRendezvous({ ...claim, root: proof.root })?.proof;
      if (!proof || !expected || !same(proof, { ...expected, signature: proof.signature }) ||
          !live() || !matchesChoice(proof, chosen)) return unavailable;
      const publicKey = readPinnedSignalKey(api, lease.pin);
      if (!publicKey) return unavailable;
      return await choice.withCurrentTransaction(scope, async ({ tx, selected, current }) => {
        if (!same(selected, chosen) || !current() || !live() || await lease.verifyPair(tx) !== true ||
            !live() || (await readPacket(tx, scope))?.proof.address.envelopeId !== previous?.proof.address.envelopeId) return unavailable;
        const local = await readFriendsSignalIdentity(api, tx, { profileId: scope.profileId, deviceId: scope.deviceId });
        if (!local) return unavailable;
        const signal = createDMSignalBinding({ api, local: { profileId: scope.profileId, deviceId: scope.deviceId,
          registrationId: local.registrationId }, peer: { profileId: scope.peerId,
          deviceId: scope.peerDeviceId, publicKey } })(tx);
        const plain = encodeTemporaryRouteRendezvous(proof);
        let ciphertext;
        try {
          ciphertext = await signal.encryptMessage(proof.address, plain, { requireWhisper: true });
          if (ciphertext[0] !== api.CiphertextMessageType.Whisper || ciphertext.length > 4096 || !current() || !live()) {
            throw new Error('Temporary rendezvous authority expired');
          }
          await writePacket(tx, scope, { version: 1, proof, carrierDigest: lease.routeBinding.digest,
            choiceRevision: selected.revision, envelopeExpiresAtMs, accepted: false,
            ciphertext: ciphertext.toString('base64') });
          return { status: 'queued' };
        } finally { plain.fill(0); ciphertext?.fill(0); }
      }) ?? unavailable;
    });
  }

  async function submit(input) {
    const key = [input.profileId, input.peerId, input.peerDeviceId].join('.');
    if (sending.has(key)) return { status: 'queued' };
    sending.add(key);
    try {
      return await scoped(input, false, async ({ scope, lease, carrier, live }) => {
        const chosen = await choice.readCurrent(scope);
        if (!chosen || !live()) return unavailable;
        const packet = await lease.withCurrent(() => scope.storage.transaction(tx => readPacket(tx, scope)));
        if (packet?.accepted) return { status: 'submitted' };
        if (!packet || clock() >= packet.envelopeExpiresAtMs ||
            packet.choiceRevision !== chosen.revision || !matchesChoice(packet.proof, chosen) ||
            packet.carrierDigest !== lease.routeBinding.digest ||
            packet.proof.carrier !== carrier.recipientAuthorization || !live()) return unavailable;
        const { address } = packet.proof;
        const ciphertext = Buffer.from(packet.ciphertext, 'base64');
        try {
          const result = await lease.mailbox.submit({ recipientId: address.recipientProfileId,
            recipientDeviceId: address.recipientDeviceId, envelopeId: address.envelopeId,
            expiresAtMs: packet.envelopeExpiresAtMs, ciphertext, routeRevision: carrier.routeRevision },
          { signal: scope.signal, async withSend(start) {
            const started = await choice.withCurrentHandoff(scope, () => {
              if (!live() || clock() >= packet.envelopeExpiresAtMs) throw new Error('Temporary rendezvous authority expired');
              start();
            });
            if (!started) throw new Error('Temporary rendezvous authority expired');
          } });
          if (!result || !live()) return { status: 'queued' };
          const committed = await choice.withCurrentTransaction(scope, async ({ tx, selected, current }) => {
            const saved = await readPacket(tx, scope);
            if (!same(selected, chosen) || !current() || !live() ||
                await lease.verifyPair(tx) !== true || saved?.proof.address.envelopeId !== address.envelopeId ||
                saved.ciphertext !== packet.ciphertext || saved.accepted || !live()) return false;
            await recordOutgoingAcceptance(tx, address,
              readAuthenticatedDirectMailboxStorage(lease.mailbox, scope.profileId, scope.deviceId));
            await writePacket(tx, scope, { ...saved, accepted: true });
            if (!current() || !live()) throw new RendezvousAuthorityLost();
            return true;
          });
          return committed === true ? { status: 'submitted' } : unavailable;
        } catch (error) {
          if (error instanceof RendezvousAuthorityLost || error?.message === 'Invalid protected temporary post-accept choice') return unavailable;
          if (error?.code === 'DM_RELAY_MAILBOX_CLOSED' || error?.code === 'DM_RELAY_MAILBOX_TIMEOUT') return { status: 'queued' };
          if (error?.code === 'DM_RELAY_MAILBOX_DENIED') return unavailable;
          throw error;
        } finally { ciphertext.fill(0); }
      });
    } finally { sending.delete(key); }
  }

  async function readCurrent(input) {
    return scoped(input, true, async ({ scope, lease, carrier, live }) => {
      const selected = await choice.readCurrent(scope);
      if (!selected || !live()) return null;
      return lease.withCurrent(() => scope.storage.transaction(async tx => {
        const packet = await readPacket(tx, scope);
        return packet?.accepted && clock() < packet.proof.rendezvous.expiresAtMs &&
          packet.choiceRevision === selected.revision && matchesChoice(packet.proof, selected) &&
          packet.carrierDigest === lease.routeBinding.digest &&
          packet.proof.carrier === carrier.recipientAuthorization &&
          await lease.verifyPair(tx) === true && live() ? packet.proof : null;
      }));
    });
  }

  return Object.freeze({ stage, submit, readCurrent });
}

module.exports = { createNativeTemporaryRendezvousSender };
