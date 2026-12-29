'use strict';

const { signatureFrame } = require('../../../../shared/framing.mjs');
const { copyDMAddress } = require('./dm-message-delivery.cjs');
const { readTemporaryIncomingRoom } = require('./friends-first-contact-inbox.cjs');
const { friendsProfileIdForRoot, verifyFriendsRootSignature } = require('./friends-root-public.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { acceptedFriendsEpisode } = require('./friends-accepted-episode.cjs');

const namespace = 'friends-temp-route-rendezvous';
const kind = 'friends-temporary-route-rendezvous';
const fields = ['address', 'episodeId', 'carrier', 'room', 'rendezvous', 'revision', 'issuedAtMs', 'expiresAtMs', 'root'];
const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const time = value => Number.isSafeInteger(value) && value > 0;
const exact = (value, names) => !!value && typeof value === 'object' && !Array.isArray(value) &&
  Reflect.ownKeys(value).length === names.length && names.every(name => Object.hasOwn(value, name));
const keyFor = address => [address.recipientProfileId, address.recipientDeviceId,
  address.senderProfileId, address.senderDeviceId].join('.');
const same = (left, right) => JSON.stringify(left) === JSON.stringify(right);
const sameAddress = (left, right) => left && right &&
  ['envelopeId', 'senderProfileId', 'senderDeviceId', 'recipientProfileId', 'recipientDeviceId']
    .every(field => left[field] === right[field]);

// This is an E2EE control packet for an already accepted exact pair. The
// independently enrolled private room supplies its origin, TLS pin, grant and
// current Host authority; none of those is inferred from this packet.
function prepareTemporaryRouteRendezvous(input) {
  try {
    if (!exact(input, fields)) return null;
    const address = copyDMAddress(input.address);
    if (!exact(input.address, Object.keys(address)) || address.senderProfileId === address.recipientProfileId ||
        friendsProfileIdForRoot(input.root) !== address.senderProfileId || !id(input.episodeId) || !id(input.carrier) ||
        !id(input.rendezvous?.id) || !exact(input.rendezvous, ['id', 'expiresAtMs']) ||
        input.rendezvous.id === address.envelopeId || ![input.revision, input.issuedAtMs, input.expiresAtMs,
          input.rendezvous.expiresAtMs].every(time) || input.expiresAtMs <= input.issuedAtMs ||
        input.expiresAtMs - input.issuedAtMs > 60_000 ||
        input.rendezvous.expiresAtMs <= input.issuedAtMs || input.rendezvous.expiresAtMs > input.expiresAtMs) return null;
    const room = readTemporaryIncomingRoom(input.room);
    if (!room) return null;
    const { episodeId, carrier, revision, issuedAtMs, expiresAtMs, root } = input;
    const rendezvous = Object.freeze({ id: input.rendezvous.id, expiresAtMs: input.rendezvous.expiresAtMs });
    const proof = Object.freeze({ address, episodeId, carrier, room, rendezvous, revision, issuedAtMs, expiresAtMs, root });
    const frame = signatureFrame('pawtalk-friends-temporary-route-rendezvous-v1', root,
      address.senderProfileId, address.senderDeviceId, address.recipientProfileId, address.recipientDeviceId,
      address.envelopeId, episodeId, carrier, room.serverId, room.authorityId, room.relayId, room.generationId,
      rendezvous.id, String(rendezvous.expiresAtMs), String(revision), String(issuedAtMs), String(expiresAtMs));
    return { proof, frame };
  } catch { return null; }
}

function readSignedTemporaryRouteRendezvous(input) {
  if (!exact(input, [...fields, 'signature']) || typeof input.signature !== 'string' ||
      !/^[A-Za-z0-9_-]{86}$/.test(input.signature)) return null;
  const { signature, ...rest } = input;
  const prepared = prepareTemporaryRouteRendezvous(rest);
  if (!prepared) return null;
  const bytes = Buffer.from(signature, 'base64url');
  if (bytes.toString('base64url') !== signature || !verifyFriendsRootSignature(prepared.proof.root, prepared.frame, bytes)) return null;
  return Object.freeze({ ...prepared.proof, signature });
}

function encodeTemporaryRouteRendezvous(proof) {
  return Buffer.from(JSON.stringify({ kind, version: 1, proof }));
}

function decodeTemporaryRouteRendezvous(bytes) {
  if (!Buffer.isBuffer(bytes) || !bytes.length || bytes.length > 2048) return null;
  try {
    const parsed = JSON.parse(bytes.toString('utf8'));
    const proof = parsed?.kind === kind && parsed.version === 1 && readSignedTemporaryRouteRendezvous(parsed.proof);
    if (!proof) return null;
    const canonical = encodeTemporaryRouteRendezvous(proof);
    try { return bytes.equals(canonical) ? proof : null; }
    finally { canonical.fill(0); }
  } catch { return null; }
}

async function readRecord(tx, key) {
  const raw = await tx.getState(namespace, key);
  if (raw === null) return null;
  let canonical;
  try {
    if (!Buffer.isBuffer(raw) || !raw.length || raw.length > 2048) throw new Error('Invalid temporary rendezvous record');
    const entry = JSON.parse(raw.toString('utf8'));
    const proof = readSignedTemporaryRouteRendezvous(entry?.proof);
    const record = { version: 1, proof, observedAtMs: entry?.observedAtMs };
    canonical = Buffer.from(JSON.stringify(record));
    if (!proof || !time(record.observedAtMs) || keyFor(proof.address) !== key ||
        !raw.equals(canonical)) throw new Error('Invalid temporary rendezvous record');
    return record;
  } finally { raw.fill(0); canonical?.fill(0); }
}

async function currentEpisode(tx, storage, address, nowMs) {
  const pairs = new FriendsPairStore({ storage, localProfileId: address.recipientProfileId });
  const snapshot = await pairs.readPairFromTransaction(tx, address.recipientProfileId, address.senderProfileId);
  const episode = snapshot && acceptedFriendsEpisode(snapshot.pair, address.recipientProfileId, address.senderProfileId);
  return snapshot?.peerRoot && snapshot.pair.changedAtMs <= nowMs && episode ?
    { peerRoot: snapshot.peerRoot, episode } : null;
}

async function stageTemporaryRouteRendezvousFromTransaction(tx, { storage, address, plaintext, carrier, room, nowMs }) {
  const proof = decodeTemporaryRouteRendezvous(plaintext);
  const episode = await currentEpisode(tx, storage, address, nowMs);
  const selectedRoom = readTemporaryIncomingRoom(room);
  if (!proof || !episode || !selectedRoom || !sameAddress(proof.address, address) ||
      proof.root !== episode.peerRoot || proof.episodeId !== episode.episode || proof.carrier !== carrier ||
      !same(proof.room, selectedRoom) || nowMs < proof.issuedAtMs || nowMs >= proof.rendezvous.expiresAtMs) return null;
  const key = keyFor(address);
  const previous = await readRecord(tx, key);
  if (previous && (previous.observedAtMs > nowMs ||
      (previous.proof.episodeId === proof.episodeId && previous.proof.revision >= proof.revision &&
        !same(previous.proof, proof)))) return null;
  if (previous?.proof.signature === proof.signature) return proof;
  const raw = Buffer.from(JSON.stringify({ version: 1, proof, observedAtMs: nowMs }));
  try { await tx.putState(namespace, key, raw); }
  finally { raw.fill(0); }
  return proof;
}

async function readCurrentTemporaryRouteRendezvousFromTransaction(tx, { storage, address, carrier, room, nowMs }) {
  const record = await readRecord(tx, keyFor(address));
  const episode = record && await currentEpisode(tx, storage, address, nowMs);
  const selectedRoom = readTemporaryIncomingRoom(room);
  const proof = record?.proof;
  return proof && episode && selectedRoom && proof.root === episode.peerRoot && proof.episodeId === episode.episode &&
    proof.carrier === carrier && same(proof.room, selectedRoom) && nowMs >= record.observedAtMs &&
    nowMs < proof.rendezvous.expiresAtMs ? proof : null;
}

async function readCurrentTemporaryRouteRendezvousForRoomFromTransaction(tx, { storage, profileId, deviceId,
  peerId, peerDeviceId, carrier, room, nowMs }) {
  const address = { recipientProfileId: profileId, recipientDeviceId: deviceId,
    senderProfileId: peerId, senderDeviceId: peerDeviceId };
  const record = await readRecord(tx, keyFor(address));
  const signedRoom = record?.proof.room;
  return record?.proof.carrier === carrier && signedRoom?.serverId === room?.serverId &&
    signedRoom.relayId === room.relayId && signedRoom.generationId === room.generationId &&
    readCurrentTemporaryRouteRendezvousFromTransaction(tx, {
      storage, address: record.proof.address, carrier, room: signedRoom, nowMs });
}

module.exports = { prepareTemporaryRouteRendezvous, readSignedTemporaryRouteRendezvous,
  encodeTemporaryRouteRendezvous, decodeTemporaryRouteRendezvous,
  stageTemporaryRouteRendezvousFromTransaction, readCurrentTemporaryRouteRendezvousFromTransaction,
  readCurrentTemporaryRouteRendezvousForRoomFromTransaction };
