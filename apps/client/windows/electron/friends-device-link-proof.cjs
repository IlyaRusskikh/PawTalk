'use strict';

const { createHash, createPublicKey, verify } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { readSignedRosterDevice, rosterPublicationWire } = require('./dm-roster-reader.cjs');
const { friendsProfileIdForRoot } = require('./friends-root-public.cjs');

const friendsDeviceLinkLifetimeMs = 120_000;
const maximumCardLength = 12_288;
const cardPrefixes = Object.freeze({
  invitation: 'pawtalk-friends-link-invite-v1.',
  response: 'pawtalk-friends-link-response-v1.',
  result: 'pawtalk-friends-link-result-v1.',
});
const fields = {
  invitation: ['version', 'headProof', 'nonce', 'issuedAtMs', 'expiresAtMs', 'signature'],
  response: ['version', 'invitationId', 'deviceId', 'deviceKey', 'signature'],
  result: ['version', 'invitation', 'response', 'proof', 'signature'],
};
const positiveTime = value => Number.isSafeInteger(value) && value > 0;
const isHex = value => typeof value === 'string' && value.length === 64 && /^[a-f0-9]+$/.test(value);
const digest = (frame, signature) => createHash('sha256').update(frame).update(signature).digest('hex');

function exactFields(value, keys) {
  return !!value && typeof value === 'object' && !Array.isArray(value) &&
    Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
}

function verifiedSignature(key, frame, value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]{86}$/.test(value)) return null;
  const signature = Buffer.from(value, 'base64url');
  if (signature.toString('base64url') !== value) return null;
  try {
    const publicKey = createPublicKey({ format: 'jwk', key: { kty: 'OKP', crv: 'Ed25519', x: key } });
    return verify(null, frame, publicKey, signature) ? signature : null;
  } catch {
    return null;
  }
}

function validDevice(deviceId, deviceKey) {
  if (!isHex(deviceId) || typeof deviceKey !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(deviceKey) ||
      deviceKey === 'A'.repeat(43)) return false;
  const decoded = Buffer.from(deviceKey, 'base64url');
  return decoded.toString('base64url') === deviceKey &&
    createHash('sha256').update(decoded).digest('hex') === deviceId;
}

function prepareFriendsDeviceLinkInvitation({ headProof: storedProof, nonce, issuedAtMs, expiresAtMs }) {
  const headProof = rosterPublicationWire(storedProof);
  if (!headProof || !isHex(nonce) || nonce === '0'.repeat(64) || !positiveTime(issuedAtMs) || !positiveTime(expiresAtMs) ||
      expiresAtMs <= issuedAtMs || expiresAtMs - issuedAtMs > friendsDeviceLinkLifetimeMs ||
      expiresAtMs > headProof.record.expiresAtMs || headProof.record.devices.length >= 10) return null;
  const writer = readSignedRosterDevice({ pinnedRoot: headProof.root, proof: headProof,
    deviceId: headProof.approval.writerDevice, nowMs: issuedAtMs });
  if (!writer) return null;
  const invitation = Object.freeze({ version: 1, headProof, nonce, issuedAtMs, expiresAtMs });
  const frame = signatureFrame('pawtalk-friends-local-link-invitation-v1', headProof.root,
    writer.deviceId, writer.rosterHead, nonce, String(issuedAtMs), String(expiresAtMs));
  return { invitation, frame, writer };
}

function readFriendsDeviceLinkInvitation({ invite, nowMs }) {
  if (!exactFields(invite, fields.invitation) || invite.version !== 1 || !positiveTime(nowMs) ||
      nowMs < invite.issuedAtMs || nowMs >= invite.expiresAtMs) return null;
  const prepared = prepareFriendsDeviceLinkInvitation(invite);
  if (!prepared) return null;
  const signature = verifiedSignature(prepared.writer.deviceKey, prepared.frame, invite.signature);
  if (!signature) return null;
  return Object.freeze({ invitation: Object.freeze({ ...prepared.invitation, signature: invite.signature }),
    invitationId: digest(prepared.frame, signature), writer: prepared.writer });
}

function prepareFriendsDeviceLinkResponse({ invite, deviceId, deviceKey, nowMs }) {
  const checked = readFriendsDeviceLinkInvitation({ invite, nowMs });
  if (!checked || !validDevice(deviceId, deviceKey) ||
      checked.invitation.headProof.record.devices.some(device => device.deviceId === deviceId)) return null;
  const { invitationId } = checked;
  const response = Object.freeze({ version: 1, invitationId, deviceId, deviceKey });
  return { response, frame: signatureFrame('pawtalk-friends-local-link-response-v1', invitationId, deviceId, deviceKey),
    invitation: checked.invitation, writer: checked.writer };
}

function readFriendsDeviceLinkPair({ invite, response, nowMs }) {
  if (!exactFields(response, fields.response) || response.version !== 1) return null;
  const prepared = prepareFriendsDeviceLinkResponse({ invite, deviceId: response.deviceId, deviceKey: response.deviceKey, nowMs });
  if (!prepared || prepared.response.invitationId !== response.invitationId) return null;
  const signature = verifiedSignature(response.deviceKey, prepared.frame, response.signature);
  if (!signature) return null;
  const headProof = prepared.invitation.headProof;
  return Object.freeze({ invitation: prepared.invitation,
    response: Object.freeze({ ...prepared.response, signature: response.signature }),
    writer: prepared.writer, profileKey: headProof.root, profileId: friendsProfileIdForRoot(headProof.root),
    headProof, deviceId: response.deviceId, deviceKey: response.deviceKey,
    pairingFingerprint: digest(prepared.frame, signature) });
}

function verifyFriendsLinkedRoster({ profileKey, headProof: parent, proof: successor, expectedRosterHead, deviceId, deviceKey, nowMs }) {
  const headProof = rosterPublicationWire(parent);
  const proof = rosterPublicationWire(successor);
  if (!positiveTime(nowMs) || !headProof || !proof || headProof.root !== profileKey || proof.root !== profileKey ||
      !validDevice(deviceId, deviceKey) || !isHex(expectedRosterHead) ||
      JSON.stringify(headProof.approval) !== JSON.stringify(proof.approval) ||
      proof.record.revision !== headProof.record.revision + 1 ||
      proof.record.expiresAtMs !== headProof.record.expiresAtMs ||
      proof.record.devices.length !== headProof.record.devices.length + 1 ||
      headProof.record.devices.some(device => device.deviceId === deviceId)) return null;
  const before = readSignedRosterDevice({ pinnedRoot: profileKey, proof: headProof,
    deviceId: headProof.approval.writerDevice, nowMs });
  const after = readSignedRosterDevice({ pinnedRoot: profileKey, proof, deviceId, nowMs });
  if (!before || !after || before.rosterHead !== proof.record.predecessor ||
      after.rosterHead !== expectedRosterHead || after.deviceKey !== deviceKey ||
      JSON.stringify(proof.record.devices.filter(device => device.deviceId !== deviceId)) !== JSON.stringify(headProof.record.devices)) return null;
  return Object.freeze({ profileId: friendsProfileIdForRoot(profileKey), profileKey, headProof, proof, rosterHead: after.rosterHead });
}

function prepareFriendsDeviceLinkResult({ pair, proof, nowMs }) {
  if (!pair) return null;
  const after = readSignedRosterDevice({ pinnedRoot: pair.profileKey, proof, deviceId: pair.deviceId, nowMs });
  const verified = after && verifyFriendsLinkedRoster({ ...pair, proof, expectedRosterHead: after.rosterHead, nowMs });
  if (!verified) return null;
  return { result: Object.freeze({ version: 1, invitation: pair.invitation, response: pair.response, proof: verified.proof }),
    frame: signatureFrame('pawtalk-friends-local-link-result-v1', pair.pairingFingerprint, verified.rosterHead), verified };
}

function readFriendsDeviceLinkResult({ result, nowMs }) {
  if (!exactFields(result, fields.result) || result.version !== 1) return null;
  const pair = readFriendsDeviceLinkPair({ invite: result.invitation, response: result.response, nowMs });
  if (!pair) return null;
  const prepared = prepareFriendsDeviceLinkResult({ pair, proof: result.proof, nowMs });
  if (!prepared || !verifiedSignature(pair.writer.deviceKey, prepared.frame, result.signature)) return null;
  const { verified } = prepared;
  return Object.freeze({ ...verified, expectedRosterHead: verified.rosterHead, pairingFingerprint: pair.pairingFingerprint,
    deviceId: pair.deviceId, deviceKey: pair.deviceKey, expiresAtMs: pair.invitation.expiresAtMs });
}

function canonicalCard(kind, value) {
  if (!Object.hasOwn(cardPrefixes, kind) || !exactFields(value, fields[kind]) || value.version !== 1) return null;
  if (kind === 'invitation') {
    return readFriendsDeviceLinkInvitation({ invite: value, nowMs: value.issuedAtMs })?.invitation ?? null;
  }
  if (kind === 'response') {
    if (!validDevice(value.deviceId, value.deviceKey) || !isHex(value.invitationId) ||
        !verifiedSignature(value.deviceKey, signatureFrame('pawtalk-friends-local-link-response-v1',
          value.invitationId, value.deviceId, value.deviceKey), value.signature)) return null;
    return Object.fromEntries(fields.response.map(key => [key, value[key]]));
  }
  const invitation = canonicalCard('invitation', value.invitation);
  const response = canonicalCard('response', value.response);
  const proof = rosterPublicationWire(value.proof);
  const result = { version: 1, invitation, response, proof, signature: value.signature };
  return invitation && response && proof && readFriendsDeviceLinkResult({ result, nowMs: invitation.issuedAtMs }) ? result : null;
}

function encodeFriendsDeviceLinkCard(kind, value) {
  const checked = canonicalCard(kind, value);
  if (!checked) return null;
  const result = cardPrefixes[kind] + Buffer.from(JSON.stringify(checked)).toString('base64url');
  return result.length <= maximumCardLength ? result : null;
}

function decodeFriendsDeviceLinkCard(kind, body) {
  if (!Object.hasOwn(cardPrefixes, kind)) return null;
  const prefix = cardPrefixes[kind];
  if (typeof body !== 'string' || body.length > maximumCardLength || !body.startsWith(prefix)) return null;
  const text = body.slice(prefix.length);
  if (!/^[A-Za-z0-9_-]+$/.test(text)) return null;
  try {
    const value = JSON.parse(Buffer.from(text, 'base64url').toString('utf8'));
    return encodeFriendsDeviceLinkCard(kind, value) === body ? value : null;
  } catch {
    return null;
  }
}

module.exports = { friendsDeviceLinkLifetimeMs, prepareFriendsDeviceLinkInvitation, readFriendsDeviceLinkInvitation,
  prepareFriendsDeviceLinkResponse, readFriendsDeviceLinkPair, verifyFriendsLinkedRoster, prepareFriendsDeviceLinkResult, readFriendsDeviceLinkResult,
  encodeFriendsDeviceLinkCard, decodeFriendsDeviceLinkCard };
