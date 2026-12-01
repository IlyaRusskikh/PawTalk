'use strict';

const { signatureFrame } = require('../../../../shared/framing.mjs');
const { copyDMAddress } = require('./dm-message-delivery.cjs');
const { readPrivateContactCardRoutes } = require('./friends-contact-card.cjs');
const { contactCardLifetimeMs } = require('./friends-contact-exchange.cjs');
const { friendsProfileIdForRoot, verifyFriendsRootSignature } = require('./friends-root-public.cjs');

const kind = 'friends-relay-route-proposal';
const maxBytes = 2048;
const isId = value => typeof value === 'string' && /^[a-f0-9]{64}(?![\s\S])/.test(value);
const isPositive = value => Number.isSafeInteger(value) && value > 0;
const fields = ['address', 'episodeId', 'carrier', 'route', 'revision', 'issuedAtMs', 'expiresAtMs', 'root'];

function exact(value, keys) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) &&
    Reflect.ownKeys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
}

function readProposedRelayRoute(input) {
  const route = readPrivateContactCardRoutes([input])?.[0];
  return route && isId(route.generationId) ? route : null;
}

function sameProposalRoute(left, right) {
  return !!left && !!right && ['relayId', 'generationId', 'origin', 'tlsFingerprint'].every(key => left[key] === right[key]);
}

function prepareRelayRouteProposal(input) {
  try {
    const withRendezvous = input && Object.hasOwn(input, 'rendezvous');
    if (!exact(input, withRendezvous ? [...fields, 'rendezvous'] : fields)) return null;
    const address = copyDMAddress(input.address);
    if (!exact(input.address, Object.keys(address)) || address.senderProfileId === address.recipientProfileId ||
        friendsProfileIdForRoot(input.root) !== address.senderProfileId || !isId(input.episodeId) || !isId(input.carrier) ||
        ![input.revision, input.issuedAtMs, input.expiresAtMs].every(isPositive) ||
        input.expiresAtMs <= input.issuedAtMs || input.expiresAtMs - input.issuedAtMs > contactCardLifetimeMs) return null;
    const route = readProposedRelayRoute(input.route);
    if (!route) return null;
    const { episodeId, carrier, revision, issuedAtMs, expiresAtMs, root } = input;
    let rendezvous;
    if (withRendezvous) {
      const offered = input.rendezvous;
      if (!exact(offered, ['id', 'expiresAtMs']) || !isId(offered.id) || offered.id === address.envelopeId ||
          !isPositive(offered.expiresAtMs) || offered.expiresAtMs <= issuedAtMs || offered.expiresAtMs > expiresAtMs) return null;
      rendezvous = Object.freeze({ id: offered.id, expiresAtMs: offered.expiresAtMs });
    }
    const proof = Object.freeze({ address, episodeId, carrier, route, revision, issuedAtMs, expiresAtMs, root,
      ...(rendezvous && { rendezvous }) });
    const { senderProfileId, senderDeviceId, recipientProfileId, recipientDeviceId, envelopeId } = address;
    const frame = signatureFrame(rendezvous ? 'pawtalk-friends-relay-route-proposal-v2' : 'pawtalk-friends-relay-route-proposal-v1',
      root, senderProfileId, senderDeviceId,
      recipientProfileId, recipientDeviceId, envelopeId, episodeId, carrier, String(revision), String(issuedAtMs), String(expiresAtMs),
      route.relayId, route.generationId, route.origin, route.tlsFingerprint,
      ...(rendezvous ? [rendezvous.id, String(rendezvous.expiresAtMs)] : []));
    return { proof, frame };
  } catch {
    return null;
  }
}

function readSignedRelayRouteProposal(input) {
  if (!input || typeof input !== 'object' || !Object.hasOwn(input, 'signature') ||
      typeof input.signature !== 'string' || input.signature.length !== 86) return null;
  if (!exact(input, [...fields, ...(Object.hasOwn(input, 'rendezvous') ? ['rendezvous'] : []), 'signature'])) return null;
  const { signature, ...rest } = input;
  const parsed = prepareRelayRouteProposal(rest);
  if (!parsed) return null;
  const bytes = Buffer.from(signature, 'base64url');
  if (bytes.toString('base64url') !== signature || !verifyFriendsRootSignature(parsed.proof.root, parsed.frame, bytes)) return null;
  return Object.freeze({ ...parsed.proof, signature });
}

function encodeRelayRouteProposal(proof) {
  return Buffer.from(JSON.stringify({ kind, version: proof?.rendezvous ? 2 : 1, proof }));
}

function decodeRelayRouteProposal(bytes) {
  if (!Buffer.isBuffer(bytes) || !bytes.length || bytes.length > maxBytes) return null;
  let canonical;
  try {
    const parsed = readSignedRelayRouteProposal(JSON.parse(bytes.toString('utf8'))?.proof);
    if (!parsed) return null;
    canonical = encodeRelayRouteProposal(parsed);
    return bytes.equals(canonical) ? parsed : null;
  } catch {
    return null;
  } finally { canonical?.fill(0); }
}

module.exports = { relayRouteProposalKind: kind, readProposedRelayRoute, sameProposalRoute, prepareRelayRouteProposal,
  readSignedRelayRouteProposal, encodeRelayRouteProposal, decodeRelayRouteProposal };
