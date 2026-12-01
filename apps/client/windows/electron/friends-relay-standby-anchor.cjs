'use strict';

const { readProposedRelayRoute, readSignedRelayRouteProposal, sameProposalRoute } = require('./dm-relay-route-proposal.cjs');
const { validRelayPublicationGrant } = require('./dm-relay-session.cjs');

const id = value => typeof value === 'string' && value.length === 64 && !/[^0-9a-f]/.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;

// Persist only the authorization inputs rechecked by the local B provider.
// A is retained as a preference snapshot. Its transport lease and grant do
// not grant, renew or revoke a confirmed B transport lease.
function readStandbyAnchor(input) {
  const { pin, pairRevision, friendSinceMs, localRosterHead, peerRosterHead, policyRevision } = input ?? {};
  const proof = readSignedRelayRouteProposal(input?.proof);
  const primary = readProposedRelayRoute(input?.primary);
  const { primaryRevision, grantId, grantRevision, grantExpiresAtMs } = input ?? {};
  if (!proof?.rendezvous || !primary || sameProposalRoute(proof.route, primary) ||
      ![primaryRevision, pairRevision, friendSinceMs, grantRevision, grantExpiresAtMs].every(positive) ||
      ![localRosterHead, peerRosterHead].every(id) || !validRelayPublicationGrant(grantId) || typeof pin !== 'string' ||
      pin.length !== 44 || typeof policyRevision !== 'string' || !/^(?:initial|[0-9a-f]{32})(?![\s\S])/.test(policyRevision)) return null;
  const bytes = Buffer.from(pin, 'base64url');
  if (bytes.length !== 33 || bytes[0] !== 5 || bytes.toString('base64url') !== pin) return null;
  const anchor = { proof, primary, primaryRevision, pin, pairRevision, friendSinceMs, localRosterHead, peerRosterHead,
    policyRevision, grantId, grantRevision, grantExpiresAtMs };
  const keys = Object.keys(anchor);
  return Reflect.ownKeys(input).length === keys.length && keys.every(key => Object.hasOwn(input, key)) ? Object.freeze(anchor) : null;
}

module.exports = { readStandbyAnchor };
