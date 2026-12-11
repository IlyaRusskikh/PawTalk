'use strict';

const { createHash } = require('node:crypto');
const { sameProposalRoute } = require('./dm-relay-route-proposal.cjs');

const minimumSeparationMs = 30_000;
const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);

// Called only for a new logical text intent. Each proof is a distinct, current
// authenticated HTTPS lookup, not a local grant or a background reachability poll.
function advanceAutoRouteReturn(previous, { route, proof, primaryVerified, existing, nowMs }) {
  if (!route || route.invalid || existing !== 'clear' || !primaryVerified || !proof || !sameProposalRoute(proof.route, route.primary) ||
      proof.localDeviceId !== route.localDeviceId || proof.peerDeviceId !== route.peerDeviceId ||
      proof.authority?.localRosterHead !== route.localRosterHead ||
      proof.authority?.peerRosterHead !== route.peerRosterHead ||
      !id(proof.recordDigest) || typeof proof.binding !== 'string' || !proof.binding ||
      !Number.isFinite(nowMs) || nowMs < 0) return { next: null, returnPrimary: false };
  const authority = createHash('sha256').update(JSON.stringify([
    route.primary, route.standby, route.selectionRevision, route.friendSinceMs, route.pairRevision,
    route.localRosterHead, route.peerRosterHead, proof.binding, proof.recordDigest, proof.authority,
  ])).digest('hex');
  if (previous?.authority !== authority || !Number.isFinite(previous.firstAtMs) ||
      nowMs <= previous.firstAtMs || nowMs < previous.lastAtMs) {
    return { next: { authority, firstAtMs: nowMs, lastAtMs: nowMs }, returnPrimary: false };
  }
  if (nowMs - previous.firstAtMs >= minimumSeparationMs) return { next: null, returnPrimary: true };
  return { next: { authority, firstAtMs: previous.firstAtMs, lastAtMs: nowMs }, returnPrimary: false };
}

module.exports = { advanceAutoRouteReturn, minimumSeparationMs };
