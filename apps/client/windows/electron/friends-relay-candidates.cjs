'use strict';

const { createHash } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { nativeInteractiveScope } = require('./friends-native-interactive-scope.cjs');
const { readFriendsRelaySelectionFromTransaction } = require('./friends-relay-selections.cjs');
const { readCurrentFriendsRelayAdmissionRecordFromTransaction } = require('./friends-relay-admissions.cjs');
const { readFriendsDirectRouteFromTransaction } = require('./friends-consent-revocations.cjs');
const { captureFriendsRelayCandidatePolicy, readFriendsRelayPolicyFromTransaction,
  readFriendsRelayAutoAddFromTransaction, readFriendsRelayCandidatePolicyFromTransaction } = require('./friends-relay-policy.cjs');
const { readCurrentFriendsRelayProposalFromTransaction } = require('./friends-relay-route-proposals.cjs');
const { sameProposalRoute } = require('./dm-relay-route-proposal.cjs');
const { friendsRelayCapabilityFeatures } = require('./friends-relay-capabilities.cjs');
const { readStandbyAnchor } = require('./friends-relay-standby-anchor.cjs');

const automaticIntervalMs = 5_000;
const observationTTL = 30_000;
const observationLimit = 16;
const validId = value => typeof value === 'string' && value.length === 64 && !/[^0-9a-f]/.test(value);
const validTime = value => Number.isSafeInteger(value) && value > 0;
const unavailable = () => new Error('Current Friends Relay candidate authority unavailable');
const routeFields = route => [route.origin, route.relayId, route.generationId, route.tlsFingerprint];

function matchesDevicePair(scope, profileId, deviceId, peerId, peerDeviceId) {
  return scope?.localProfileId === profileId && scope.localDeviceId === deviceId &&
    scope.peerProfileId === peerId && scope.peerDeviceId === peerDeviceId;
}

function compatibleResult(result, route) {
  return result?.version === 1 && sameProposalRoute(result.route, route) &&
    Array.isArray(result.features) && result.features.length === friendsRelayCapabilityFeatures.length &&
    friendsRelayCapabilityFeatures.every((feature, index) => result.features[index] === feature);
}

function publicCandidate(status, snapshot) {
  return Object.freeze({ status, route: snapshot.proposal.route, revision: snapshot.proposal.revision, expiresAtMs: snapshot.expiresAtMs });
}

// The automatic probe and its short-lived result are limited to the exact
// currently verified candidate. The selected route and consent are separate.
function createFriendsRelayCandidates({ acquireCarrier, probe, readSubmitted, supportsRendezvous, clock = Date.now }) {
  if (typeof acquireCarrier !== 'function' || typeof clock !== 'function' ||
      (probe !== undefined && typeof probe !== 'function')) throw new TypeError('Trusted Relay candidate inputs required');
  const running = new Set();
  const observations = new Map();
  let automaticRunning = false;
  let nextAutomaticAt = 0;

  async function operation(input, checkCompatibility, includeProof = false, automatic = false, acquire = false) {
    const { storage, profileId, deviceId, peerId, peerDeviceId, requireCurrent, signal, expected } = input;
    if (![profileId, deviceId, peerId, peerDeviceId].every(validId) || profileId === peerId ||
        typeof requireCurrent !== 'function' || !(signal instanceof AbortSignal) || typeof storage?.transaction !== 'function') return null;
    const policy = captureFriendsRelayCandidatePolicy(profileId);
    const lifetime = AbortSignal.any([signal, policy.signal]);
    const current = () => !lifetime.aborted && policy.current() && requireCurrent() === true;
    if (!current()) return null;
    let observedAt = 0;
    function readTime() {
      const time = clock();
      if (!validTime(time) || time < observedAt) return null;
      observedAt = time;
      return time;
    }
    const address = { localProfileId: profileId, localDeviceId: deviceId, peerProfileId: peerId };
    const scope = [profileId, deviceId, peerId, peerDeviceId].join('.');
    if (checkCompatibility && running.has(scope)) return null;
    if (checkCompatibility) running.add(scope);
    let ownsAutomatic = false;
    try {
      const first = await storage.transaction(async tx => {
        const selection = await readFriendsRelaySelectionFromTransaction(tx, address);
        if (!selection.route || await readFriendsRelayAutoAddFromTransaction(tx, profileId) !== true || !current()) return null;
        const { deniedRelayIds } = await readFriendsRelayPolicyFromTransaction(tx, profileId);
        return deniedRelayIds.includes(selection.route.relayId) ? null : selection;
      }, () => { if (!current()) throw unavailable(); });
      if (!first || !current()) return null;
      const selection = first;
      const lease = await acquireCarrier({ profileId, peerId, peerDeviceId, route: selection.route,
        signal: lifetime, requireCurrent: current, localOnly: true });
      const inbound = nativeInteractiveScope(lease, false);
      if (!inbound || !matchesDevicePair(inbound.permission, profileId, deviceId, peerId, peerDeviceId) ||
          !sameProposalRoute(inbound.permission.route, selection.route) || typeof lease.requireCurrent !== 'function' ||
          typeof lease.verifyPair !== 'function' || typeof lease.withCurrent !== 'function' || !validTime(lease.expiresAtMs)) return null;
      const live = () => {
        const now = readTime();
        return now !== null && now < lease.expiresAtMs && current() && lease.requireCurrent() === true;
      };
      if (!live()) return null;

      async function pickProposal(tx) {
        const inboundProof = await readCurrentFriendsRelayProposalFromTransaction(tx, { ...input, requireCurrent: live, clock: readTime });
        const received = inboundProof?.carrier === inbound.recipientAuthorization &&
          (!inboundProof.rendezvous || supportsRendezvous?.(inbound.permission) === true) ? inboundProof : null;
        const submitted = await readSubmitted?.(tx, { storage, lease, requireCurrent: live, clock: readTime });
        // Both views choose the same proposal if the two devices sent at once.
        if (!received?.rendezvous) return submitted ?? received;
        const order = proof => [proof.rendezvous.id, proof.rendezvous.expiresAtMs, proof.address.senderProfileId].join('.');
        return submitted && order(submitted) < order(received) ? submitted : received;
      }

      async function snapshot(tx) {
        if (!live() || await lease.verifyPair(tx) !== true) return null;
        const localPolicy = await readFriendsRelayCandidatePolicyFromTransaction(tx, profileId);
        if (!localPolicy.enabled) return null;
        const activeSelection = await readFriendsRelaySelectionFromTransaction(tx, address);
        const { deniedRelayIds } = await readFriendsRelayPolicyFromTransaction(tx, profileId);
        if (activeSelection.revision !== selection.revision || !sameProposalRoute(activeSelection.route, selection.route) ||
            deniedRelayIds.includes(selection.route.relayId) || !live()) return null;
        const proposal = await pickProposal(tx);
        if (!proposal || sameProposalRoute(selection.route, proposal.route) ||
            deniedRelayIds.includes(proposal.route.relayId) || !live() ||
            (expected && (expected.proof !== proposal.signature || expected.revision !== proposal.revision ||
              !sameProposalRoute(expected.route, proposal.route)))) return null;
        const now = readTime();
        if (now === null) return null;
        const carrier = await readFriendsDirectRouteFromTransaction(tx, { localProfileId: profileId,
          digest: inbound.permission.consentDigest, nowMs: now });
        const { direct, active } = carrier ?? {};
        if (!direct || !active || !matchesDevicePair(direct.context, profileId, deviceId, peerId, peerDeviceId) ||
            direct.context.selectionRevision !== selection.revision || !sameProposalRoute(direct.context.route, selection.route) ||
            active.sendRevision !== lease.routeBinding.sendRevision || active.receiveRevision !== lease.routeBinding.receiveRevision ||
            direct.pin !== lease.pin || direct.authority.peerRosterHead !== lease.peerDevice?.rosterHead ||
            lease.peerDevice?.deviceId !== peerDeviceId || lease.peerDevice.peerProfileId !== peerId || !live()) return null;
        const carrierAdmission = await readCurrentFriendsRelayAdmissionRecordFromTransaction(tx, {
          profileId, deviceId, route: selection.route, nowMs: now,
        });
        if (carrierAdmission?.result.grantId !== direct.authority.grantId || carrierAdmission.revision !== direct.authority.grantRevision) return null;
        const candidateAdmission = await readCurrentFriendsRelayAdmissionRecordFromTransaction(tx, {
          profileId, deviceId, route: proposal.route, nowMs: now,
        });
        const expiresAtMs = Math.min(proposal.expiresAtMs, lease.expiresAtMs, active.expiresAtMs, carrierAdmission.result.expiresAtMs,
          candidateAdmission?.result.expiresAtMs ?? Infinity);
        if (!live() || observedAt >= expiresAtMs) return null;
        const authorization = candidateAdmission && createHash('sha256').update(signatureFrame(
          'pawtalk-friends-relay-candidate-authority-v1', proposal.signature, localPolicy.revision, String(selection.revision), ...routeFields(selection.route),
          inbound.permission.consentDigest, direct.binding, direct.pin, direct.authority.grantId, String(direct.authority.grantRevision),
          direct.authority.localRosterHead, direct.authority.peerRosterHead, String(active.sendRevision), String(active.receiveRevision),
          ...routeFields(proposal.route), candidateAdmission.result.grantId, String(candidateAdmission.revision),
          String(candidateAdmission.result.expiresAtMs),
        )).digest('hex');
        const anchor = acquire && candidateAdmission && proposal.rendezvous && readStandbyAnchor({ proof: proposal,
          primary: selection.route, primaryRevision: selection.revision, pin: direct.pin,
          pairRevision: direct.context.pairRevision, friendSinceMs: direct.context.friendSinceMs,
          localRosterHead: direct.authority.localRosterHead, peerRosterHead: direct.authority.peerRosterHead,
          policyRevision: localPolicy.revision, grantId: candidateAdmission.result.grantId,
          grantRevision: candidateAdmission.revision, grantExpiresAtMs: candidateAdmission.result.expiresAtMs });
        return { proposal, expiresAtMs, authorization, anchor, carrier: Object.freeze({ context: direct.context,
          pin: direct.pin, peerDevice: lease.peerDevice, peerDeviceCount: lease.peerDeviceCount }) };
      }

      const withSnapshot = work => lease.withCurrent(() => storage.transaction(async tx => {
        const state = await snapshot(tx);
        return state && live() ? work(state, tx) : null;
      }, () => { if (!live()) throw unavailable(); }));
      const initial = await withSnapshot(state => state);
      if (!initial || !live()) return null;
      const getObservation = state => {
        const saved = observations.get(state.authorization);
        if (saved && !saved.policy.aborted && observedAt >= saved.checkedAt &&
            observedAt < saved.expiresAtMs && performance.now() < saved.until) return saved;
      };
      const projection = (status, state, candidateConsent = false) => {
        const candidate = publicCandidate(status, state);
        return includeProof ? Object.freeze({ candidate, proof: state.proposal.signature,
          ...(candidateConsent && state.proposal.rendezvous && { candidateConsent: true }) }) : candidate;
      };
      if (acquire) {
        if (!initial.authorization || !initial.proposal.rendezvous || !getObservation(initial)?.candidateConsent ||
            initial.proposal.revision !== input.revision || !sameProposalRoute(initial.proposal.route, input.route)) return null;
        const sameAuthority = state => state?.authorization === initial.authorization && !!getObservation(state)?.candidateConsent;
        return Object.freeze({ binding: initial.authorization, proof: initial.proposal, expiresAtMs: initial.expiresAtMs,
          carrier: initial.carrier, anchor: initial.anchor, async verify(tx) { return sameAuthority(await snapshot(tx)) && live(); },
          signal: lifetime, withCurrent: work => withSnapshot((state, tx) =>
            sameAuthority(state) ? work(tx) : null) });
      }
      if (!initial.authorization || !checkCompatibility || !probe) {
        return projection(initial.authorization ? 'pending-compatibility' : 'pending-admission', initial);
      }
      if (automatic) {
        const at = performance.now();
        const saved = getObservation(initial);
        if (saved) {
          return saved.status === 'ready-to-confirm'
            ? projection(saved.status, { ...initial, expiresAtMs: Math.min(initial.expiresAtMs, saved.expiresAtMs) }, saved.candidateConsent)
            : projection(saved.status, initial);
        }
        observations.delete(initial.authorization);
        if (automaticRunning || at < nextAutomaticAt) return projection('pending-compatibility', initial);
        automaticRunning = ownsAutomatic = true;
        nextAutomaticAt = at + automaticIntervalMs;
      }

      let handoff = false;
      let checking = true;
      const probeCurrent = () => live() && observedAt < initial.expiresAtMs;
      let result;
      try {
        result = await probe({ route: initial.proposal.route, signal: lifetime, requireCurrent: probeCurrent,
          withSend: start => withSnapshot(state => {
            if (!checking || handoff || typeof start !== 'function' || !probeCurrent() ||
                state.authorization !== initial.authorization || state.expiresAtMs !== initial.expiresAtMs) return;
            handoff = true;
            start();
          }) });
      } finally { checking = false; }
      if (!probeCurrent()) return null;
      const finished = await withSnapshot(state => (
        state.authorization === initial.authorization && state.expiresAtMs === initial.expiresAtMs ? state : null
      ));
      if (!finished || !probeCurrent()) return null;
      const status = handoff && compatibleResult(result, initial.proposal.route) ? 'ready-to-confirm' : 'pending-compatibility';
      const candidateConsent = status === 'ready-to-confirm' && result.candidateConsent === true;
      if (handoff && (automatic || candidateConsent)) {
        const expiresAtMs = Math.min(finished.expiresAtMs, observedAt + observationTTL);
        observations.set(finished.authorization, { status, candidateConsent, expiresAtMs, checkedAt: observedAt,
          until: performance.now() + observationTTL, policy: policy.signal });
        if (observations.size > observationLimit) observations.delete(observations.keys().next().value);
        if (status === 'ready-to-confirm') return projection(status, { ...finished, expiresAtMs }, candidateConsent);
      }
      return projection(status, finished);
    } catch {
      return null;
    } finally {
      if (ownsAutomatic) automaticRunning = false;
      if (checkCompatibility) running.delete(scope);
    }
  }

  return Object.freeze({ read: input => operation(input, false), readBound: input => operation(input, false, true),
    check: input => operation(input, true), checkBound: input => operation(input, true, true), automatic: input => operation(input, true, true, true),
    acquireConsent: input => operation(input, false, false, false, true) });
}

module.exports = { createFriendsRelayCandidates };
