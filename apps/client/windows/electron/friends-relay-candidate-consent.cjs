'use strict';

const { readAuthenticatedDirectMailboxRoute } = require('./dm-relay-mailbox.cjs');
const { readProposedRelayRoute, readSignedRelayRouteProposal, sameProposalRoute } = require('./dm-relay-route-proposal.cjs');
const { readStandbyAnchor } = require('./friends-relay-standby-anchor.cjs');

const namespace = 'friends-relay-candidate-consent';
const id = value => typeof value === 'string' && /^[a-f0-9]{64}(?![\s\S])/.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const unavailable = Object.freeze({ status: 'unavailable' });

function verifyMailbox(mailbox, { profileId, deviceId, route }) {
  return mailbox?.supportsRouteCandidateConsent === true && ['send', 'receive'].every(operation =>
    sameProposalRoute(readAuthenticatedDirectMailboxRoute(mailbox, profileId, deviceId, operation), route));
}

function validateScope(scope, input, now, durable) {
  const proof = readSignedRelayRouteProposal(scope?.proof);
  const a = proof?.address;
  if (!proof?.rendezvous || !id(scope.binding) || !positive(scope.expiresAtMs) ||
      now >= Math.min(scope.expiresAtMs, durable ? proof.expiresAtMs : proof.rendezvous.expiresAtMs) || now < proof.issuedAtMs ||
      proof.revision !== input.revision || !sameProposalRoute(proof.route, input.route) ||
      typeof scope.withCurrent !== 'function') return null;
  const peerDeviceId = a.senderProfileId === input.profileId && a.senderDeviceId === input.deviceId &&
      a.recipientProfileId === input.peerId ? a.recipientDeviceId
    : a.recipientProfileId === input.profileId && a.recipientDeviceId === input.deviceId && a.senderProfileId === input.peerId
      ? a.senderDeviceId : null;
  return id(peerDeviceId) ? { proof, peerDeviceId } : null;
}

async function readState(tx, key) {
  const raw = await tx.getState(namespace, key);
  if (raw === null) return null;
  let canonical;
  try {
    if (!Buffer.isBuffer(raw) || raw.length > 4096) throw new Error('Invalid candidate confirmation state');
    const { binding, observedAtMs, offer, active, retired, anchor: savedAnchor } = JSON.parse(raw.toString('utf8'));
    const anchor = savedAnchor === undefined ? undefined : readStandbyAnchor(savedAnchor);
    if (!id(binding) || !positive(observedAtMs) || typeof retired !== 'boolean' || (retired && (active || !offer)) ||
        (savedAnchor !== undefined && (!anchor || (!retired && !active))) ||
        (offer !== null && (!id(offer?.digest) || !positive(offer.challengeExpiresAtMs) ||
          !positive(offer.routeExpiresAtMs) || offer.routeExpiresAtMs <= offer.challengeExpiresAtMs)) ||
        (active !== null && (!offer || !positive(active?.sendRevision) || !positive(active.receiveRevision) ||
          !positive(active.expiresAtMs) || active.expiresAtMs > offer.routeExpiresAtMs))) {
      throw new Error('Invalid candidate confirmation state');
    }
    const state = { binding, observedAtMs,
      offer: offer && { digest: offer.digest, challengeExpiresAtMs: offer.challengeExpiresAtMs, routeExpiresAtMs: offer.routeExpiresAtMs },
      active: active && { sendRevision: active.sendRevision, receiveRevision: active.receiveRevision, expiresAtMs: active.expiresAtMs },
      retired, ...(anchor && { anchor }) };
    canonical = Buffer.from(JSON.stringify(state));
    if (!raw.equals(canonical)) throw new Error('Invalid candidate confirmation state');
    return state;
  } finally { if (Buffer.isBuffer(raw)) raw.fill(0); canonical?.fill(0); }
}

async function writeState(tx, key, state) {
  const raw = Buffer.from(JSON.stringify(state));
  try { await tx.putState(namespace, key, raw); }
  finally { raw.fill(0); }
}

// acquireCandidate verifies the canonical proof and B compatibility under the
// current A selection, friendship, grants and rosters. withCurrent repeats that
// check in the same protected transaction used for approval and send handoff.
function createFriendsRelayCandidateConsent({ acquireCandidate, acquireDurable, openMailbox, clock = Date.now, authenticateMailbox = verifyMailbox }) {
  if ([acquireCandidate, openMailbox, clock, authenticateMailbox].some(fn => typeof fn !== 'function') ||
      (acquireDurable !== undefined && typeof acquireDurable !== 'function')) {
    throw new TypeError('Trusted Relay candidate confirmation inputs required');
  }
  const running = new Set();
  let clockFloor = 0;
  function time() {
    const at = clock();
    if (!positive(at) || at < clockFloor) return null;
    clockFloor = at;
    return at;
  }

  async function run(request, mode, use, mayUse = () => true) {
    const { profileId, deviceId, peerId, peerDeviceId: expectedDevice, requireCurrent, signal, storage, expected } = request ?? {};
    let revision = request?.revision;
    let route = readProposedRelayRoute(request?.route);
    if (![profileId, deviceId, peerId].every(id) || profileId === peerId ||
        (request?.route !== undefined && !route) || (revision !== undefined && !positive(revision)) ||
        typeof requireCurrent !== 'function' || !(signal instanceof AbortSignal) ||
        (expectedDevice !== undefined && !id(expectedDevice)) || (mode === 'approve' && !expected)) return unavailable;
    let mailbox, key, held = false, leaseOpen = false;
    let transportAllowed = () => true;
    try {
      if (signal.aborted || requireCurrent() !== true || time() === null) return unavailable;
      const loadDurable = mode !== 'approve' && acquireDurable && expectedDevice && typeof storage?.transaction === 'function';
      const durableKey = loadDurable && [profileId, deviceId, peerId, expectedDevice].join('.');
      const saved = durableKey && await storage.transaction(tx => readState(tx, durableKey));
      // A newer verified disclosure may be presented for separate approval.
      // It cannot use the previously approved B as its transport authority.
      const anotherDisclosure = mode === 'read' && expected && expected.proof !== saved?.anchor?.proof.signature;
      const durable = !!saved?.anchor && !anotherDisclosure;
      if (durable) {
        const { proof } = saved.anchor;
        if (saved.retired || !saved.active || (route && !sameProposalRoute(proof.route, route)) ||
            (revision !== undefined && revision !== proof.revision) || clockFloor < saved.observedAtMs ||
            clockFloor >= saved.active.expiresAtMs) return unavailable;
        route ??= proof.route;
        revision ??= proof.revision;
      }
      if (!route || !positive(revision) || (expected && (typeof expected.proof !== 'string' ||
          expected.proof.length !== 86 || expected.revision !== revision || !sameProposalRoute(expected.route, route))) ||
          signal.aborted || requireCurrent() !== true) return unavailable;
      const input = { profileId, deviceId, peerId, peerDeviceId: expectedDevice, route, revision, requireCurrent, signal, storage, expected };
      const scope = durable ? await acquireDurable({ ...input, binding: saved.binding, anchor: saved.anchor }) : await acquireCandidate(input);
      const at = time();
      const verified = at !== null && validateScope(scope, input, at, durable);
      if (!verified || (scope.signal !== undefined && !(scope.signal instanceof AbortSignal))) return unavailable;
      const { proof, peerDeviceId } = verified;
      if ((expectedDevice !== undefined && expectedDevice !== peerDeviceId) || (expected && expected.proof !== proof.signature)) return unavailable;
      const { binding } = scope;
      const expiresAtMs = Math.min(scope.expiresAtMs, durable ? saved.active.expiresAtMs : proof.rendezvous.expiresAtMs);
      const lifetime = scope.signal ? AbortSignal.any([signal, scope.signal]) : signal;
      key = [profileId, deviceId, peerId, peerDeviceId].join('.');
      const current = () => {
        const now = time();
        return now !== null && now < expiresAtMs && !lifetime.aborted && requireCurrent() === true && transportAllowed();
      };
      const withState = async fn => {
        if (!current()) return null;
        return scope.withCurrent(async tx => {
          const saved = await readState(tx, key);
          if (!current() || (saved && clockFloor < saved.observedAtMs)) return null;
          if (durable && saved?.anchor?.proof.signature !== proof.signature) return null;
          return fn(tx, saved?.binding === binding ? saved : null);
        });
      };
      const projection = state => state?.retired ? unavailable : Object.freeze({
        status: state?.active ? 'confirmed-standby' : state ? 'awaiting-peer-confirmation' : 'ready-to-confirm',
        route, revision, expiresAtMs: Math.min(expiresAtMs, state?.active?.expiresAtMs ?? Infinity),
      });
      const readApproved = async () => {
        const result = await withState((_tx, saved) => saved ? projection(saved) : unavailable);
        return result && current() ? result : unavailable;
      };
      if (mode === 'read') {
        const result = await withState((_tx, saved) => projection(saved));
        return result && current() ? result : unavailable;
      }
      if (running.has(key)) return unavailable;
      running.add(key);
      held = true;
      let state = await withState(async (tx, saved) => {
        if (saved || mode !== 'approve') return saved;
        const approved = { binding, observedAtMs: clockFloor, offer: null, active: null, retired: false };
        await writeState(tx, key, approved);
        return approved;
      });
      if (!state || state.retired || !current()) return unavailable;
      const wasActive = state.active !== null;
      if (mode === 'transport') {
        if (!wasActive || typeof scope.verify !== 'function' || !scope.carrier || clockFloor >= state.active.expiresAtMs ||
            typeof use !== 'function' || typeof mayUse !== 'function') return unavailable;
        const permission = Object.freeze({ localProfileId: profileId, localDeviceId: deviceId, peerProfileId: peerId,
          peerDeviceId, route, consentDigest: state.offer.digest });
        transportAllowed = () => mayUse(permission, scope.carrier) === true;
        if (!current()) return unavailable;
      }

      const beforeSend = () => {
        if (!current()) throw new Error('Candidate confirmation no longer current');
      };
      const withSend = async start => withState((_tx, saved) => {
        if (saved && !saved.retired && current()) start();
      });
      const guard = { signal: lifetime, withSend };
      const mailboxInput = { profileId, deviceId, route, storage, beforeSend, ...guard };
      try {
        mailbox = await openMailbox(mailboxInput);
        if (!current() || authenticateMailbox(mailbox, mailboxInput) !== true) return unavailable;
        if (!state.offer) {
          const joined = await mailbox.joinRouteCandidateConsent({ rendezvousId: proof.rendezvous.id, peerProfileId: peerId,
            peerDeviceId, expiresAtMs: proof.rendezvous.expiresAtMs }, guard);
          if (!current()) return unavailable;
          if (joined?.status === 'waiting') return await readApproved();
          if (joined?.status !== 'ready' || !id(joined.digest) || !positive(joined.challengeExpiresAtMs) ||
              joined.challengeExpiresAtMs <= clockFloor || joined.challengeExpiresAtMs > proof.rendezvous.expiresAtMs ||
              !positive(joined.routeExpiresAtMs) || joined.routeExpiresAtMs <= joined.challengeExpiresAtMs) return unavailable;
          state = await withState(async (tx, saved) => {
            if (!saved || saved.offer) return null;
            const updated = { ...saved, observedAtMs: clockFloor,
              offer: { digest: joined.digest, challengeExpiresAtMs: joined.challengeExpiresAtMs, routeExpiresAtMs: joined.routeExpiresAtMs } };
            await writeState(tx, key, updated);
            return updated;
          });
        }
        if (!state || !current()) return unavailable;
        const { digest, challengeExpiresAtMs, routeExpiresAtMs } = state.offer;
        if (!wasActive && clockFloor < challengeExpiresAtMs) {
          await mailbox.confirmDirectConsent({ digest }, { ...guard,
            withSend: start => withSend(() => { if (clockFloor < challengeExpiresAtMs) start(); }) });
          if (!current()) return unavailable;
        }
        const active = await mailbox.lookupDirectConsent({ digest }, guard);
        const result = await withState(async (tx, saved) => {
          if (!saved || saved.retired || saved.offer?.digest !== digest) return unavailable;
          if (active?.active === false) {
            if (!wasActive) return projection(saved);
            await writeState(tx, key, { ...saved, observedAtMs: clockFloor, active: null, retired: true });
            return unavailable;
          }
          if (active?.active !== true || !positive(active.sendRevision) || !positive(active.receiveRevision) ||
              !positive(active.expiresAtMs) || active.expiresAtMs <= clockFloor || active.expiresAtMs > routeExpiresAtMs) return unavailable;
          if ((mode === 'transport' || durable) && (active.sendRevision !== state.active.sendRevision ||
              active.receiveRevision !== state.active.receiveRevision)) return unavailable;
          const confirmed = { ...saved, observedAtMs: clockFloor,
            active: { sendRevision: active.sendRevision, receiveRevision: active.receiveRevision, expiresAtMs: active.expiresAtMs },
            ...(scope.anchor && { anchor: scope.anchor }) };
          await writeState(tx, key, confirmed);
          return projection(confirmed);
        });
        if (mode === 'transport' && result?.status === 'confirmed-standby' && current()) {
          const routeBinding = Object.freeze({ digest, sendRevision: active.sendRevision, receiveRevision: active.receiveRevision });
          const transportExpiresAtMs = result.expiresAtMs;
          const live = () => leaseOpen && current() && clockFloor < transportExpiresAtMs;
          const exact = saved => live() && !saved?.retired && saved?.offer?.digest === digest && !!saved.active &&
            saved.active.sendRevision === routeBinding.sendRevision && saved.active.receiveRevision === routeBinding.receiveRevision &&
            saved.active.expiresAtMs === active.expiresAtMs;
          leaseOpen = true;
          return await use(Object.freeze({ route, routeBinding, mailbox, carrier: scope.carrier, expiresAtMs: transportExpiresAtMs,
            signal: lifetime, requireCurrent: live,
            withAuthority: work => scope.withAuthority ? scope.withAuthority(() => live() ? work() : null) : live() ? work() : null,
            async verify(tx) {
              if (!live() || !await scope.verify(tx)) return false;
              const saved = await readState(tx, key);
              return saved?.binding === binding && exact(saved);
            },
            async withCurrent(work) {
              if (await withState((_tx, saved) => exact(saved)) !== true || !live()) return null;
              return work();
            },
            withHandoff: start => withState((_tx, saved) => { if (exact(saved)) start(); }),
          }));
        }
        return result && current() ? result : unavailable;
      } catch {
        return wasActive ? unavailable : await readApproved();
      }
    } catch { return unavailable; }
    finally {
      leaseOpen = false;
      try { mailbox?.close(); } finally { if (held) running.delete(key); }
    }
  }

  return Object.freeze({ read: input => run(input, 'read'), approve: input => run(input, 'approve'), advance: input => run(input, 'advance'),
    withActiveMailbox: (input, use, mayUse) => run(input, 'transport', use, mayUse) });
}

module.exports = { createFriendsRelayCandidateConsent };
