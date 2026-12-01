'use strict';

const { randomBytes } = require('node:crypto');
const { contactCardLifetimeMs } = require('./friends-contact-exchange.cjs');
const { createDMSignalBinding } = require('./dm-signal-binding.cjs');
const { readFriendsSignalIdentity } = require('./friends-signal-local-setup.cjs');
const { readPinnedSignalKey } = require('./friends-native-direct-inbox.cjs');
const { nativeInteractiveScope } = require('./friends-native-interactive-scope.cjs');
const { FriendsRelayAdmissions, readCurrentFriendsRelayAdmissionFromTransaction } = require('./friends-relay-admissions.cjs');
const { listFriendsDirectRoutesFromTransaction } = require('./friends-consent-revocations.cjs');
const { readFriendsRelaySelectionFromTransaction } = require('./friends-relay-selections.cjs');
const { friendsRelayDeniedFromTransaction } = require('./friends-relay-policy.cjs');
const { currentFriendsRouteProposalEpisode, readCurrentFriendsRelayProposal } = require('./friends-relay-route-proposals.cjs');
const { readProposedRelayRoute, sameProposalRoute, prepareRelayRouteProposal, readSignedRelayRouteProposal,
  encodeRelayRouteProposal } = require('./dm-relay-route-proposal.cjs');
const { submitStagedRelayDMInteractive } = require('./dm-relay-interactive-outbox-worker.cjs');
const { outgoingAcceptanceKey } = require('./dm-outgoing-history.cjs');

const outbox = 'friends-relay-proposal-outbox';
const maxCiphertextBytes = 4096;
const positive = value => Number.isSafeInteger(value) && value > 0;
const isId = value => typeof value === 'string' && /^[a-f0-9]{64}(?![\s\S])/.test(value);
const unavailable = Object.freeze({ status: 'unavailable' });
const keyFor = scope => [scope.localProfileId, scope.localDeviceId, scope.peerProfileId, scope.peerDeviceId].join('.');

async function readPacket(tx, permission) {
  const raw = await tx.getState(outbox, keyFor(permission));
  if (raw === null) return null;
  let canonical;
  try {
    if (!Buffer.isBuffer(raw) || !raw.length || raw.length > 8192) throw new Error('Invalid Relay proposal outbox');
    const stored = JSON.parse(raw.toString('utf8'));
    const proof = readSignedRelayRouteProposal(stored.proof);
    const a = proof?.address;
    if (!proof || a.senderProfileId !== permission.localProfileId || a.senderDeviceId !== permission.localDeviceId ||
        a.recipientProfileId !== permission.peerProfileId || a.recipientDeviceId !== permission.peerDeviceId ||
        !positive(stored.expiresAtMs) || stored.expiresAtMs > proof.expiresAtMs ||
        !positive(stored.observedAtMs) || stored.observedAtMs < proof.issuedAtMs ||
        typeof stored.accepted !== 'boolean' || typeof stored.ciphertext !== 'string' ||
        (Object.hasOwn(stored, 'selectionRevision') && !positive(stored.selectionRevision))) throw new Error('Invalid Relay proposal outbox');
    const ciphertext = Buffer.from(stored.ciphertext, 'base64');
    try {
      if (!ciphertext.length || ciphertext.length > maxCiphertextBytes || ciphertext.toString('base64') !== stored.ciphertext) {
        throw new Error('Invalid Relay proposal outbox');
      }
    } finally { ciphertext.fill(0); }
    const checked = { v: 1, proof, expiresAtMs: stored.expiresAtMs, observedAtMs: stored.observedAtMs,
      accepted: stored.accepted, ciphertext: stored.ciphertext,
      ...(stored.selectionRevision && { selectionRevision: stored.selectionRevision }) };
    canonical = Buffer.from(JSON.stringify(checked));
    if (!raw.equals(canonical)) throw new Error('Invalid Relay proposal outbox');
    return checked;
  } finally { if (Buffer.isBuffer(raw)) raw.fill(0); canonical?.fill(0); }
}

async function writePacket(tx, permission, packet) {
  const raw = Buffer.from(JSON.stringify(packet));
  try { await tx.putState(outbox, keyFor(permission), raw); }
  finally { raw.fill(0); }
}

async function observeElapsedPacket(tx, permission, packet, time) {
  if (!packet.accepted && packet.observedAtMs < packet.expiresAtMs && time >= packet.expiresAtMs) {
    await writePacket(tx, permission, { ...packet, observedAtMs: time });
  }
}

function createNativeFriendsRouteProposal({ api, devices, acquireRoute, policy, clock }) {
  const { identity, supportsPeer, mayDisclose, ttlMs, candidateConsent, prepareCapability } = policy;
  if (typeof identity?.issueRelayRouteProposal !== 'function' || typeof supportsPeer !== 'function' ||
      typeof mayDisclose !== 'function' || !positive(ttlMs) || ttlMs > contactCardLifetimeMs ||
      (prepareCapability !== undefined && (typeof prepareCapability !== 'function' || !candidateConsent)) ||
      (candidateConsent !== undefined && (typeof candidateConsent?.supportsPeer !== 'function' ||
        !positive(candidateConsent.ttlMs) || candidateConsent.ttlMs > ttlMs))) {
    throw new TypeError('Trusted Relay proposal policy required');
  }
  function authorized(transport, route) {
    return !sameProposalRoute(transport.permission.route, route) && supportsPeer(transport.permission) === true &&
      mayDisclose(transport.permission, route) === true;
  }
  const submitting = new Set();
  const supportsRendezvous = permission => candidateConsent?.supportsPeer(permission) === true;
  async function checkCandidate(tx, permission, route, at) {
    const { localProfileId: profileId, localDeviceId: deviceId } = permission;
    return !await friendsRelayDeniedFromTransaction(tx, profileId, route.relayId) &&
      await readCurrentFriendsRelayAdmissionFromTransaction(tx, { profileId, deviceId, route, nowMs: at });
  }
  async function active(input, localOnly, work) {
    const { storage, profileId, peerId, peerDeviceId, requireCurrent, signal } = input;
    if (![profileId, peerId, peerDeviceId].every(isId) || profileId === peerId || !(signal instanceof AbortSignal) ||
        typeof requireCurrent !== 'function' || typeof storage?.transaction !== 'function') return unavailable;
    const live = () => !signal.aborted && requireCurrent() === true;
    if (!live()) return unavailable;
    const lease = await acquireRoute({ profileId, peerId, peerDeviceId, route: input.carrierRoute,
      signal, requireCurrent: live, localOnly });
    const transport = nativeInteractiveScope(lease, true);
    if (!transport || supportsPeer(transport.permission) !== true || !live() ||
        transport.permission.localProfileId !== profileId || transport.permission.peerProfileId !== peerId ||
        transport.permission.peerDeviceId !== peerDeviceId || typeof lease.verifyPair !== 'function') return unavailable;
    return work({ storage, transport, lease, live: () => live() && lease.requireCurrent() === true, signal });
  }

  async function stage(input) {
    const route = readProposedRelayRoute(input.route);
    if (!route || (prepareCapability && (!positive(input.selectionRevision) || typeof input.verifyOffer !== 'function'))) return unavailable;
    return active(input, !prepareCapability, async ({ storage, transport, lease, live, signal }) => {
      const { permission, recipientAuthorization } = transport;
      const { localProfileId: profileId, localDeviceId: deviceId, peerProfileId: peerId, peerDeviceId } = permission;
      const withRendezvous = supportsRendezvous(permission);
      const capability = await prepareCapability?.({ lease, storage, signal, clock });
      if (prepareCapability && (!capability || !withRendezvous)) return unavailable;
      const permitted = () => live() && authorized(transport, route) && (!withRendezvous || supportsRendezvous(permission)) &&
        (!capability || clock() < capability.expiresAtMs);
      async function snapshot(tx) {
        const now = clock();
        if (!positive(now) || !permitted() || await lease.verifyPair(tx) !== true ||
            (capability && !await capability.verify(tx)) || (input.verifyOffer && !await input.verifyOffer(tx))) return null;
        const admission = await checkCandidate(tx, permission, route, now);
        if (!admission) return null;
        const episode = await currentFriendsRouteProposalEpisode(tx, storage, profileId, peerId, now);
        const previous = await readPacket(tx, permission);
        if (!episode || previous?.observedAtMs > now || !permitted()) return null;
        return { episode, previous, now, admission };
      }
      const initial = await lease.withCurrent(() => storage.transaction(snapshot));
      if (!initial) return unavailable;
      const { episode, previous, now } = initial;
      const inEpisode = previous?.proof.episodeId === episode.episodeId;
      if (inEpisode && previous.selectionRevision === input.selectionRevision && now < previous.expiresAtMs) {
        const rendezvous = previous.proof.rendezvous;
        const sameTerms = sameProposalRoute(previous.proof.route, route) && previous.proof.carrier === recipientAuthorization &&
          previous.proof.expiresAtMs <= initial.admission.expiresAtMs &&
          (!rendezvous || (supportsRendezvous(permission) && now < rendezvous.expiresAtMs));
        if (sameTerms && (!previous.accepted || input.selectionRevision)) return { status: 'queued' };
        if (!previous.accepted && (!rendezvous || now < rendezvous.expiresAtMs)) return unavailable;
      }
      const proposalDeadline = Math.min(now + contactCardLifetimeMs, initial.admission.expiresAtMs);
      const expiresAtMs = Math.min(now + ttlMs, lease.expiresAtMs, proposalDeadline, capability?.expiresAtMs ?? Infinity);
      if (!positive(expiresAtMs) || expiresAtMs <= now) return unavailable;
      const claim = { address: { envelopeId: randomBytes(32).toString('hex'), senderProfileId: profileId, senderDeviceId: deviceId,
        recipientProfileId: peerId, recipientDeviceId: peerDeviceId }, episodeId: episode.episodeId, carrier: recipientAuthorization,
        route, revision: inEpisode ? previous.proof.revision + 1 : 1, issuedAtMs: now, expiresAtMs: proposalDeadline,
        ...(withRendezvous && { rendezvous: { id: randomBytes(32).toString('hex'), expiresAtMs: Math.min(expiresAtMs, now + candidateConsent.ttlMs) } }) };
      const proof = readSignedRelayRouteProposal(await identity.issueRelayRouteProposal({ expectedProfileId: profileId,
        claim, requireCurrent: permitted }));
      if (!proof || !permitted()) return unavailable;
      const expected = prepareRelayRouteProposal({ ...claim, root: proof.root })?.proof;
      if (!expected || JSON.stringify(proof) !== JSON.stringify({ ...expected, signature: proof.signature })) return unavailable;
      const publicKey = readPinnedSignalKey(api, lease.pin);
      if (!publicKey) return unavailable;
      const requireCommit = () => {
        if (!permitted() || clock() < now || clock() >= expiresAtMs) throw new Error('Relay proposal authority ended');
      };
      return await lease.withCurrent(() => storage.transaction(async tx => {
        const current = await snapshot(tx);
        if (!current || current.episode.episodeId !== episode.episodeId || current.admission.expiresAtMs < proposalDeadline ||
            current.previous?.proof.address.envelopeId !== previous?.proof.address.envelopeId) return unavailable;
        const local = await readFriendsSignalIdentity(api, tx, { profileId, deviceId });
        if (!local) return unavailable;
        const signal = createDMSignalBinding({ api, local: { profileId, deviceId, registrationId: local.registrationId },
          peer: { profileId: peerId, deviceId: peerDeviceId, publicKey } })(tx);
        const plaintext = encodeRelayRouteProposal(proof);
        let ciphertext;
        try {
          requireCommit();
          ciphertext = await signal.encryptMessage(proof.address, plaintext, { requireWhisper: true });
          if (ciphertext[0] !== api.CiphertextMessageType.Whisper || ciphertext.length > maxCiphertextBytes) {
            throw new Error('Invalid Relay proposal ciphertext');
          }
          if (previous) await tx.removeState('dm-outgoing-relay-accepted', outgoingAcceptanceKey(previous.proof.address));
          await writePacket(tx, permission, { v: 1, proof, expiresAtMs, observedAtMs: current.now,
            accepted: false, ciphertext: ciphertext.toString('base64'),
            ...(input.selectionRevision && { selectionRevision: input.selectionRevision }) });
          return { status: 'queued' };
        } finally { plaintext.fill(0); ciphertext?.fill(0); }
      }, requireCommit)) ?? unavailable;
    });
  }

  async function matchesSelection(tx, packet, permission) {
    if (!packet.selectionRevision) return true;
    const selected = await readFriendsRelaySelectionFromTransaction(tx, permission);
    return selected.revision === packet.selectionRevision && sameProposalRoute(selected.route, permission.route);
  }

  async function submit(input) {
    const { profileId, peerId, peerDeviceId } = input;
    if (![profileId, peerId, peerDeviceId].every(isId)) return unavailable;
    const pair = [profileId, peerId, peerDeviceId].join('.');
    if (submitting.has(pair)) return { status: 'queued' };
    submitting.add(pair);
    try {
      return await submitCurrent(input);
    } finally {
      submitting.delete(pair);
    }
  }

  async function submitCurrent(input) {
    const requireScope = scope => {
      if (!scope.live()) throw new Error('Relay proposal authority ended');
    };
    async function readCurrent(tx, { storage, transport, lease, live }) {
      const { permission, recipientAuthorization } = transport;
      const { localProfileId, peerProfileId } = permission;
      const at = clock();
      const packet = await readPacket(tx, permission);
      if (!packet || !positive(at) || at < packet.observedAtMs || !live() ||
          packet.proof.carrier !== recipientAuthorization || await lease.verifyPair(tx) !== true ||
          (input.verifyOffer && !await input.verifyOffer(tx)) || !live()) return null;
      if (at >= packet.expiresAtMs) {
        await observeElapsedPacket(tx, permission, packet, at);
        return null;
      }
      if (prepareCapability && (!packet.proof.rendezvous || !packet.selectionRevision)) return null;
      if (!await matchesSelection(tx, packet, permission)) return null;
      if (!authorized(transport, packet.proof.route) || (packet.proof.rendezvous &&
          (!supportsRendezvous(permission) || at >= packet.proof.rendezvous.expiresAtMs))) return null;
      const admission = await checkCandidate(tx, permission, packet.proof.route, at);
      if (!admission || admission.expiresAtMs < packet.proof.expiresAtMs) return null;
      const episode = await currentFriendsRouteProposalEpisode(tx, storage, localProfileId, peerProfileId, at);
      return live() && episode?.episodeId === packet.proof.episodeId ? packet : null;
    }
    // Check staged data using only local authority before reopening the known
    // carrier. The proposed endpoint is never passed to acquireRoute.
    const selected = await active(input, true, async scope => scope.lease.withCurrent(async () => {
      const packet = await scope.storage.transaction(tx => readCurrent(tx, scope), () => requireScope(scope));
      if (!packet) return null;
      return { packet, route: scope.transport.permission.route };
    }));
    if (!selected?.packet) return unavailable;
    if (selected.packet.accepted) return { status: 'submitted' };
    return active({ ...input, carrierRoute: selected.route }, false, async scope => {
      const { storage, transport, lease, live, signal } = scope;
      const { permission, routeRevision } = transport;
      const { packet } = selected;
      const { proof: { address }, expiresAtMs } = packet;
      const capability = await prepareCapability?.({ lease, storage, signal, clock });
      if (prepareCapability && !capability) return unavailable;
      const permitted = () => live() && authorized(transport, packet.proof.route) && (!capability || clock() < capability.expiresAtMs);
      let expiredAtMs;
      const handoffClock = () => {
        const time = clock();
        if (positive(time) && time >= expiresAtMs) expiredAtMs = Math.max(expiredAtMs ?? 0, time);
        return time;
      };
      const result = await submitStagedRelayDMInteractive({ storage, outbox: { readPrepared },
        route: { address, routeRevision, relayId: selected.route.relayId, generationId: selected.route.generationId,
          mailbox: lease.mailbox, requireCurrent: permitted, withCurrent: lease.withCurrent, readPrepared },
        address, expiresAtMs, signal, mayProceed: permitted, now: handoffClock });
      if (expiredAtMs !== undefined) {
        await lease.withCurrent(() => storage.transaction(async tx => {
          const current = await readPacket(tx, permission);
          if (current?.proof.address.envelopeId === address.envelopeId && live() &&
              await lease.verifyPair(tx) === true && live()) {
            await observeElapsedPacket(tx, permission, current, expiredAtMs);
          }
        }, () => requireScope(scope)));
        return unavailable;
      }
      if (result.status !== 'relay-accepted') return result.status === 'retry' ? { status: 'queued' } : unavailable;
      const saved = await lease.withCurrent(() => storage.transaction(async tx => {
        const current = await readCurrent(tx, scope);
        if (!current || current.proof.address.envelopeId !== address.envelopeId) return false;
        await writePacket(tx, permission, { ...current, accepted: true });
        await tx.removeState('dm-outgoing-relay-accepted', outgoingAcceptanceKey(address));
        return true;
      }, () => requireScope(scope)));
      return saved ? { status: 'submitted' } : unavailable;

      async function readPrepared(tx, requested) {
        const current = await readCurrent(tx, scope);
        if (capability && !await capability.verify(tx)) return null;
        return current && !current.accepted && current.proof.address.envelopeId === requested.envelopeId
          ? { expiresAtMs: current.expiresAtMs, ciphertext: Buffer.from(current.ciphertext, 'base64'), receiptDigest: null }
          : null;
      }
    });
  }

  async function readSubmitted(tx, { storage, lease, requireCurrent, clock: readTime }) {
    const outbound = nativeInteractiveScope(lease, true);
    if (!outbound || requireCurrent() !== true || !supportsRendezvous(outbound.permission)) return null;
    const packet = await readPacket(tx, outbound.permission);
    const at = readTime();
    if (!packet?.accepted || !packet.proof.rendezvous || !positive(at) || at < packet.observedAtMs ||
        at >= packet.expiresAtMs || at >= packet.proof.rendezvous.expiresAtMs ||
        packet.proof.carrier !== outbound.recipientAuthorization || !authorized(outbound, packet.proof.route) ||
        !await matchesSelection(tx, packet, outbound.permission)) return null;
    const { localProfileId, peerProfileId } = outbound.permission;
    const episode = await currentFriendsRouteProposalEpisode(tx, storage, localProfileId, peerProfileId, at);
    return requireCurrent() === true && episode?.episodeId === packet.proof.episodeId ? packet.proof : null;
  }

  async function read(input) {
    const { profileId, requireCurrent } = input;
    if (!isId(profileId) || typeof requireCurrent !== 'function' || requireCurrent() !== true) return null;
    const device = await devices.get(profileId);
    if (device?.profileId !== profileId || requireCurrent() !== true) return null;
    return readCurrentFriendsRelayProposal({ ...input, deviceId: device.deviceId, clock });
  }
  async function listOffers({ storage, profileId, peerId, signal, requireCurrent }) {
    const local = await devices.get(profileId);
    if (!prepareCapability || local?.profileId !== profileId || !isId(local.deviceId) || !requireCurrent()) return [];
    const scope = { localProfileId: profileId, localDeviceId: local.deviceId, peerProfileId: peerId };
    const view = await storage.transaction(async tx => {
      const selection = await readFriendsRelaySelectionFromTransaction(tx, scope);
      if (!selection.route || !requireCurrent()) return null;
      const records = await listFriendsDirectRoutesFromTransaction(tx, { localProfileId: profileId, nowMs: clock() });
      const peers = records.filter(record => record.active && record.direct.context.localDeviceId === local.deviceId &&
        record.direct.context.peerProfileId === peerId && sameProposalRoute(record.direct.context.route, selection.route));
      return peers.length ? { selection, peers } : null;
    });
    if (!view || !requireCurrent()) return [];
    const { selection, peers } = view;
    const admissions = new FriendsRelayAdmissions({ storage, profileId, clock });
    const offers = [];
    let cursor = null;
    do {
      const page = await admissions.listCurrentRoutes({ deviceId: local.deviceId, cursor, requireCurrent, signal });
      if (!page || !requireCurrent()) return [];
      for (const route of page.routes) {
        if (sameProposalRoute(route, selection.route)) continue;
        for (const { direct: { context }, active, digest } of peers) {
          const transport = nativeInteractiveScope({ context, routeBinding: { digest, sendRevision: active.sendRevision } }, true);
          if (!transport || !authorized(transport, route) || !supportsRendezvous(transport.permission)) continue;
          offers.push({ route, carrierRoute: selection.route, selectionRevision: selection.revision,
            deviceId: local.deviceId, peerDeviceId: context.peerDeviceId, expiresAtMs: active.expiresAtMs });
          if (offers.length === 16) return offers;
        }
      }
      cursor = page.nextCursor;
    } while (cursor !== null);
    return offers;
  }

  async function sendOffer(input, offer) {
    const { profileId, peerId } = input;
    const { deviceId, peerDeviceId, carrierRoute, route, selectionRevision, expiresAtMs } = offer;
    if (!prepareCapability || clock() >= expiresAtMs) return unavailable;
    const device = await devices.get(profileId);
    if (device?.profileId !== profileId || device.deviceId !== deviceId || !input.requireCurrent()) return unavailable;
    const verifyOffer = async tx => {
      const selected = await readFriendsRelaySelectionFromTransaction(tx, {
        localProfileId: profileId, localDeviceId: deviceId, peerProfileId: peerId,
      });
      return selected.revision === selectionRevision && sameProposalRoute(selected.route, carrierRoute) && clock() < expiresAtMs;
    };
    const scoped = { ...input, peerDeviceId, carrierRoute, route, selectionRevision, verifyOffer };
    const staged = await stage(scoped);
    return staged.status === 'queued' ? submit(scoped) : unavailable;
  }

  return Object.freeze({ stage, submit, read, readSubmitted, ...(prepareCapability && { listOffers, sendOffer }) });
}

module.exports = { createNativeFriendsRouteProposal };
