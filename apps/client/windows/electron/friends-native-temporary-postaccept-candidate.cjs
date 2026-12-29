'use strict';

const { openRelayMailbox, readAuthenticatedDirectMailboxStorage } = require('./dm-relay-mailbox.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { readFriendsRelationshipEvidenceFromTransaction } = require('./friends-relationship-proof.cjs');
const { nativeInteractiveScope } = require('./friends-native-interactive-scope.cjs');
const { acquireTemporaryRoomRoute } = require('./friends-local-relay-route.cjs');
const { readSignedTemporaryRouteRendezvous,
  readCurrentTemporaryRouteRendezvousForRoomFromTransaction } = require('./friends-temporary-route-rendezvous.cjs');

const namespace = 'friends-temp-postaccept-route';
const indexNamespace = 'friends-temp-candidate-index';
const maximumIndexedRoutes = 200;
const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const unavailable = Object.freeze({ status: 'unavailable' });
const same = (left, right) => JSON.stringify(left) === JSON.stringify(right);
const keyFor = scope => [scope.profileId, scope.deviceId, scope.peerId, scope.peerDeviceId].join('.');

async function readRecord(tx, scope) {
  const raw = await tx.getState(namespace, keyFor(scope));
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || !raw.length || raw.length > 4096) throw new Error('Invalid temporary candidate route');
    const record = JSON.parse(raw.toString('utf8'));
    const proof = readSignedTemporaryRouteRendezvous(record.proof);
    if (Object.keys(record).length !== 9 || record.version !== 1 || !id(record.digest) || !id(record.carrierDigest) ||
        !positive(record.choiceRevision) || !positive(record.sendRevision) || !positive(record.receiveRevision) ||
        !positive(record.expiresAtMs) || !positive(record.observedAtMs) || !proof ||
        record.observedAtMs < proof.issuedAtMs ||
        !(proof.address.senderProfileId === scope.profileId && proof.address.senderDeviceId === scope.deviceId &&
          proof.address.recipientProfileId === scope.peerId && proof.address.recipientDeviceId === scope.peerDeviceId) &&
        !(proof.address.recipientProfileId === scope.profileId && proof.address.recipientDeviceId === scope.deviceId &&
          proof.address.senderProfileId === scope.peerId && proof.address.senderDeviceId === scope.peerDeviceId) ||
        JSON.stringify(record) !== raw.toString('utf8')) throw new Error('Invalid temporary candidate route');
    return record;
  } finally { raw.fill(0); }
}

async function writeRecord(tx, scope, record) {
  const raw = Buffer.from(JSON.stringify(record));
  try {
    await tx.putState(namespace, keyFor(scope), raw);
    const key = `${scope.profileId}.${scope.deviceId}`;
    const previous = await tx.getState(indexNamespace, key);
    let rows = [];
    try {
      if (previous !== null) {
        if (!Buffer.isBuffer(previous) || previous.length > 65536) throw new Error('Invalid temporary candidate index');
        rows = JSON.parse(previous.toString('utf8'));
        if (!Array.isArray(rows) || rows.length > maximumIndexedRoutes ||
            rows.some(row => !id(row.peerId) || !id(row.peerDeviceId) ||
              !id(row.room?.authorityId) || !id(row.room?.relayId) || !id(row.room?.generationId) ||
              typeof row.room.serverId !== 'string' || row.room.serverId.length !== 32 ||
              !id(row.binding?.digest) || !positive(row.binding.sendRevision) || !positive(row.binding.receiveRevision) ||
              !positive(row.expiresAtMs))) throw new Error('Invalid temporary candidate index');
      }
    } finally { previous?.fill(0); }
    rows = rows.filter(row => row.expiresAtMs > record.observedAtMs &&
      (row.peerId !== scope.peerId || row.peerDeviceId !== scope.peerDeviceId));
    rows.push({ peerId: scope.peerId, peerDeviceId: scope.peerDeviceId,
      room: { serverId: record.proof.room.serverId, authorityId: scope.expected.authorityId,
        relayId: record.proof.room.relayId, generationId: record.proof.room.generationId },
      binding: { digest: record.digest, sendRevision: record.sendRevision, receiveRevision: record.receiveRevision },
      expiresAtMs: record.expiresAtMs });
    if (rows.length > maximumIndexedRoutes) throw new Error('Temporary candidate index full');
    rows.sort((a, b) => `${a.peerId}.${a.peerDeviceId}`.localeCompare(`${b.peerId}.${b.peerDeviceId}`));
    const index = Buffer.from(JSON.stringify(rows));
    try { await tx.putState(indexNamespace, key, index); }
    finally { index.fill(0); }
  }
  finally { raw.fill(0); }
}

async function listCandidateRoutesFromTransaction(tx, { profileId, deviceId, nowMs }) {
  if (![profileId, deviceId].every(id) || !positive(nowMs)) return [];
  const raw = await tx.getState(indexNamespace, `${profileId}.${deviceId}`);
  if (raw === null) return [];
  try {
    if (!Buffer.isBuffer(raw) || raw.length > 65536) throw new Error('Invalid temporary candidate index');
    const rows = JSON.parse(raw.toString('utf8'));
    if (!Array.isArray(rows) || rows.length > maximumIndexedRoutes) throw new Error('Invalid temporary candidate index');
    return rows.filter(row => row.expiresAtMs > nowMs).map(row => ({ profileId, deviceId,
      peerId: row.peerId, peerDeviceId: row.peerDeviceId, temporaryRoom: row.room,
      expectedRouteBinding: row.binding, expiresAtMs: row.expiresAtMs }));
  } finally { raw.fill(0); }
}

function matchesChoice(proof, choice, localProfileId) {
  return proof.episodeId === choice.episodeId && proof.room.serverId === choice.serverId &&
    (proof.address.senderProfileId !== localProfileId || proof.room.authorityId === choice.authorityId) &&
    proof.room.relayId === choice.relayId &&
    proof.room.generationId === choice.generationId;
}

function createNativeTemporaryPostAcceptCandidate({ identity, devices, rosters, membership, api, choice, issuer,
  acquireCarrier, openTLS, clock = Date.now, acquireRoom = acquireTemporaryRoomRoute }) {
  if (typeof devices?.get !== 'function' || typeof acquireCarrier !== 'function' ||
      typeof choice?.readCurrent !== 'function' || typeof choice?.withCurrentHandoff !== 'function' ||
      typeof choice?.withCurrentTransaction !== 'function' ||
      typeof choice?.matchesSelectedFromTransaction !== 'function' || typeof issuer?.readCurrent !== 'function') {
    throw new TypeError('Trusted temporary candidate authority required');
  }
  async function scoped(input, work, activeRoute = false) {
    const { storage, profileId, peerId, peerDeviceId, signal, requireCurrent, serverId, expected } = input ?? {};
    if (![profileId, peerId, peerDeviceId].every(id) || profileId === peerId ||
        !(signal instanceof AbortSignal) || typeof storage?.transaction !== 'function' ||
        typeof requireCurrent !== 'function' || typeof serverId !== 'string' || serverId.length !== 32) return null;
    const local = await devices.get(profileId);
    if (local?.profileId !== profileId || !id(local.deviceId) || signal.aborted || requireCurrent() !== true) return null;
    const scope = { ...input, deviceId: local.deviceId };
    const selected = await choice.readCurrent(scope);
    if (!selected || signal.aborted || requireCurrent() !== true) return null;
    const carrier = await acquireCarrier({ profileId, peerId, peerDeviceId, route: input.carrierRoute,
      signal, requireCurrent, localOnly: true });
    let retainedCarrier = false;
    try {
      if (!carrier?.pin || typeof carrier.verifyPair !== 'function' || !carrier.requireCurrent() ||
          !carrier.context?.route || !carrier.routeBinding) return null;
      const outward = nativeInteractiveScope(carrier, true);
      const inward = nativeInteractiveScope(carrier, false);
      if (!outward || !inward) return null;
      const room = { serverId: selected.serverId, authorityId: selected.authorityId,
        relayId: selected.relayId, generationId: selected.generationId };
      const saved = activeRoute && await storage.transaction(async tx =>
        await carrier.verifyPair(tx) === true && carrier.requireCurrent() ? readRecord(tx, scope) : null);
      const sent = activeRoute ? null : await issuer.readCurrent(scope);
      const proof = saved?.proof ?? (sent && sent.carrier === outward.recipientAuthorization &&
        matchesChoice(sent, selected, profileId) ? sent : await storage.transaction(async tx => {
          if (await carrier.verifyPair(tx) !== true || !carrier.requireCurrent()) return null;
          return readCurrentTemporaryRouteRendezvousForRoomFromTransaction(tx, { storage, profileId,
            deviceId: scope.deviceId, peerId, peerDeviceId, carrier: inward.recipientAuthorization,
            room, nowMs: clock() });
        }));
      const expectedCarrier = proof?.address.senderProfileId === profileId ? outward.recipientAuthorization : inward.recipientAuthorization;
      if (!proof || proof.carrier !== expectedCarrier || !matchesChoice(proof, selected, profileId) ||
          (activeRoute ? !saved || saved.choiceRevision !== selected.revision ||
            saved.carrierDigest !== carrier.routeBinding.digest || saved.expiresAtMs <= clock() :
            proof.rendezvous.expiresAtMs <= clock()) ||
          !carrier.requireCurrent()) return null;
      const lease = await acquireRoom({ identity, devices, rosters, membership, storage,
        serverId, profileId, deviceId: scope.deviceId, expected, expectedRosterHead: selected.localRosterHead,
        signal, requireCurrent, openTLS, clock });
      if (!lease || lease.authorityId !== room.authorityId || lease.route.relayId !== room.relayId ||
          lease.route.generationId !== room.generationId || !lease.requireCurrent()) {
        lease?.release?.();
        return null;
      }
      let retained = false;
      try {
        const live = () => !signal.aborted && requireCurrent() === true && carrier.requireCurrent() === true &&
          lease.requireCurrent() === true && clock() < (activeRoute ? saved.expiresAtMs : proof.rendezvous.expiresAtMs);
        if (!live()) return null;
        const outcome = await work({ scope, selected, carrier, proof, lease, live, saved });
        if (outcome?.retainLease === lease) {
          retained = true;
          retainedCarrier = true;
          return outcome.value;
        }
        return outcome;
      } finally { if (!retained) lease.release(); }
    } finally { if (!retainedCarrier) carrier?.release?.(); }
  }

  async function withMailbox(state, work) {
    const { scope, selected, lease, live } = state;
    let mailbox;
    try {
      mailbox = await openRelayMailbox({ origin: lease.route.origin, expected: {
        profileId: scope.profileId, deviceId: scope.deviceId, relayId: selected.relayId,
        generationId: selected.generationId, fingerprint: lease.route.tlsFingerprint,
        rosterHead: lease.rosterHead, scopes: 4 | 8 }, signal: lease.signal,
      openTLS: lease.openTLS, signChallenge: lease.signChallenge });
      if (!mailbox?.supportsRouteCandidateConsent ||
          readAuthenticatedDirectMailboxStorage(mailbox, scope.profileId, scope.deviceId) !== 'volatile' || !live()) return null;
      const guard = { signal: lease.signal, withSend: start => choice.withCurrentHandoff(scope, () => {
        if (!live()) throw new Error('Temporary candidate authority changed');
        start();
      }) };
      return await work({ ...state, mailbox, guard });
    } finally { mailbox?.close(); }
  }

  async function advance(input) {
    try {
      return await scoped(input, state => withMailbox(state, async ({ scope, selected, carrier, proof, lease, live,
        mailbox, guard }) => {
        const joined = await mailbox.joinRouteCandidateConsent({ rendezvousId: proof.rendezvous.id,
          expiresAtMs: proof.rendezvous.expiresAtMs, peerProfileId: scope.peerId,
          peerDeviceId: scope.peerDeviceId }, guard);
        if (!live() || joined?.status === 'waiting') return { status: 'waiting' };
        if (joined?.status !== 'ready' || !id(joined.digest)) return unavailable;
        await mailbox.confirmDirectConsent({ digest: joined.digest }, guard);
        const active = await mailbox.lookupDirectConsent({ digest: joined.digest }, guard);
        if (!active?.active || !positive(active.sendRevision) || !positive(active.receiveRevision) ||
            !positive(active.expiresAtMs) || !live()) return { status: 'waiting' };
        const saved = await choice.withCurrentTransaction(scope, async ({ tx, selected: checked, current }) => {
          if (!same(checked, selected) || !current() || !live() ||
              await carrier.verifyPair(tx) !== true || !live()) return false;
          await writeRecord(tx, scope, { version: 1, proof, digest: joined.digest,
            carrierDigest: carrier.routeBinding.digest, choiceRevision: selected.revision,
            sendRevision: active.sendRevision, receiveRevision: active.receiveRevision,
            expiresAtMs: Math.min(active.expiresAtMs, selected.expiresAtMs), observedAtMs: clock() });
          if (!current() || !live()) throw new Error('Temporary candidate authority changed');
          return true;
        });
        return saved === true ? { status: 'active' } : unavailable;
      })) ?? unavailable;
    } catch { return unavailable; }
  }

  async function acquireRoute(input) {
    const temporaryRoom = input?.temporaryRoom;
    if (!temporaryRoom || temporaryRoom.serverId !== input.serverId && input.serverId !== undefined) return null;
    try {
      return await scoped({ ...input, serverId: temporaryRoom.serverId, expected: temporaryRoom },
        async ({ scope, selected, carrier, proof, lease, live, saved }) => {
          let mailbox;
          try {
            const handoff = start => choice.withCurrentHandoff(scope, () => {
              if (!live()) throw new Error('Temporary candidate authority changed');
              start();
            });
            mailbox = await openRelayMailbox({ origin: lease.route.origin, expected: {
              profileId: scope.profileId, deviceId: scope.deviceId, relayId: selected.relayId,
              generationId: selected.generationId, fingerprint: lease.route.tlsFingerprint,
              rosterHead: lease.rosterHead, scopes: 4 | 8 }, signal: lease.signal,
            openTLS: lease.openTLS, signChallenge: lease.signChallenge, withHandshakeSend: handoff });
            if (!mailbox?.supportsRouteCandidateConsent ||
                readAuthenticatedDirectMailboxStorage(mailbox, scope.profileId, scope.deviceId) !== 'volatile' || !live()) return null;
            const active = await mailbox.lookupDirectConsent({ digest: saved.digest },
              { signal: lease.signal, withSend: handoff });
            if (!active?.active || active.sendRevision !== saved.sendRevision ||
                active.receiveRevision !== saved.receiveRevision || active.expiresAtMs < saved.expiresAtMs || !live()) return null;
            const confirmed = await choice.withCurrentTransaction(scope, async ({ tx, selected: checked, current }) => {
              const record = await readRecord(tx, scope);
              return same(checked, selected) && current() && live() &&
                await carrier.verifyPair(tx) === true && record?.digest === saved.digest &&
                record.choiceRevision === selected.revision && record.carrierDigest === carrier.routeBinding.digest &&
                record.proof.signature === proof.signature &&
                await choice.matchesSelectedFromTransaction(tx, scope, selected) === true && live();
            });
            if (confirmed !== true) return null;
            const peerProof = await rosters.readStoredProof({ localProfileId: scope.profileId,
              pinnedRoot: selected.peerRoot, nowMs: clock() });
            const peer = peerProof && await rosters.readCurrentDevice({ localProfileId: scope.profileId,
              pinnedRoot: selected.peerRoot, proof: peerProof, deviceId: scope.peerDeviceId, nowMs: clock() });
            const peerDeviceCount = peerProof?.record?.devices?.length;
            if (!peer || peer.rosterHead !== selected.peerRosterHead || !Number.isSafeInteger(peerDeviceCount) ||
                peerDeviceCount < 1 || peerDeviceCount > 10 || !live()) return null;
            const heldMailbox = mailbox;
            mailbox = null;
            let released = false;
            const current = () => !released && live() && clock() < active.expiresAtMs;
            return { retainLease: lease, value: Object.freeze({ route: lease.route,
              temporaryRoom, mailbox: heldMailbox, pin: carrier.pin, signal: lease.signal,
              peerDevice: Object.freeze({ ...peer, peerProfileId: scope.peerId }), peerDeviceCount,
              expiresAtMs: Math.min(active.expiresAtMs, selected.expiresAtMs, peer.expiresAtMs),
              context: Object.freeze({ localProfileId: scope.profileId, localDeviceId: scope.deviceId,
                peerProfileId: scope.peerId, peerDeviceId: scope.peerDeviceId, peerRoot: selected.peerRoot,
                episodeId: selected.episodeId, route: lease.route, temporaryRoom,
                pairRevision: selected.pairRevision, friendSinceMs: selected.friendSinceMs }),
              rosterHeads: Object.freeze({ localRosterHead: selected.localRosterHead,
                peerRosterHead: selected.peerRosterHead }),
              routeBinding: Object.freeze({ digest: saved.digest, sendRevision: active.sendRevision,
                receiveRevision: active.receiveRevision }),
              requireCurrent: current,
              async verifyPair(tx) {
                const record = await readRecord(tx, scope);
                return current() && await carrier.verifyPair(tx) === true && record?.digest === saved.digest &&
                  record.choiceRevision === selected.revision && record.carrierDigest === carrier.routeBinding.digest &&
                  await choice.matchesSelectedFromTransaction(tx, scope, selected) === true && current();
              },
              // The protected B choice owns the synchronous HTTPS start. Do
              // not nest this call under the room lease's authority lock.
              withCurrent: work => current() ? work(current) : null,
              withHandoff: handoff,
              release() {
                if (released) return;
                released = true;
                heldMailbox.close();
                try { lease.release(); }
                finally { carrier.release?.(); }
              },
            }) };
          } finally { mailbox?.close(); }
        }, true);
    } catch { return null; }
  }

  async function hasAnyProtectedCandidate({ storage, profileId, deviceId, peerId, peerDeviceIds }) {
    if (typeof storage?.transaction !== 'function' ||
        ![profileId, deviceId, peerId].every(id) || !Array.isArray(peerDeviceIds) ||
        !peerDeviceIds.length || !peerDeviceIds.every(id)) return false;
    return storage.transaction(async tx => {
      for (const peerDeviceId of peerDeviceIds) {
        const raw = await tx.getState(namespace, keyFor({ profileId, deviceId, peerId, peerDeviceId }));
        if (raw !== null) {
          if (Buffer.isBuffer(raw)) raw.fill(0);
          return true;
        }
      }
      return false;
    });
  }

  async function withTextRecipients(input, work, acquireAlternativeRoute) {
    const { storage, profileId, peerId, expectedPairRevision, friendSinceMs,
      temporaryRoom, signal, requireCurrent } = input ?? {};
    if (typeof work !== 'function' || typeof storage?.transaction !== 'function' ||
        ![profileId, peerId].every(id) || profileId === peerId || !positive(expectedPairRevision) ||
        !positive(friendSinceMs) || !(signal instanceof AbortSignal) ||
        typeof requireCurrent !== 'function' || !temporaryRoom?.serverId ||
        requireCurrent() !== true || signal.aborted) return null;
    const pairStore = new FriendsPairStore({ storage, localProfileId: profileId });
    const snapshot = await pairStore.readPair(profileId, peerId);
    if (!snapshot?.peerRoot || snapshot.pair?.blocked || snapshot.pair?.revision !== expectedPairRevision ||
        snapshot.pair.friendSinceMs !== friendSinceMs) return null;
    const peerRoot = snapshot.peerRoot;
    const proof = await rosters.readStoredProof({ localProfileId: profileId,
      pinnedRoot: peerRoot, nowMs: clock() });
    const deviceIds = proof?.record?.devices?.map(device => device.deviceId);
    if (!deviceIds?.length || deviceIds.length > 10 || !deviceIds.every(id) ||
        new Set(deviceIds).size !== deviceIds.length) return null;
    const peerDeviceIds = Object.freeze([...deviceIds].sort());
    const local = await devices.get(profileId);
    if (local?.profileId !== profileId || !id(local.deviceId) ||
        !await hasAnyProtectedCandidate({ storage, profileId, deviceId: local.deviceId, peerId, peerDeviceIds })) return null;
    const hasCandidate = await storage.transaction(async tx => {
      const result = new Map();
      for (const peerDeviceId of peerDeviceIds) {
        const raw = await tx.getState(namespace, keyFor({ profileId, deviceId: local.deviceId, peerId, peerDeviceId }));
        result.set(peerDeviceId, raw !== null);
        if (Buffer.isBuffer(raw)) raw.fill(0);
      }
      return result;
    });
    const peerScope = { localProfileId: profileId, pinnedRoot: peerRoot, proof,
      deviceId: peerDeviceIds[0], nowMs: clock() };
    const peer = await rosters.readCurrentDevice(peerScope);
    if (!peer || !id(peer.rosterHead) || requireCurrent() !== true) return null;
    const routes = [];
    try {
        for (const peerDeviceId of peerDeviceIds) {
          const route = hasCandidate.get(peerDeviceId)
            ? await acquireRoute({ ...input, peerDeviceId })
            : await acquireAlternativeRoute?.({ ...input, peerDeviceId });
          if (!route) return { status: 'temporary-devices-unavailable' };
          routes.push(route);
          if (route.context.peerRoot !== peerRoot || route.context.pairRevision !== expectedPairRevision ||
              route.context.friendSinceMs !== friendSinceMs ||
              typeof route.verifyPair !== 'function' ||
              route.rosterHeads.peerRosterHead !== peer.rosterHead ||
              (routes.length > 1 && route.rosterHeads.localRosterHead !== routes[0].rosterHeads.localRosterHead) ||
              route.peerDeviceCount !== peerDeviceIds.length || !route.requireCurrent()) return null;
        }
        // Each candidate acquisition reads the same peer roster. Do it
        // before taking the roster guard: acquisition itself also needs that
        // guard and must not try to reenter it.
        return await rosters.useCurrentDevice(peerScope, async checked => {
          if (checked.rosterHead !== peer.rosterHead || checked.deviceKey !== peer.deviceKey ||
              requireCurrent() !== true) return null;
        const current = () => !signal.aborted && requireCurrent() === true &&
          routes.every(route => route.requireCurrent() === true);
        async function verifyTargets(tx) {
          if (!current()) return false;
          const latest = await pairStore.readPairFromTransaction(tx, profileId, peerId);
          const episode = latest?.peerRoot === peerRoot && await readFriendsRelationshipEvidenceFromTransaction(tx, {
            localProfileId: profileId, peerProfileId: peerId, pair: latest.pair, nowMs: clock() });
          if (!episode || routes.some(route => route.context.episodeId !== episode.episodeId) ||
              latest.pair.revision !== expectedPairRevision ||
              latest.pair.friendSinceMs !== friendSinceMs) return false;
          for (const route of routes) {
            if (!await route.verifyPair(tx) || !current()) return false;
          }
          return current();
        }
        if (!await storage.transaction(verifyTargets)) return null;
        const targets = Object.freeze(routes.map(route => Object.freeze({
          peerDeviceId: route.context.peerDeviceId, temporaryRoom, pin: route.pin,
          routeBinding: route.routeBinding, expiresAtMs: route.expiresAtMs,
          ...(route.context.kind === 'temporary-sibling' && { siblingRole: route.context.siblingRole }),
        })));
        const result = await work(Object.freeze({ localDeviceId: routes[0].context.localDeviceId,
          rosterHead: peer.rosterHead, localRosterHead: routes[0].rosterHeads.localRosterHead,
          temporaryRoom, friendSinceMs, peerDeviceIds, targets, requireCurrent: current, verifyTargets }));
        return current() ? result : null;
        });
    } finally { for (const route of routes.reverse()) route.release(); }
  }

  return Object.freeze({ advance, acquireRoute, hasAnyProtectedCandidate, withTextRecipients,
    listCandidateRoutesFromTransaction });
}

module.exports = { createNativeTemporaryPostAcceptCandidate };
